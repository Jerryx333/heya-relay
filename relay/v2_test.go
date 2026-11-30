package relay_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"heya-relay/cloud"
	"heya-relay/e2e"
	"heya-relay/relay"
)

var cluster = []byte("relay-test-cluster-key")

type v2fix struct {
	url   string
	store *cloud.Store
	dump  *lockedBuffer
	acc   cloud.AccountID
	srv   *relay.Server
}

func setupV2(t *testing.T) *v2fix {
	t.Helper()
	st, err := cloud.Open(t.TempDir(), "cn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	f := &v2fix{store: st, dump: &lockedBuffer{b: &bytes.Buffer{}}}
	f.acc, _, _ = st.SignIn(cluster, cloud.IdentityHash(cluster, "email", "a@x.com"), "a***@x.com", "cn")
	s := &relay.Server{Accounts: &relay.Accounts{Path: "/nonexistent"}, Dump: f.dump, Cloud: st, Node: "cn"}
	f.srv = s
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	f.url = "ws" + strings.TrimPrefix(srv.URL, "http")
	return f
}

type dev struct {
	key *ecdsa.PrivateKey
	pub []byte
	id  cloud.DeviceID
}

func (d *dev) sign(msg []byte) ([]byte, error) {
	h := sha256.Sum256(msg)
	return ecdsa.SignASN1(rand.Reader, d.key, h[:])
}

func (f *v2fix) add(t *testing.T, acc cloud.AccountID, kind cloud.DeviceKind, name string, hostKey []byte) *dev {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := k.PublicKey.Bytes()
	d, _, err := f.store.AddDevice(acc, kind, name, pub, hostKey)
	if err != nil {
		t.Fatal(err)
	}
	return &dev{key: k, pub: pub, id: d.ID}
}

// v2Host plays pal on /v2/host; roster frames come out of texts.
func v2Host(t *testing.T, f *v2fix, d *dev, key *ecdh.PrivateKey, handler http.Handler) (*websocket.Conn, chan []byte) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ws, _, err := websocket.Dial(ctx, f.url+"/v2/host", nil)
	if err != nil {
		t.Fatal(err)
	}
	ws.SetReadLimit(2 << 20)
	_, data, _ := ws.Read(ctx)
	var ch struct{ T, N, Node string }
	json.Unmarshal(data, &ch)
	sig, _ := d.sign(relay.ChallengeMessage(ch.Node, ch.N, "host"))
	b, _ := json.Marshal(map[string]any{"t": "hello", "v": 2, "device": d.id, "sig": base64.StdEncoding.EncodeToString(sig)})
	ws.Write(ctx, websocket.MessageText, b)
	if _, data, err := ws.Read(ctx); err != nil || !strings.Contains(string(data), `"ready"`) {
		t.Fatalf("v2 host hello: %v %s", err, data)
	}
	texts := make(chan []byte, 16)
	runHost(t, ctx, ws, key, handler, texts)
	return ws, texts
}

func (f *v2fix) cfg(d *dev, host *dev, hostKey []byte) e2e.Config {
	c := e2e.Config{URL: f.url, Device: string(d.id), Sign: d.sign, HostKey: hostKey}
	if host != nil {
		c.Host = string(host.id)
	}
	return c
}

func roster(t *testing.T, texts chan []byte, until func(map[string]bool) bool) map[string]bool {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case b := <-texts:
			var m struct {
				T       string
				Devices []struct {
					ID      string
					Revoked bool
				}
			}
			if json.Unmarshal(b, &m) != nil || m.T != "devices" {
				continue
			}
			got := map[string]bool{}
			for _, d := range m.Devices {
				got[d.ID] = d.Revoked
			}
			if until(got) {
				return got
			}
		case <-deadline:
			t.Fatal("no matching roster")
		}
	}
}

func TestV2TunnelRosterAndNoPlaintext(t *testing.T) {
	f := setupV2(t)
	hk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pal := f.add(t, f.acc, cloud.KindHost, "Ann 的 MacBook", hk.PublicKey().Bytes())
	phone := f.add(t, f.acc, cloud.KindClient, "Ann 的 iPhone", nil)
	_, texts := v2Host(t, f, pal, hk, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Write(append([]byte("echo:"), b...))
	}))
	roster(t, texts, func(m map[string]bool) bool { _, ok := m[string(phone.id)]; return ok })
	ctx := context.Background()
	hosts, err := e2e.ListHosts(ctx, f.cfg(phone, nil, nil), nil)
	if err != nil || len(hosts) != 1 || !hosts[0].Online || !bytes.Equal(hosts[0].HostKey, hk.PublicKey().Bytes()) {
		t.Fatalf("hosts %+v %v", hosts, err)
	}
	conn, err := e2e.Dial(ctx, f.cfg(phone, pal, hosts[0].HostKey), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	req, _ := http.NewRequest("POST", "http://pal/api/messages", strings.NewReader(secret))
	resp, err := conn.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "echo:"+secret {
		t.Fatalf("body %q", body)
	}
	if d := f.dump.String(); d == "" || strings.Contains(d, hex.EncodeToString([]byte(secret))[:24]) || strings.Contains(d, secret) {
		t.Fatal("plaintext in dump (or nothing dumped)")
	}
}

func TestV2KickClosesAndRefuses(t *testing.T) {
	f := setupV2(t)
	hk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pal := f.add(t, f.acc, cloud.KindHost, "mac", hk.PublicKey().Bytes())
	phone := f.add(t, f.acc, cloud.KindClient, "phone", nil)
	hostWS, texts := v2Host(t, f, pal, hk, http.NotFoundHandler())
	ctx := context.Background()
	conn, err := e2e.Dial(ctx, f.cfg(phone, pal, hk.PublicKey().Bytes()), nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := f.store.RevokeDevice(f.acc, phone.id); err != nil {
		t.Fatal(err)
	}
	select {
	case <-conn.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("kicked phone still connected")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("kick took %s", d)
	}
	got := roster(t, texts, func(m map[string]bool) bool { return m[string(phone.id)] })
	if got[string(pal.id)] {
		t.Fatal("host marked revoked")
	}
	var re *e2e.RelayError
	if _, err := e2e.Dial(ctx, f.cfg(phone, pal, hk.PublicKey().Bytes()), nil); !errors.As(err, &re) || re.Code != "revoked" {
		t.Fatalf("kicked phone reconnect: %v", err)
	}
	// kicking the Mac ends its connection; the account's phones see it gone
	phone2 := f.add(t, f.acc, cloud.KindClient, "phone2", nil)
	f.store.RevokeDevice(f.acc, pal.id)
	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for {
		if _, _, err := hostWS.Read(rctx); err != nil {
			if rctx.Err() != nil {
				t.Fatal("kicked host still connected")
			}
			break
		}
	}
	if hosts, _ := e2e.ListHosts(ctx, f.cfg(phone2, nil, nil), nil); len(hosts) != 0 {
		t.Fatalf("kicked host still listed: %+v", hosts)
	}
}

func TestV2RefusesWrongKeyOtherNodeAndOtherAccount(t *testing.T) {
	f := setupV2(t)
	hk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pal := f.add(t, f.acc, cloud.KindHost, "mac", hk.PublicKey().Bytes())
	v2Host(t, f, pal, hk, http.NotFoundHandler())
	phone := f.add(t, f.acc, cloud.KindClient, "phone", nil)
	ctx := context.Background()
	var re *e2e.RelayError
	// signature by another key
	other := f.add(t, f.acc, cloud.KindClient, "other", nil)
	c := f.cfg(phone, pal, hk.PublicKey().Bytes())
	c.Sign = other.sign
	if _, err := e2e.Dial(ctx, c, nil); !errors.As(err, &re) || re.Code != "unauthorized" {
		t.Fatalf("wrong key: %v", err)
	}
	// a hello signed for the other node
	c = f.cfg(phone, pal, hk.PublicKey().Bytes())
	c.Sign = func(msg []byte) ([]byte, error) {
		return phone.sign(bytes.Replace(msg, []byte("\ncn\n"), []byte("\nintl\n"), 1))
	}
	if _, err := e2e.Dial(ctx, c, nil); !errors.As(err, &re) || re.Code != "unauthorized" {
		t.Fatalf("other node: %v", err)
	}
	// a client of another account cannot reach this host
	acc2, _, _ := f.store.SignIn(cluster, cloud.IdentityHash(cluster, "email", "b@x.com"), "b", "cn")
	stranger := f.add(t, acc2, cloud.KindClient, "stranger", nil)
	if _, err := e2e.Dial(ctx, f.cfg(stranger, pal, hk.PublicKey().Bytes()), nil); !errors.As(err, &re) || re.Code != "host-offline" {
		t.Fatalf("other account: %v", err)
	}
	if hosts, _ := e2e.ListHosts(ctx, f.cfg(stranger, nil, nil), nil); len(hosts) != 0 {
		t.Fatal("other account's host listed")
	}
	// a client key cannot connect as a host
	ws, _, _ := websocket.Dial(ctx, f.url+"/v2/host", nil)
	_, data, _ := ws.Read(ctx)
	var ch struct{ N, Node string }
	json.Unmarshal(data, &ch)
	sig, _ := phone.sign(relay.ChallengeMessage(ch.Node, ch.N, "host"))
	b, _ := json.Marshal(map[string]any{"t": "hello", "v": 2, "device": phone.id, "sig": base64.StdEncoding.EncodeToString(sig)})
	ws.Write(ctx, websocket.MessageText, b)
	if _, data, _ := ws.Read(ctx); !strings.Contains(string(data), "unauthorized") {
		t.Fatalf("client as host: %s", data)
	}
}

func TestV2ConnectionMarksLastSeen(t *testing.T) {
	f := setupV2(t)
	path := t.TempDir() + "/lastseen.json"
	seen := cloud.LoadLastSeen(path)
	seen.Live = f.srv.LiveV2
	f.srv.Seen = seen
	hk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pal := f.add(t, f.acc, cloud.KindHost, "Ann 的 MacBook", hk.PublicKey().Bytes())
	other := f.add(t, f.acc, cloud.KindHost, "没连过", hk.PublicKey().Bytes())
	v2Host(t, f, pal, hk, http.NotFoundHandler())
	if live := f.srv.LiveV2(); len(live) != 1 || live[0] != pal.id {
		t.Fatalf("live %v", live)
	}
	if err := seen.Flush(); err != nil {
		t.Fatal(err)
	}
	var m map[string]int64
	b, _ := os.ReadFile(path)
	if json.Unmarshal(b, &m) != nil || m[string(pal.id)] == 0 || m[string(other.id)] != 0 {
		t.Fatalf("lastseen %s", b)
	}
}

// /v3/peer: one of the account's hosts opens a session to another,
// the same tunnel a client gets; only same-account hosts, never itself, and a
// signature for another role does not count.
func TestV3PeerOpensHostToHostAndRefusesTheRest(t *testing.T) {
	f := setupV2(t)
	hkA, _ := ecdh.X25519().GenerateKey(rand.Reader)
	hkB, _ := ecdh.X25519().GenerateKey(rand.Reader)
	macA := f.add(t, f.acc, cloud.KindHost, "mac-a", hkA.PublicKey().Bytes())
	macB := f.add(t, f.acc, cloud.KindHost, "mac-b", hkB.PublicKey().Bytes())
	v2Host(t, f, macB, hkB, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("mac-b:" + r.URL.Path))
	}))
	ctx := context.Background()
	peer := f.cfg(macA, macB, hkB.PublicKey().Bytes())
	peer.Peer = true
	conn, err := e2e.Dial(ctx, peer, nil)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", "http://pal/api/computer/status", nil)
	resp, err := conn.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	conn.Close()
	if string(body) != "mac-b:/api/computer/status" {
		t.Fatalf("body %q", body)
	}
	var re *e2e.RelayError
	// itself
	self := f.cfg(macA, macA, hkA.PublicKey().Bytes())
	self.Peer = true
	if _, err := e2e.Dial(ctx, self, nil); !errors.As(err, &re) || re.Code != "invalid" {
		t.Fatalf("self: %v", err)
	}
	// a client device cannot open a peer session
	phone := f.add(t, f.acc, cloud.KindClient, "phone", nil)
	asPeer := f.cfg(phone, macB, hkB.PublicKey().Bytes())
	asPeer.Peer = true
	if _, err := e2e.Dial(ctx, asPeer, nil); !errors.As(err, &re) || re.Code != "unauthorized" {
		t.Fatalf("client as peer: %v", err)
	}
	// a host's signature for the client role does not open /v3/peer
	wrongRole := f.cfg(macA, macB, hkB.PublicKey().Bytes())
	wrongRole.Peer = true
	wrongRole.Sign = func(msg []byte) ([]byte, error) {
		return macA.sign(bytes.Replace(msg, []byte("\npeer"), []byte("\nclient"), 1))
	}
	if _, err := e2e.Dial(ctx, wrongRole, nil); !errors.As(err, &re) || re.Code != "unauthorized" {
		t.Fatalf("client-role signature: %v", err)
	}
	// a host of another account
	acc2, _, _ := f.store.SignIn(cluster, cloud.IdentityHash(cluster, "email", "b@x.com"), "b", "cn")
	stranger := f.add(t, acc2, cloud.KindHost, "stranger", hkA.PublicKey().Bytes())
	far := f.cfg(stranger, macB, hkB.PublicKey().Bytes())
	far.Peer = true
	if _, err := e2e.Dial(ctx, far, nil); !errors.As(err, &re) || re.Code != "host-offline" {
		t.Fatalf("other account: %v", err)
	}
	// a revoked host is refused
	f.store.RevokeDevice(f.acc, macA.id)
	if _, err := e2e.Dial(ctx, peer, nil); !errors.As(err, &re) || re.Code != "unauthorized" && re.Code != "revoked" {
		t.Fatalf("revoked: %v", err)
	}
}

// A Mac's pal is in one account and the iPhone is in another. Once the accounts are
// merged the relay drops the pal's connection (it was filed under the old account), pal
// dials again and the iPhone reaches it.
func TestV2MergedAccountsReachEachOther(t *testing.T) {
	f := setupV2(t)
	hk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	old, _, _ := f.store.SignIn(cluster, cloud.IdentityHash(cluster, "github", "7"), "github: ann", "cn")
	pal := f.add(t, old, cloud.KindHost, "mac", hk.PublicKey().Bytes())
	phone := f.add(t, f.acc, cloud.KindClient, "phone", nil)
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("hi")) })
	v2Host(t, f, pal, hk, echo)
	ctx := context.Background()
	var re *e2e.RelayError
	if _, err := e2e.Dial(ctx, f.cfg(phone, pal, hk.PublicKey().Bytes()), nil); !errors.As(err, &re) || re.Code != "host-offline" {
		t.Fatalf("before the merge: %v", err)
	}
	if _, err := f.store.MergeAccounts(f.acc, old); err != nil {
		t.Fatal(err)
	}
	if !f.srv.Online(old, pal.id) {
		t.Fatal("pal not filed under its account before the merge")
	}
	for deadline := time.Now().Add(3 * time.Second); f.srv.Online(old, pal.id); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the connection under the old account stayed")
		}
	}
	v2Host(t, f, pal, hk, echo)
	conn, err := e2e.Dial(ctx, f.cfg(phone, pal, hk.PublicKey().Bytes()), nil)
	if err != nil {
		t.Fatalf("after the merge: %v", err)
	}
	defer conn.Close()
	req, _ := http.NewRequest("GET", "http://pal/api/me", nil)
	resp, err := conn.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(resp.Body); string(b) != "hi" {
		t.Fatalf("body %q", b)
	}
}
