package cloud

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// mailbox is a CodeSender that keeps the last code per address.
type mailbox struct {
	mu     sync.Mutex
	codes  map[string]string
	github map[string]string // address → the GitHub login whose merge code it was mailed last
}

func (m *mailbox) Kind() string { return "email" }
func (m *mailbox) Send(_ context.Context, to, code string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.codes == nil {
		m.codes = map[string]string{}
	}
	m.codes[to] = code
	return nil
}

// SendMerge keeps the code like Send, and which GitHub asked (MergeCodeSender).
func (m *mailbox) SendMerge(ctx context.Context, to, code, github string) error {
	m.mu.Lock()
	if m.github == nil {
		m.github = map[string]string{}
	}
	m.github[to] = github
	m.mu.Unlock()
	return m.Send(ctx, to, code)
}
func (m *mailbox) mergeFrom(to string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.github[to]
}
func (m *mailbox) last(to string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.codes[to]
}

type node struct {
	id    NodeID
	store *Store
	auth  *Auth
	srv   *httptest.Server
	mail  *mailbox
	peer  *Peer
	api   *API
	down  bool
	mu    sync.Mutex
}

// twoNodes starts cn and intl with peers wired to each other; a node can be
// taken down (answers 503) and brought back.
func twoNodes(t *testing.T) (*node, *node) {
	t.Helper()
	secret := []byte("peer-secret-for-tests")
	mk := func(id NodeID) *node {
		n := &node{id: id, store: openStore(t, id), mail: &mailbox{}}
		n.auth = &Auth{Store: n.store, Node: id, ClusterKey: testCluster, Codes: map[string]CodeSender{"email": n.mail}}
		mux := http.NewServeMux()
		n.peer = &Peer{Self: id, Secret: secret, Store: n.store, Wait: 200 * time.Millisecond}
		n.api = &API{Auth: n.auth, Peer: n.peer, Nodes: []byte(`{"nodes":[]}`)}
		n.api.Register(mux)
		n.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n.mu.Lock()
			down := n.down
			n.mu.Unlock()
			if down {
				http.Error(w, "down", 503)
				return
			}
			mux.ServeHTTP(w, r)
		}))
		t.Cleanup(n.srv.Close)
		return n
	}
	cn, intl := mk("cn"), mk("intl")
	cn.peer.Other, cn.peer.URL, cn.peer.Push = "intl", intl.srv.URL, true
	intl.peer.Other, intl.peer.URL = "cn", cn.srv.URL
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go cn.peer.Run(ctx)
	go intl.peer.Run(ctx)
	return cn, intl
}

func (n *node) setDown(v bool) { n.mu.Lock(); n.down = v; n.mu.Unlock() }

// phone is a client device: a P-256 key and a node to talk to.
type phone struct {
	t        *testing.T
	key      *ecdsa.PrivateKey
	pub      []byte
	id       DeviceID
	acc      AccountID
	name     string
	platform string // what it says it runs on at login
}

func newDevice(t *testing.T, name string) *phone {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := k.PublicKey.Bytes()
	return &phone{t: t, key: k, pub: pub, name: name}
}

func (p *phone) sign(msg []byte) []byte {
	h := sha256.Sum256(msg)
	s, _ := ecdsa.SignASN1(rand.Reader, p.key, h[:])
	return s
}

func call(t *testing.T, method, u string, in any, hdr http.Header) (int, map[string]any) {
	t.Helper()
	var body []byte
	if in != nil {
		body, _ = json.Marshal(in)
	}
	req, _ := http.NewRequest(method, u, bytes.NewReader(body))
	for k, v := range hdr {
		req.Header[k] = v
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var out map[string]any
	json.Unmarshal(b, &out)
	return resp.StatusCode, out
}

// signed sends a device-signed request to n.
func (p *phone) signed(n *node, method, path string, in any) (int, map[string]any) {
	p.t.Helper()
	var body []byte
	if in != nil {
		body, _ = json.Marshal(in)
	}
	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
	nonce := randToken(18)
	sig := p.sign(SignedString(n.id, method, path, ts, nonce, body))
	h := http.Header{"X-Heya-Device": {string(p.id)}, "X-Heya-Timestamp": {ts}, "X-Heya-Nonce": {nonce},
		"X-Heya-Signature": {base64.StdEncoding.EncodeToString(sig)}}
	req, _ := http.NewRequest(method, n.srv.URL+path, bytes.NewReader(body))
	req.Header = h
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		p.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var out map[string]any
	json.Unmarshal(b, &out)
	return resp.StatusCode, out
}

func (p *phone) emailLogin(n *node, email string) (int, map[string]any) {
	p.t.Helper()
	st, out := call(p.t, "POST", n.srv.URL+"/v1/auth/code/start", map[string]any{"kind": "email", "to": email}, nil)
	if st != 200 {
		return st, out
	}
	flow := out["flow"].(string)
	norm, _, _ := Normalize("email", email)
	st, out = call(p.t, "POST", n.srv.URL+"/v1/auth/code/finish", map[string]any{"flow": flow, "code": n.mail.last(norm),
		"device": NewDevice{Kind: KindClient, Platform: p.platform, Name: p.name, Key: p.pub}, "sig": p.sign(JoinMessage(flow, p.pub))}, nil)
	if st == 200 {
		p.id, p.acc = DeviceID(out["device"].(string)), AccountID(out["account"].(string))
	}
	return st, out
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out: %s", what)
}

func TestEmailLoginDevicesAndKick(t *testing.T) {
	cn, intl := twoNodes(t)
	mac, iphone := newDevice(t, "Ann 的 MacBook"), newDevice(t, "Ann 的 iPhone")
	mac.platform, iphone.platform = "mac", "ios"
	if st, out := mac.emailLogin(cn, "Ann@QQ.com "); st != 200 || out["new"] != true {
		t.Fatalf("mac login %d %v", st, out)
	}
	// the same email on the other node lands in the same account
	if st, out := iphone.emailLogin(intl, "ann@qq.com"); st != 200 || out["new"] != false {
		t.Fatalf("iphone login %d %v", st, out)
	}
	if mac.acc != iphone.acc {
		t.Fatal("two accounts for one email")
	}
	eventually(t, "both devices on both nodes", func() bool {
		return len(cn.store.Devices(mac.acc)) == 2 && len(intl.store.Devices(mac.acc)) == 2
	})
	st, out := mac.signed(intl, "GET", "/v1/devices", nil)
	if st != 200 || len(out["devices"].([]any)) != 2 {
		t.Fatalf("devices %d %v", st, out)
	}
	// each says what it runs on, and the other node knows it too
	platforms := map[string]any{}
	for _, d := range out["devices"].([]any) {
		platforms[d.(map[string]any)["name"].(string)] = d.(map[string]any)["platform"]
	}
	if platforms["Ann 的 MacBook"] != "mac" || platforms["Ann 的 iPhone"] != "ios" {
		t.Fatalf("platforms %v", platforms)
	}
	// kick the iPhone from the Mac on cn; intl refuses it within the sync delay
	if st, _ := mac.signed(cn, "DELETE", "/v1/devices/"+string(iphone.id), nil); st != 204 {
		t.Fatalf("kick %d", st)
	}
	eventually(t, "kick reaches intl", func() bool {
		st, _ := iphone.signed(intl, "GET", "/v1/devices", nil)
		return st == 403
	})
	if st, out := iphone.signed(cn, "GET", "/v1/devices", nil); st != 403 || out["error"] != "revoked" {
		t.Fatalf("kicked phone on cn: %d %v", st, out)
	}
	// the kicked key cannot sign in again
	cn.auth.mu.Lock()
	cn.auth.sentAt = map[string][]time.Time{}
	cn.auth.mu.Unlock()
	if st, out := iphone.emailLogin(cn, "ann@qq.com"); st != 409 || out["error"] != "key-revoked" {
		t.Fatalf("relogin with kicked key: %d %v", st, out)
	}
}

func TestNodeDownStillSignsUpAndKicks(t *testing.T) {
	cn, intl := twoNodes(t)
	mac := newDevice(t, "mac")
	mac.emailLogin(cn, "b@x.com")
	eventually(t, "synced", func() bool { _, ok := intl.store.Device(mac.id); return ok })
	cn.setDown(true)
	// intl alone: a new friend signs up, the old account kicks a device
	friend := newDevice(t, "friend")
	if st, _ := friend.emailLogin(intl, "c@x.com"); st != 200 {
		t.Fatal("sign up with cn down")
	}
	phone2 := newDevice(t, "phone")
	phone2.emailLogin(intl, "b@x.com")
	if st, _ := mac.signed(intl, "DELETE", "/v1/devices/"+string(phone2.id), nil); st != 204 {
		t.Fatal("kick with cn down")
	}
	cn.setDown(false)
	eventually(t, "cn catches up", func() bool {
		d, ok := cn.store.Device(phone2.id)
		_, f := cn.store.Device(friend.id)
		return ok && d.Revoked != nil && f
	})
	eventually(t, "same state", func() bool { return snapshot(cn.store) == snapshot(intl.store) })
}

func TestSignatureBoundToNodeAndOnce(t *testing.T) {
	cn, intl := twoNodes(t)
	p := newDevice(t, "p")
	p.emailLogin(cn, "d@x.com")
	eventually(t, "synced", func() bool { _, ok := intl.store.Device(p.id); return ok })
	path := "/v1/hosts/enroll"
	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
	nonce := randToken(18)
	sig := base64.StdEncoding.EncodeToString(p.sign(SignedString("cn", "POST", path, ts, nonce, nil)))
	h := http.Header{"X-Heya-Device": {string(p.id)}, "X-Heya-Timestamp": {ts}, "X-Heya-Nonce": {nonce}, "X-Heya-Signature": {sig}}
	if st, _ := call(t, "POST", cn.srv.URL+path, nil, h); st != 200 {
		t.Fatal("signed request refused")
	}
	if st, _ := call(t, "POST", cn.srv.URL+path, nil, h); st != 401 {
		t.Fatal("replay on the same node accepted")
	}
	if st, _ := call(t, "POST", intl.srv.URL+path, nil, h); st != 401 {
		t.Fatal("replay on the other node accepted")
	}
}

func TestCodeTriesAndRateLimit(t *testing.T) {
	cn, _ := twoNodes(t)
	_, out := call(t, "POST", cn.srv.URL+"/v1/auth/code/start", map[string]any{"kind": "email", "to": "e@x.com"}, nil)
	flow := out["flow"].(string)
	p := newDevice(t, "p")
	for i := 0; i < 5; i++ {
		st, _ := call(t, "POST", cn.srv.URL+"/v1/auth/code/finish", map[string]any{"flow": flow, "code": "000000x",
			"device": NewDevice{Kind: KindClient, Name: "p", Key: p.pub}, "sig": p.sign(JoinMessage(flow, p.pub))}, nil)
		if i < 4 && st != 400 || i == 4 && st != 400 {
			t.Fatalf("try %d: %d", i, st)
		}
	}
	st, _ := call(t, "POST", cn.srv.URL+"/v1/auth/code/finish", map[string]any{"flow": flow, "code": cn.mail.last("e@x.com"),
		"device": NewDevice{Kind: KindClient, Name: "p", Key: p.pub}, "sig": p.sign(JoinMessage(flow, p.pub))}, nil)
	if st != 410 {
		t.Fatalf("right code after five wrong: %d", st)
	}
	if st, _ := call(t, "POST", cn.srv.URL+"/v1/auth/code/start", map[string]any{"kind": "email", "to": "e@x.com"}, nil); st != 429 {
		t.Fatalf("second code within a minute: %d", st)
	}
	// a signature by another key does not finish someone's flow
	_, out = call(t, "POST", cn.srv.URL+"/v1/auth/code/start", map[string]any{"kind": "email", "to": "f@x.com"}, nil)
	flow = out["flow"].(string)
	q := newDevice(t, "q")
	st, _ = call(t, "POST", cn.srv.URL+"/v1/auth/code/finish", map[string]any{"flow": flow, "code": cn.mail.last("f@x.com"),
		"device": NewDevice{Kind: KindClient, Name: "p", Key: p.pub}, "sig": q.sign(JoinMessage(flow, p.pub))}, nil)
	if st != 400 {
		t.Fatalf("foreign signature: %d", st)
	}
}

func hostDevice(t *testing.T, name string) (*phone, []byte) {
	p := newDevice(t, name)
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	return p, x.PublicKey().Bytes()
}

func TestHostEnrollAndDeviceCode(t *testing.T) {
	cn, intl := twoNodes(t)
	mac := newDevice(t, "mac")
	mac.emailLogin(cn, "g@x.com")
	_, out := mac.signed(cn, "POST", "/v1/hosts/enroll", nil)
	code := out["code"].(string)
	pal, hk := hostDevice(t, "Ann 的 MacBook")
	claim := map[string]any{"code": code, "device": NewDevice{Kind: KindHost, Name: pal.name, Key: pal.pub, HostKey: hk},
		"sig": pal.sign(HostMessage("claim", code, pal.pub, hk))}
	st, out := call(t, "POST", cn.srv.URL+"/v1/hosts/claim", claim, nil)
	if st != 200 || out["account"] != string(mac.acc) {
		t.Fatalf("claim %d %v", st, out)
	}
	if st, _ := call(t, "POST", cn.srv.URL+"/v1/hosts/claim", claim, nil); st != 410 {
		t.Fatal("enroll code used twice")
	}
	_, out = mac.signed(cn, "GET", "/v1/hosts", nil)
	hosts := out["hosts"].([]any)
	if len(hosts) != 1 || hosts[0].(map[string]any)["hostKey"] != base64.StdEncoding.EncodeToString(hk) {
		t.Fatalf("hosts %v", out)
	}
	// boss's pal signs in from the terminal; the code is approved on intl
	pal2, hk2 := hostDevice(t, "mac-a")
	st, out = call(t, "POST", intl.srv.URL+"/v1/auth/device/start", map[string]any{
		"device": NewDevice{Kind: KindHost, Name: "mac-a", Key: pal2.pub, HostKey: hk2}, "sig": pal2.sign(HostMessage("devicecode", "", pal2.pub, hk2))}, nil)
	if st != 200 {
		t.Fatalf("device start %d %v", st, out)
	}
	dc, user := out["deviceCode"].(string), out["userCode"].(string)
	if st, _ := call(t, "POST", intl.srv.URL+"/v1/auth/device/poll", map[string]any{"deviceCode": dc}, nil); st != 428 {
		t.Fatal("poll before approve")
	}
	eventually(t, "mac on intl", func() bool { _, ok := intl.store.Device(mac.id); return ok })
	if st, out := mac.signed(intl, "POST", "/v1/auth/device/show", map[string]any{"userCode": user}); st != 200 || out["kind"] != "host" || out["name"] != "mac-a" {
		t.Fatalf("show %d %v", st, out)
	}
	st, out = mac.signed(intl, "POST", "/v1/auth/device/approve", map[string]any{"userCode": strings.ToLower(user)})
	if st != 200 || out["device"] != string(DeviceIDFor(mac.acc, pal2.pub)) {
		t.Fatalf("approve %d %v", st, out)
	}
	st, out = call(t, "POST", intl.srv.URL+"/v1/auth/device/poll", map[string]any{"deviceCode": dc}, nil)
	if st != 200 || out["account"] != string(mac.acc) {
		t.Fatalf("poll %d %v", st, out)
	}
}

func TestLinkSecondIdentity(t *testing.T) {
	cn, _ := twoNodes(t)
	mac := newDevice(t, "mac")
	mac.emailLogin(cn, "h@x.com")
	_, out := mac.signed(cn, "POST", "/v1/identities/code/start", map[string]any{"kind": "email", "to": "h2@x.com"})
	flow := out["flow"].(string)
	if st, out := mac.signed(cn, "POST", "/v1/identities/code/finish", map[string]any{"flow": flow, "code": cn.mail.last("h2@x.com")}); st != 200 || out["linked"] != true {
		t.Fatalf("link %d %v", st, out)
	}
	cn.auth.mu.Lock()
	cn.auth.sentAt = map[string][]time.Time{} // one code a minute per address
	cn.auth.mu.Unlock()
	p := newDevice(t, "p")
	if st, out := p.emailLogin(cn, "h2@x.com"); st != 200 {
		t.Fatalf("login with linked email: %d %v", st, out)
	}
	if p.acc != mac.acc {
		t.Fatal("linked identity signs into another account")
	}
	// a link flow cannot be finished as a sign-in
	_, out = mac.signed(cn, "POST", "/v1/identities/code/start", map[string]any{"kind": "email", "to": "h3@x.com"})
	flow = out["flow"].(string)
	q := newDevice(t, "q")
	st, _ := call(t, "POST", cn.srv.URL+"/v1/auth/code/finish", map[string]any{"flow": flow, "code": cn.mail.last("h3@x.com"),
		"device": NewDevice{Kind: KindClient, Name: "q", Key: q.pub}, "sig": q.sign(JoinMessage(flow, q.pub))}, nil)
	if st != 410 {
		t.Fatalf("link flow as sign-in: %d", st)
	}
}

// fakeGitHub plays GitHub's OAuth and user endpoints.
func fakeGitHub(t *testing.T) *httptest.Server {
	mux := http.NewServeMux()
	var mu sync.Mutex
	challenges := map[string]string{}
	mux.HandleFunc("/login/oauth/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		code := randToken(8)
		mu.Lock()
		challenges[code] = q.Get("code_challenge")
		mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?code="+code+"&state="+url.QueryEscape(q.Get("state")), 302)
	})
	mux.HandleFunc("/login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		mu.Lock()
		want := challenges[r.Form.Get("code")]
		mu.Unlock()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if want == "" || b64.EncodeToString(sum[:]) != want {
			w.Write([]byte(`{"error":"bad_verification_code"}`))
			return
		}
		w.Write([]byte(`{"access_token":"tok"}`))
	})
	mux.HandleFunc("/user", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "no", 401)
			return
		}
		w.Write([]byte(`{"id":4242,"login":"ann"}`))
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

func TestGitHubLoginNeedsResultCode(t *testing.T) {
	_, intl := twoNodes(t)
	gh := fakeGitHub(t)
	intl.auth.OAuth = map[string]OAuthProvider{"github": &GitHub{ClientID: "id", ClientSecret: "s", AuthBase: gh.URL, APIBase: gh.URL}}
	intl.auth.PublicURL = intl.srv.URL
	start := func() (string, string) {
		_, out := call(t, "POST", intl.srv.URL+"/v1/auth/oauth/github/start", nil, nil)
		return out["flow"].(string), out["url"].(string)
	}
	// the browser: follow redirects until heya://
	browse := func(u string) string {
		c := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme == "heya" {
				return http.ErrUseLastResponse
			}
			return nil
		}}
		resp, err := c.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.Header.Get("Location")
	}
	p := newDevice(t, "p")
	flow, u := start()
	loc := browse(u)
	r := strings.TrimPrefix(loc, "heya://login?r=")
	if r == loc || r == "" {
		t.Fatalf("app redirect %q", loc)
	}
	finish := func(flow, result string, d *phone) (int, map[string]any) {
		return call(t, "POST", intl.srv.URL+"/v1/auth/oauth/finish", map[string]any{"flow": flow, "result": result,
			"device": NewDevice{Kind: KindClient, Name: d.name, Key: d.pub}, "sig": d.sign(JoinMessage(flow, d.pub))}, nil)
	}
	// attacker starts a flow and gets the victim to open its URL: the
	// victim's browser gets the result, the attacker only has the flow
	atk := newDevice(t, "attacker")
	aflow, au := start()
	browse(au)
	if st, _ := finish(aflow, "", atk); st != 400 {
		t.Fatalf("finish without the result code: %d", st)
	}
	st, out := finish(flow, r, p)
	if st != 200 {
		t.Fatalf("finish %d %v", st, out)
	}
	if ids := intl.store.Identities(AccountID(out["account"].(string))); len(ids) != 1 || ids[0].Display != "github: ann" {
		t.Fatalf("identity %v", ids)
	}
	// cn has no OAuth: tells the App to go to intl
	cn := &Auth{Store: intl.store, Node: "cn"}
	if _, _, err := cn.OAuthStart("github", "1.2.3.4"); err != ErrUseNode {
		t.Fatalf("cn oauth: %v", err)
	}
}

func TestStartGuard(t *testing.T) {
	cn, _ := twoNodes(t)
	p := newDevice(t, "p")
	p.emailLogin(cn, "i@x.com")
	cn.auth.StartGuard = time.Hour
	if st, out := p.signed(cn, "GET", "/v1/devices", nil); st != 503 || out["error"] != "starting" {
		t.Fatalf("guard: %d %v", st, out)
	}
}

func TestNormalize(t *testing.T) {
	for _, c := range [][3]string{
		{"sms", "138 0000 1234", "+8613800001234"},
		{"sms", "+1-415-555-0100", "+14155550100"},
		{"email", " A.B@Example.COM", "a.b@example.com"},
	} {
		got, _, err := Normalize(c[0], c[1])
		if err != nil || got != c[2] {
			t.Errorf("%v: %q %v", c, got, err)
		}
	}
	for _, c := range [][2]string{{"sms", "12345"}, {"email", "a@b"}, {"email", "a\r\n@x.com"}, {"fax", "1"}} {
		if _, _, err := Normalize(c[0], c[1]); err == nil {
			t.Errorf("%v accepted", c)
		}
	}
	if _, d, _ := Normalize("sms", "13800001234"); d != "+86138****1234" {
		t.Errorf("mask %q", d)
	}
	_ = fmt.Sprint
}

func TestMethodsViaIntl(t *testing.T) {
	cn := &Auth{Node: "cn", OAuth: map[string]OAuthProvider{"github": &GitHub{ClientID: "x"}}}
	if got := cn.Elsewhere(); len(got) != 1 || got["google"] != "intl" {
		t.Fatalf("cn elsewhere: %v", got)
	}
	intl := &Auth{Node: "intl"}
	if got := intl.Elsewhere(); len(got) != 0 {
		t.Fatalf("intl elsewhere: %v", got)
	}
}

// Only clients may report a supported platform; empty remains compatible.
func TestDevicePlatformValidation(t *testing.T) {
	p := newDevice(t, "p")
	for _, kind := range []DeviceKind{KindClient, KindHost} {
		for _, platform := range []string{"", "ios", "mac", "android", "windows", "linux"} {
			t.Run(string(kind)+"/"+platform, func(t *testing.T) {
				d := NewDevice{Kind: kind, Platform: platform, Name: p.name, Key: p.pub}
				if kind == KindHost {
					d.HostKey = make([]byte, 32)
				}
				var want error
				if platform == "linux" || (kind == KindHost && platform != "") {
					want = ErrInvalid
				}
				if err := checkNewDevice(d, kind); err != want {
					t.Fatalf("validation = %v, want %v", err, want)
				}
			})
		}
	}
}

func TestDevicePlatformLoginAndStart(t *testing.T) {
	for _, tc := range []struct {
		kind     DeviceKind
		platform string
		status   int
	}{
		{KindClient, "", http.StatusOK},
		{KindClient, "ios", http.StatusOK},
		{KindClient, "mac", http.StatusOK},
		{KindClient, "android", http.StatusOK},
		{KindClient, "windows", http.StatusOK},
		{KindClient, "linux", http.StatusBadRequest},
		{KindHost, "android", http.StatusBadRequest},
		{KindHost, "windows", http.StatusBadRequest},
	} {
		t.Run(string(tc.kind)+"/"+tc.platform, func(t *testing.T) {
			cn, _ := twoNodes(t)
			p := newDevice(t, "platform test")
			d := NewDevice{Kind: tc.kind, Platform: tc.platform, Name: p.name, Key: p.pub}
			if tc.kind == KindHost {
				d.HostKey = make([]byte, 32)
			}
			st, out := call(t, "POST", cn.srv.URL+"/v1/auth/code/start", map[string]any{
				"kind": "email", "to": "platform@example.com"}, nil)
			if st != http.StatusOK {
				t.Fatalf("code start %d %v", st, out)
			}
			flow := out["flow"].(string)
			st, out = call(t, "POST", cn.srv.URL+"/v1/auth/code/finish", map[string]any{
				"flow": flow, "code": cn.mail.last("platform@example.com"), "device": d,
				"sig": p.sign(JoinMessage(flow, p.pub))}, nil)
			if st != tc.status || (st != http.StatusOK && out["error"] != "invalid") {
				t.Fatalf("login %d %v, want %d", st, out, tc.status)
			}
			if st == http.StatusOK {
				stored, ok := cn.store.Device(DeviceID(out["device"].(string)))
				if !ok || stored.Kind != KindClient || stored.Platform != tc.platform {
					t.Fatalf("stored device %+v, found %v", stored, ok)
				}
			}
			st, out = call(t, "POST", cn.srv.URL+"/v1/auth/device/start", map[string]any{
				"device": d, "sig": p.sign(HostMessage("devicecode", "", p.pub, d.HostKey))}, nil)
			if st != tc.status || (st != http.StatusOK && out["error"] != "invalid") {
				t.Fatalf("device start %d %v, want %d", st, out, tc.status)
			}
			if st == http.StatusOK && (out["deviceCode"] == nil || out["userCode"] == nil) {
				t.Fatalf("missing device codes: %v", out)
			}
		})
	}
}

// A new iPhone signs in by a code a signed-in Heya approves: the
// Heya first sees which device asks; a pal (host) cannot approve; the phone
// joins as an iPhone of that account.
func TestClientDeviceCode(t *testing.T) {
	cn, _ := twoNodes(t)
	mac := newDevice(t, "Ann 的 MacBook")
	mac.platform = "mac"
	mac.emailLogin(cn, "dc@x.com")
	phone := newDevice(t, "Ann 的 iPhone")
	start := map[string]any{"device": NewDevice{Kind: KindClient, Platform: "ios", Name: phone.name, Key: phone.pub},
		"sig": phone.sign(HostMessage("devicecode", "", phone.pub, nil))}
	st, out := call(t, "POST", cn.srv.URL+"/v1/auth/device/start", start, nil)
	if st != 200 {
		t.Fatalf("start %d %v", st, out)
	}
	dc, user := out["deviceCode"].(string), out["userCode"].(string)
	// signed by another key: refused
	bad := map[string]any{"device": start["device"], "sig": mac.sign(HostMessage("devicecode", "", phone.pub, nil))}
	if st, _ := call(t, "POST", cn.srv.URL+"/v1/auth/device/start", bad, nil); st != 400 {
		t.Fatalf("other key's signature: %d", st)
	}
	// a pal of the account cannot approve
	pal, hk := hostDevice(t, "pal")
	_, eo := mac.signed(cn, "POST", "/v1/hosts/enroll", nil)
	call(t, "POST", cn.srv.URL+"/v1/hosts/claim", map[string]any{"code": eo["code"], "device": NewDevice{Kind: KindHost, Name: "pal", Key: pal.pub, HostKey: hk},
		"sig": pal.sign(HostMessage("claim", eo["code"].(string), pal.pub, hk))}, nil)
	pal.acc, pal.id = mac.acc, DeviceIDFor(mac.acc, pal.pub)
	if st, _ := pal.signed(cn, "POST", "/v1/auth/device/approve", map[string]any{"userCode": user}); st != 403 {
		t.Fatalf("pal approved: %d", st)
	}
	st, out = mac.signed(cn, "POST", "/v1/auth/device/show", map[string]any{"userCode": user})
	if st != 200 || out["name"] != "Ann 的 iPhone" || out["platform"] != "ios" || out["kind"] != "client" {
		t.Fatalf("show %d %v", st, out)
	}
	if st, _ := mac.signed(cn, "POST", "/v1/auth/device/approve", map[string]any{"userCode": user}); st != 200 {
		t.Fatalf("approve %d", st)
	}
	if st, _ := mac.signed(cn, "POST", "/v1/auth/device/approve", map[string]any{"userCode": user}); st != 410 {
		t.Fatalf("approved twice: %d", st)
	}
	st, out = call(t, "POST", cn.srv.URL+"/v1/auth/device/poll", map[string]any{"deviceCode": dc}, nil)
	if st != 200 || out["account"] != string(mac.acc) {
		t.Fatalf("poll %d %v", st, out)
	}
	d, ok := cn.store.Device(DeviceID(out["device"].(string)))
	if !ok || d.Kind != KindClient || d.Platform != "ios" || d.Name != "Ann 的 iPhone" {
		t.Fatalf("device %+v", d)
	}
}

// A Mac whose key was removed tries again at once with a new key, on the same sign-in
// (Heya's signIn): the verified code still works when retrying with a new key.
func TestKeyRevokedKeepsTheFlowForANewKey(t *testing.T) {
	cn, _ := twoNodes(t)
	mac := newDevice(t, "Ann 的 Mac")
	mac.platform = "mac"
	if st, out := mac.emailLogin(cn, "ann@qq.com"); st != 200 {
		t.Fatalf("login %d %v", st, out)
	}
	if err := cn.store.RevokeDevice(mac.acc, mac.id); err != nil {
		t.Fatal(err)
	}
	cn.auth.mu.Lock()
	cn.auth.sentAt = map[string][]time.Time{}
	cn.auth.mu.Unlock()
	st, out := call(t, "POST", cn.srv.URL+"/v1/auth/code/start", map[string]any{"kind": "email", "to": "ann@qq.com"}, nil)
	if st != 200 {
		t.Fatalf("start %d %v", st, out)
	}
	flow, code := out["flow"].(string), cn.mail.last("ann@qq.com")
	finish := func(p *phone) (int, map[string]any) {
		return call(t, "POST", cn.srv.URL+"/v1/auth/code/finish", map[string]any{"flow": flow, "code": code,
			"device": NewDevice{Kind: KindClient, Platform: "mac", Name: p.name, Key: p.pub}, "sig": p.sign(JoinMessage(flow, p.pub))}, nil)
	}
	if st, out := finish(mac); st != 409 || out["error"] != "key-revoked" {
		t.Fatalf("old key: %d %v", st, out)
	}
	fresh := newDevice(t, "Ann 的 Mac")
	if st, out := finish(fresh); st != 200 || out["account"] != string(mac.acc) {
		t.Fatalf("new key on the same flow: %d %v", st, out)
	}
	if st, out := finish(newDevice(t, "又一台")); st == 200 {
		t.Fatalf("the flow signed in twice: %v", out)
	}
}
