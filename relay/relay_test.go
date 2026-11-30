package relay_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"heya-relay/e2e"
	"heya-relay/relay"
)

func token() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hash(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

type fixture struct {
	url, account, hostTok, clientTok string
	key                              *ecdh.PrivateKey
	dump                             *lockedBuffer
	srv                              *httptest.Server
}

type lockedBuffer struct {
	mu sync.Mutex
	b  *bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func setup(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{account: "AAAAAAAAAAAAAAAAAAAAAA", hostTok: token(), clientTok: token(), dump: &lockedBuffer{b: &bytes.Buffer{}}}
	f.key, _ = ecdh.X25519().GenerateKey(rand.Reader)
	path := filepath.Join(t.TempDir(), "accounts.json")
	data, _ := json.Marshal(map[string]any{"accounts": map[string]any{f.account: map[string]string{
		"hostTokenSha256": hash(f.hostTok), "clientTokenSha256": hash(f.clientTok)}}})
	os.WriteFile(path, data, 0o600)
	s := &relay.Server{Accounts: &relay.Accounts{Path: path}, Dump: f.dump}
	f.srv = httptest.NewServer(s.Handler())
	t.Cleanup(f.srv.Close)
	f.url = "ws" + strings.TrimPrefix(f.srv.URL, "http")
	return f
}

// fakeHost plays pal: it answers sessions with the handshake and serves
// tunnel requests from handler.
func fakeHost(t *testing.T, f *fixture, name string, handler http.Handler) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ws, _, err := websocket.Dial(ctx, f.url+"/v1/host", nil)
	if err != nil {
		t.Fatal(err)
	}
	ws.SetReadLimit(2 << 20)
	hello, _ := json.Marshal(map[string]any{"t": "hello", "v": 1, "account": f.account, "token": f.hostTok,
		"host": e2e.HostID(f.key.PublicKey().Bytes()), "name": name})
	ws.Write(ctx, websocket.MessageText, hello)
	if _, data, err := ws.Read(ctx); err != nil || !strings.Contains(string(data), "ready") {
		t.Fatalf("host hello: %v %s", err, data)
	}
	runHost(t, ctx, ws, f.key, handler, nil)
	return func() { cancel(); ws.CloseNow() }
}

// runHost answers sessions on a host connection that has said hello; text
// frames go to texts (if not nil).
func runHost(t *testing.T, ctx context.Context, ws *websocket.Conn, key *ecdh.PrivateKey, handler http.Handler, texts chan<- []byte) {
	var mu sync.Mutex
	sessions := map[uint32]*e2e.Session{}
	reqs := map[[2]uint32]*bytes.Buffer{}
	heads := map[[2]uint32][]byte{}
	send := func(sid uint32, s *e2e.Session, plain []byte) {
		mu.Lock()
		out := s.Seal(plain)
		mu.Unlock()
		frame := make([]byte, 4, 4+len(out))
		binary.BigEndian.PutUint32(frame, sid)
		ws.Write(ctx, websocket.MessageBinary, append(frame, out...))
	}
	go func() {
		for {
			kind, data, err := ws.Read(ctx)
			if err != nil {
				return
			}
			if kind != websocket.MessageBinary {
				if texts != nil {
					select {
					case texts <- data:
					default:
					}
				}
				continue
			}
			sid := binary.BigEndian.Uint32(data)
			payload := data[4:]
			mu.Lock()
			s := sessions[sid]
			mu.Unlock()
			if s == nil {
				reply, ns, err := e2e.AcceptHost(key, payload)
				if err != nil {
					continue
				}
				mu.Lock()
				sessions[sid] = ns
				mu.Unlock()
				frame := make([]byte, 4)
				binary.BigEndian.PutUint32(frame, sid)
				ws.Write(ctx, websocket.MessageBinary, append(frame, reply...))
				continue
			}
			mu.Lock()
			plain, err := s.Open(payload)
			mu.Unlock()
			if err != nil {
				t.Errorf("host decrypt: %v", err)
				return
			}
			id := binary.BigEndian.Uint32(plain[1:5])
			key := [2]uint32{sid, id}
			switch plain[0] {
			case e2e.FrameReqHead:
				heads[key] = plain[5:]
				reqs[key] = &bytes.Buffer{}
			case e2e.FrameReqData:
				reqs[key].Write(plain[5:])
			case e2e.FrameReqEnd:
				var h struct {
					Method, Path string
					Headers      [][2]string
				}
				json.Unmarshal(heads[key], &h)
				req := httptest.NewRequest(h.Method, h.Path, bytes.NewReader(reqs[key].Bytes()))
				for _, kv := range h.Headers {
					req.Header.Add(kv[0], kv[1])
				}
				go func() {
					w := &tunnelWriter{send: func(b []byte) { send(sid, s, b) }, id: id, header: http.Header{}}
					handler.ServeHTTP(w, req)
					w.finish()
				}()
			}
		}
	}()
}

type tunnelWriter struct {
	send   func([]byte)
	id     uint32
	header http.Header
	wrote  bool
}

func (w *tunnelWriter) Header() http.Header { return w.header }
func (w *tunnelWriter) WriteHeader(code int) {
	if w.wrote {
		return
	}
	w.wrote = true
	var hs [][2]string
	for k, vs := range w.header {
		for _, v := range vs {
			hs = append(hs, [2]string{k, v})
		}
	}
	b, _ := json.Marshal(map[string]any{"status": code, "headers": hs})
	w.send(e2e.Frame(e2e.FrameResHead, w.id, b))
}
func (w *tunnelWriter) Write(b []byte) (int, error) {
	w.WriteHeader(200)
	w.send(e2e.Frame(e2e.FrameResData, w.id, append([]byte{}, b...)))
	return len(b), nil
}
func (w *tunnelWriter) Flush() {}
func (w *tunnelWriter) finish() {
	w.WriteHeader(200)
	w.send(e2e.Frame(e2e.FrameResEnd, w.id, nil))
}

const secret = "relay-plaintext-probe-7f3a"

func TestTunnelAndNoPlaintext(t *testing.T) {
	f := setup(t)
	stream := make(chan string)
	stop := fakeHost(t, f, "mac-a", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/echo":
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]string{"q": r.URL.RawQuery, "body": string(body), "dev": r.Header.Get("X-Pal-Device")})
		case "/api/events":
			w.WriteHeader(200)
			for msg := range stream {
				w.Write([]byte("data: " + msg + "\n\n"))
			}
		}
	}))
	defer stop()
	tr := &e2e.Transport{Config: e2e.Config{URL: f.url, Account: f.account, Token: f.clientTok,
		Host: e2e.HostID(f.key.PublicKey().Bytes()), HostKey: f.key.PublicKey().Bytes()}}
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}

	big := strings.Repeat(secret, 20000) // several chunks
	req, _ := http.NewRequest("POST", "https://pal.example/api/echo?x=1&y="+secret, strings.NewReader(big))
	req.Header.Set("X-Pal-Device", "dev-"+secret)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	json.NewDecoder(resp.Body).Decode(&got)
	resp.Body.Close()
	if got["body"] != big || got["q"] != "x=1&y="+secret || got["dev"] != "dev-"+secret {
		t.Fatalf("echo mismatch: q=%q dev=%q bodylen=%d", got["q"], got["dev"], len(got["body"]))
	}

	sresp, err := (&http.Client{Transport: tr}).Get("https://pal.example/api/events")
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 256)
	for _, m := range []string{"one", "two"} {
		stream <- m + secret
		n, err := sresp.Body.Read(buf)
		if err != nil || !strings.Contains(string(buf[:n]), m+secret) {
			t.Fatalf("stream read %q: %v", buf[:n], err)
		}
	}
	sresp.Body.Close()
	close(stream)

	dump := f.dump.String()
	if dump == "" {
		t.Fatal("dump empty")
	}
	for _, needle := range []string{secret, hex.EncodeToString([]byte(secret[:12])), "api/echo", hex.EncodeToString([]byte("/api/"))} {
		if strings.Contains(dump, needle) {
			t.Fatalf("relay saw plaintext %q", needle)
		}
	}
}

func TestRefusalsAndFailover(t *testing.T) {
	f := setup(t)
	hostID := e2e.HostID(f.key.PublicKey().Bytes())
	cfg := e2e.Config{URL: f.url, Account: f.account, Token: f.clientTok, Host: hostID, HostKey: f.key.PublicKey().Bytes()}
	ctx := context.Background()

	_, err := e2e.Dial(ctx, cfg, nil)
	var re *e2e.RelayError
	if !errors.As(err, &re) || re.Code != "host-offline" {
		t.Fatalf("want host-offline, got %v", err)
	}
	bad := cfg
	bad.Token = token()
	if _, err := e2e.Dial(ctx, bad, nil); !errors.As(err, &re) || re.Code != "unauthorized" {
		t.Fatalf("want unauthorized, got %v", err)
	}

	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "A") })
	stopA := fakeHost(t, f, "mac-a", ok)
	tr := &e2e.Transport{Config: cfg}
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	body := func() string {
		resp, err := client.Get("https://x/api/me")
		if err != nil {
			return "err:" + err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	if b := body(); b != "A" {
		t.Fatalf("first host: %q", b)
	}
	stopA()
	// Standby with the same key takes over; the phone keeps its settings.
	stopB := fakeHost(t, f, "mac-b", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "B") }))
	defer stopB()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if b := body(); b == "B" {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("failover: %q", b)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Wrong host key: the relay cannot pretend to be pal.
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	wrong := cfg
	wrong.HostKey = other.PublicKey().Bytes()
	if _, err := e2e.Dial(ctx, wrong, nil); !errors.Is(err, e2e.ErrHandshake) {
		t.Fatalf("want handshake failure, got %v", err)
	}
}
