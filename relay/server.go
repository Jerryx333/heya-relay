// Package relay is the routing server (docs/protocol.md「第一层」): it pairs a
// client WebSocket with a host WebSocket of the same account and copies
// opaque frames between them. It never sees keys or plaintext.
package relay

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"

	"heya-relay/cloud"
)

const (
	MaxFrame          = 1 << 20
	MaxHosts          = 8
	MaxSessions       = 64
	helloTimeout      = 10 * time.Second
	pingEvery         = 25 * time.Second
	pongWithin        = 60 * time.Second
	failWindow        = time.Minute
	failLimit         = 10
	CloseHostGone     = 4001
	closeReplaced     = 4002
	closeUnauthorized = 4003
)

var idPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

type account struct {
	HostTokenSha256   string `json:"hostTokenSha256"`
	ClientTokenSha256 string `json:"clientTokenSha256"`
	Note              string `json:"note,omitempty"`
}

// Accounts is the account file, read again when its mtime changes.
type Accounts struct {
	Path    string
	mu      sync.Mutex
	mtime   time.Time
	checked time.Time
	byID    map[string]account
}

func (a *Accounts) get(id string) (account, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if time.Since(a.checked) > 2*time.Second {
		a.checked = time.Now()
		if st, err := os.Stat(a.Path); err == nil && !st.ModTime().Equal(a.mtime) {
			var f struct {
				Accounts map[string]account `json:"accounts"`
			}
			if b, err := os.ReadFile(a.Path); err == nil && json.Unmarshal(b, &f) == nil {
				a.byID, a.mtime = f.Accounts, st.ModTime()
			}
		}
	}
	acc, ok := a.byID[id]
	return acc, ok
}

func tokenOK(token, wantHex string) bool {
	want, err := hex.DecodeString(wantHex)
	if err != nil || len(want) != sha256.Size || token == "" {
		return false
	}
	got := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(got[:], want) == 1
}

type hello struct {
	T       string `json:"t"`
	V       int    `json:"v"`
	Account string `json:"account"`
	Token   string `json:"token"`
	Host    string `json:"host"`
	Name    string `json:"name"`
}

type control struct {
	T   string `json:"t"`
	Sid uint32 `json:"sid"`
}

type hostConn struct {
	ws       *websocket.Conn
	account  string
	id, name string
	mu       sync.Mutex
	sessions map[uint32]*clientConn
	nextSid  uint32
}

type clientConn struct {
	ws         *websocket.Conn
	sid        uint32
	in, out    atomic.Int64
	hostClosed atomic.Bool
}

// Server is the relay.
type Server struct {
	Accounts *Accounts
	Log      *log.Logger
	Dump     io.Writer       // HEYA_RELAY_DUMP: first 64 bytes of each frame in hex
	Reports  *Reports        // HEYA_RELAY_REPORTS: POST /v1/reports; nil, none
	Cloud    Directory       // HEYA_NODE: /v2/host and /v2/client (v2.go); nil, none
	Node     string          // this node's ID, in the v2 challenge
	Seen     *cloud.LastSeen // v2 devices: when last connected (nil: not kept)

	mu       sync.Mutex
	hosts    map[string]map[string]*hostConn
	sessions map[string]int
	fails    map[string][]time.Time
	dumpMu   sync.Mutex
	v2       map[string]map[*websocket.Conn]struct{} // device ID → its v2 connections
	v2once   sync.Once
}

func short(s string) string {
	if len(s) > 6 {
		return s[:6]
	}
	return s
}

func (s *Server) logf(format string, args ...any) {
	if s.Log != nil {
		s.Log.Printf(format, args...)
	}
}

func (s *Server) dump(dir string, sid uint32, b []byte) {
	if s.Dump == nil {
		return
	}
	s.dumpMu.Lock()
	defer s.dumpMu.Unlock()
	fmt.Fprintf(s.Dump, "%s %s sid=%d len=%d %s\n", time.Now().UTC().Format(time.RFC3339), dir, sid, len(b), hex.EncodeToString(b[:min(64, len(b))]))
}

// Handler serves /v1/host, /v1/client and /healthz, and /v1/reports with
// Reports.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /v1/host", func(w http.ResponseWriter, r *http.Request) { s.accept(w, r, true) })
	mux.HandleFunc("GET /v1/client", func(w http.ResponseWriter, r *http.Request) { s.accept(w, r, false) })
	if s.Reports != nil {
		mux.HandleFunc("POST /v1/reports", s.Reports.serve)
	}
	if s.Cloud != nil {
		s.v2once.Do(func() { go s.watchCloud() })
		mux.HandleFunc("GET /v2/host", func(w http.ResponseWriter, r *http.Request) { s.acceptV2(w, r, roleHost) })
		mux.HandleFunc("GET /v2/client", func(w http.ResponseWriter, r *http.Request) { s.acceptV2(w, r, roleClient) })
		mux.HandleFunc("GET /v3/peer", func(w http.ResponseWriter, r *http.Request) { s.acceptV2(w, r, rolePeer) })
	}
	return mux
}

func remoteIP(r *http.Request) string {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if real := r.Header.Get("X-Real-IP"); real != "" && (ip == "127.0.0.1" || ip == "::1") {
		return real
	}
	return ip
}

func (s *Server) blocked(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fails == nil {
		s.fails = map[string][]time.Time{}
	}
	cut := time.Now().Add(-failWindow)
	kept := s.fails[ip][:0]
	for _, t := range s.fails[ip] {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(s.fails, ip)
	} else {
		s.fails[ip] = kept
	}
	return len(kept) >= failLimit
}

func (s *Server) failed(ip string) {
	s.mu.Lock()
	s.fails[ip] = append(s.fails[ip], time.Now())
	s.mu.Unlock()
}

func writeJSON(ctx context.Context, ws *websocket.Conn, v any) error {
	b, _ := json.Marshal(v)
	return ws.Write(ctx, websocket.MessageText, b)
}

func refuse(ws *websocket.Conn, code string, extra map[string]any) {
	msg := map[string]any{"t": "error", "code": code}
	for k, v := range extra {
		msg[k] = v
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	writeJSON(ctx, ws, msg)
	ws.Close(closeUnauthorized, code)
}

func (s *Server) accept(w http.ResponseWriter, r *http.Request, isHost bool) {
	ip := remoteIP(r)
	if s.blocked(ip) {
		http.Error(w, "rate-limited", http.StatusTooManyRequests)
		return
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	ws.SetReadLimit(MaxFrame + 64)
	ctx, cancel := context.WithTimeout(r.Context(), helloTimeout)
	kind, data, err := ws.Read(ctx)
	cancel()
	var h hello
	if err != nil || kind != websocket.MessageText || json.Unmarshal(data, &h) != nil || h.T != "hello" || h.V != 1 || !idPattern.MatchString(h.Account) {
		refuse(ws, "invalid", nil)
		return
	}
	acc, ok := s.Accounts.get(h.Account)
	want := acc.ClientTokenSha256
	if isHost {
		want = acc.HostTokenSha256
	}
	if !ok || !tokenOK(h.Token, want) {
		s.failed(ip)
		s.logf("refused role=%s account=%s reason=unauthorized", role(isHost), short(h.Account))
		refuse(ws, "unauthorized", nil)
		return
	}
	go s.keepalive(r.Context(), ws)
	if isHost {
		if !idPattern.MatchString(h.Host) || h.Name == "" || utf8.RuneCountInString(h.Name) > 40 {
			refuse(ws, "invalid", nil)
			return
		}
		s.serveHost(ws, h, nil)
	} else {
		if h.Host != "" && !idPattern.MatchString(h.Host) {
			refuse(ws, "invalid", nil)
			return
		}
		s.serveClient(ws, h, func() any { return s.hostList(h.Account) })
	}
}

func role(isHost bool) string {
	if isHost {
		return "host"
	}
	return "client"
}

func (s *Server) keepalive(ctx context.Context, ws *websocket.Conn) {
	t := time.NewTicker(pingEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pctx, cancel := context.WithTimeout(ctx, pongWithin-pingEvery)
			err := ws.Ping(pctx)
			cancel()
			if err != nil {
				ws.CloseNow()
				return
			}
		}
	}
}

func (s *Server) hostList(account string) []map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := []map[string]string{}
	for _, h := range s.hosts[account] {
		list = append(list, map[string]string{"id": h.id, "name": h.name})
	}
	return list
}

// serveHost runs a host connection; ready (v2) runs once it is registered
// and has been told ready.
func (s *Server) serveHost(ws *websocket.Conn, h hello, ready func()) {
	hc := &hostConn{ws: ws, account: h.Account, id: h.Host, name: h.Name, sessions: map[uint32]*clientConn{}}
	s.mu.Lock()
	if s.hosts == nil {
		s.hosts = map[string]map[string]*hostConn{}
	}
	byID := s.hosts[h.Account]
	if byID == nil {
		byID = map[string]*hostConn{}
		s.hosts[h.Account] = byID
	}
	old := byID[h.Host]
	if old == nil && len(byID) >= MaxHosts {
		s.mu.Unlock()
		refuse(ws, "limit", nil)
		return
	}
	byID[h.Host] = hc
	s.mu.Unlock()
	if old != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		writeJSON(ctx, old.ws, map[string]any{"t": "error", "code": "replaced"})
		cancel()
		old.ws.Close(closeReplaced, "replaced")
		s.logf("host replaced account=%s host=%s", short(h.Account), short(h.Host))
	}
	ctx := context.Background()
	if err := writeJSON(ctx, ws, map[string]any{"t": "ready"}); err != nil {
		s.dropHost(hc)
		return
	}
	s.logf("host up account=%s host=%s name=%q", short(h.Account), short(h.Host), h.Name)
	if ready != nil {
		ready()
	}
	for {
		kind, data, err := ws.Read(ctx)
		if err != nil {
			break
		}
		if kind == websocket.MessageText {
			var c control
			if json.Unmarshal(data, &c) != nil {
				continue
			}
			switch c.T {
			case "close":
				hc.mu.Lock()
				cc := hc.sessions[c.Sid]
				hc.mu.Unlock()
				if cc != nil {
					cc.hostClosed.Store(true)
					cc.ws.Close(websocket.StatusNormalClosure, "host closed")
				}
			case "ping":
				writeJSON(ctx, ws, map[string]any{"t": "pong"})
			case "push":
				writeJSON(ctx, ws, map[string]any{"t": "error", "code": "unsupported"})
			}
			continue
		}
		if len(data) < 4 {
			continue
		}
		sid := binary.BigEndian.Uint32(data)
		hc.mu.Lock()
		cc := hc.sessions[sid]
		hc.mu.Unlock()
		if cc == nil {
			continue
		}
		s.dump("h2c", sid, data[4:])
		cc.out.Add(int64(len(data) - 4))
		wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		if err := cc.ws.Write(wctx, websocket.MessageBinary, data[4:]); err != nil {
			cc.ws.CloseNow()
		}
		cancel()
	}
	s.dropHost(hc)
}

func (s *Server) dropHost(hc *hostConn) {
	s.mu.Lock()
	if s.hosts[hc.account][hc.id] == hc {
		delete(s.hosts[hc.account], hc.id)
		if len(s.hosts[hc.account]) == 0 {
			delete(s.hosts, hc.account)
		}
	}
	s.mu.Unlock()
	hc.mu.Lock()
	sessions := hc.sessions
	hc.sessions = map[uint32]*clientConn{}
	hc.mu.Unlock()
	for _, cc := range sessions {
		cc.ws.Close(CloseHostGone, "host gone")
	}
	hc.ws.CloseNow()
	s.logf("host down account=%s host=%s sessions=%d", short(hc.account), short(hc.id), len(sessions))
}

// serveClient runs a client connection; hosts gives the "hosts" field of
// ready and host-offline (v1: online hosts; v2: all hosts with keys).
func (s *Server) serveClient(ws *websocket.Conn, h hello, hosts func() any) {
	ctx := context.Background()
	if h.Host == "" {
		writeJSON(ctx, ws, map[string]any{"t": "ready", "hosts": hosts()})
		ws.Close(websocket.StatusNormalClosure, "")
		return
	}
	s.mu.Lock()
	hc := s.hosts[h.Account][h.Host]
	if hc != nil && s.sessions[h.Account] >= MaxSessions {
		s.mu.Unlock()
		refuse(ws, "limit", nil)
		return
	}
	if hc != nil {
		if s.sessions == nil {
			s.sessions = map[string]int{}
		}
		s.sessions[h.Account]++
	}
	s.mu.Unlock()
	if hc == nil {
		refuse(ws, "host-offline", map[string]any{"hosts": hosts()})
		return
	}
	defer func() {
		s.mu.Lock()
		s.sessions[h.Account]--
		if s.sessions[h.Account] <= 0 {
			delete(s.sessions, h.Account)
		}
		s.mu.Unlock()
	}()
	hc.mu.Lock()
	hc.nextSid++
	cc := &clientConn{ws: ws, sid: hc.nextSid}
	hc.sessions[cc.sid] = cc
	hc.mu.Unlock()
	started := time.Now()
	if err := writeJSON(ctx, hc.ws, control{T: "open", Sid: cc.sid}); err != nil {
		ws.Close(CloseHostGone, "host gone")
		return
	}
	if err := writeJSON(ctx, ws, map[string]any{"t": "ready", "hosts": hosts()}); err != nil {
		cc.ws.CloseNow()
	}
	prefix := make([]byte, 4)
	binary.BigEndian.PutUint32(prefix, cc.sid)
	for {
		kind, data, err := ws.Read(ctx)
		if err != nil {
			break
		}
		if kind != websocket.MessageBinary {
			continue
		}
		s.dump("c2h", cc.sid, data)
		cc.in.Add(int64(len(data)))
		wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err = hc.ws.Write(wctx, websocket.MessageBinary, append(append(make([]byte, 0, 4+len(data)), prefix...), data...))
		cancel()
		if err != nil {
			break
		}
	}
	hc.mu.Lock()
	_, still := hc.sessions[cc.sid]
	delete(hc.sessions, cc.sid)
	hc.mu.Unlock()
	if still && !cc.hostClosed.Load() {
		writeJSON(ctx, hc.ws, control{T: "close", Sid: cc.sid})
	}
	ws.CloseNow()
	s.logf("session end account=%s host=%s sid=%d in=%d out=%d secs=%d", short(h.Account), short(h.Host), cc.sid, cc.in.Load(), cc.out.Load(), int(time.Since(started).Seconds()))
}
