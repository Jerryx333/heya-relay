package relay

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"time"

	"github.com/coder/websocket"

	"heya-relay/cloud"
)

// Directory is all the relay sees of the cloud account layer: who a device
// is, an account's roster, and which accounts changed. *cloud.Store is one.
type Directory interface {
	Device(id cloud.DeviceID) (cloud.Device, bool)
	Devices(acc cloud.AccountID) []cloud.Device
	Watch() (<-chan struct{}, func() []cloud.AccountID)
}

const closeRevoked = 4003

// closeMoved: the host's account was merged into another; it dials again
// and is then found under the account it is now in.
const closeMoved = 4005

type helloV2 struct {
	T      string `json:"t"`
	V      int    `json:"v"`
	Device string `json:"device"`
	Sig    string `json:"sig"`
	Host   string `json:"host"`
}

// ChallengeMessage is what a device signs to open a v2 connection: the
// node and a fresh challenge, so a hello can be used once, on one node.
func ChallengeMessage(node, challenge, role string) []byte {
	return []byte("heya-relay-v2\n" + node + "\n" + challenge + "\n" + role)
}

// The three ways a device opens a v2-style connection. A peer is one of the
// account's hosts opening a session to another of them (/v3/peer):
// it signs as itself, with its own role in the challenge, and is then served
// exactly like a client — the target host sees a session and checks, in its
// own HTTP layer, who is calling.
type v2Role string

const (
	roleHost   v2Role = "host"
	roleClient v2Role = "client"
	rolePeer   v2Role = "peer"
)

// acceptV2: /v2/host, /v2/client and /v3/peer. The first layer authenticates
// the device by its own key; the second and third layers are v1's unchanged.
func (s *Server) acceptV2(w http.ResponseWriter, r *http.Request, as v2Role) {
	isHost := as == roleHost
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
	nb := make([]byte, 32)
	rand.Read(nb)
	challenge := base64.RawURLEncoding.EncodeToString(nb)
	ctx, cancel := context.WithTimeout(r.Context(), helloTimeout)
	defer cancel()
	if writeJSON(ctx, ws, map[string]any{"t": "challenge", "n": challenge, "node": s.Node}) != nil {
		ws.CloseNow()
		return
	}
	kind, data, err := ws.Read(ctx)
	var h helloV2
	if err != nil || kind != websocket.MessageText || json.Unmarshal(data, &h) != nil || h.T != "hello" || h.V != 2 {
		refuse(ws, "invalid", nil)
		return
	}
	role, want := string(as), cloud.KindClient
	if as != roleClient {
		want = cloud.KindHost
	}
	dev, ok := s.Cloud.Device(cloud.DeviceID(h.Device))
	sig, serr := base64.StdEncoding.DecodeString(h.Sig)
	if !ok || serr != nil || dev.Kind != want || !cloud.VerifySig(dev.Key, ChallengeMessage(s.Node, challenge, role), sig) {
		s.failed(ip)
		s.logf("refused role=%s v=2 device=%s reason=unauthorized", role, short(h.Device))
		refuse(ws, "unauthorized", nil)
		return
	}
	if dev.Revoked != nil {
		refuse(ws, "revoked", nil)
		return
	}
	acc := string(dev.Account)
	if !s.trackV2(dev.ID, ws) {
		return
	}
	s.Seen.Touch(dev.ID)
	defer s.Seen.Touch(dev.ID)
	defer s.untrackV2(dev.ID, ws)
	// re-check after registering: a revoke that landed between the lookup
	// and trackV2 would otherwise miss this connection
	if d, _ := s.Cloud.Device(dev.ID); d.Revoked != nil {
		refuse(ws, "revoked", nil)
		return
	}
	go s.keepalive(r.Context(), ws)
	if isHost {
		s.serveHost(ws, hello{Account: acc, Host: string(dev.ID), Name: dev.Name}, func() {
			s.sendRoster(ws, dev.Account)
		})
		return
	}
	// A peer must name another host of its own account; a client may name none.
	if as == rolePeer && (h.Host == "" || h.Host == string(dev.ID)) {
		refuse(ws, "invalid", nil)
		return
	}
	if h.Host != "" {
		if hd, ok := s.Cloud.Device(cloud.DeviceID(h.Host)); !ok || hd.Account != dev.Account || hd.Kind != cloud.KindHost || hd.Revoked != nil {
			refuse(ws, "host-offline", map[string]any{"hosts": s.hostsV2(dev.Account)})
			return
		}
	}
	s.serveClient(ws, hello{Account: acc, Host: h.Host}, func() any { return s.hostsV2(dev.Account) })
}

func (s *Server) trackV2(id cloud.DeviceID, ws *websocket.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.v2 == nil {
		s.v2 = map[string]map[*websocket.Conn]struct{}{}
	}
	set := s.v2[string(id)]
	if set == nil {
		set = map[*websocket.Conn]struct{}{}
		s.v2[string(id)] = set
	}
	if len(set) >= MaxSessions {
		go refuse(ws, "limit", nil)
		return false
	}
	set[ws] = struct{}{}
	return true
}

func (s *Server) untrackV2(id cloud.DeviceID, ws *websocket.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.v2[string(id)], ws)
	if len(s.v2[string(id)]) == 0 {
		delete(s.v2, string(id))
	}
}

// LiveV2 lists the devices with a v2 connection open now.
func (s *Server) LiveV2() []cloud.DeviceID {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]cloud.DeviceID, 0, len(s.v2))
	for id := range s.v2 {
		out = append(out, cloud.DeviceID(id))
	}
	return out
}

type hostView struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	HostKey string `json:"hostKey"`
	Online  bool   `json:"online"`
}

// hostsV2: every live host of the account, online here or not, with its
// X25519 key (the App pins it the first time, design §2.4).
func (s *Server) hostsV2(acc cloud.AccountID) []hostView {
	out := []hostView{}
	for _, d := range s.Cloud.Devices(acc) {
		if d.Kind == cloud.KindHost && d.Revoked == nil {
			out = append(out, hostView{ID: string(d.ID), Name: d.Name, HostKey: base64.StdEncoding.EncodeToString(d.HostKey), Online: s.Online(acc, d.ID)})
		}
	}
	return out
}

// Online reports whether a v2 host is connected to this node.
func (s *Server) Online(acc cloud.AccountID, id cloud.DeviceID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hosts[string(acc)][string(id)] != nil
}

type rosterEntry struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Key     string `json:"key"`
	Revoked bool   `json:"revoked"`
}

// roster is the account's full device list, tombstones included: pal
// revokes only on an explicit revoked:true, never on absence (design §2.3).
func (s *Server) roster(acc cloud.AccountID) map[string]any {
	list := []rosterEntry{}
	for _, d := range s.Cloud.Devices(acc) {
		list = append(list, rosterEntry{ID: string(d.ID), Kind: string(d.Kind), Name: d.Name,
			Key: base64.StdEncoding.EncodeToString(d.Key), Revoked: d.Revoked != nil})
	}
	return map[string]any{"t": "devices", "devices": list}
}

func (s *Server) sendRoster(ws *websocket.Conn, acc cloud.AccountID) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	writeJSON(ctx, ws, s.roster(acc))
}

// watchCloud: on every directory change, close revoked devices'
// connections and send the account's hosts the new roster.
func (s *Server) watchCloud() {
	ch, drain := s.Cloud.Watch()
	for range ch {
		for _, acc := range drain() {
			devs := s.Cloud.Devices(acc)
			var kill []*websocket.Conn
			s.mu.Lock()
			for _, d := range devs {
				if d.Revoked != nil {
					for ws := range s.v2[string(d.ID)] {
						kill = append(kill, ws)
					}
				}
			}
			var hosts, moved []*websocket.Conn
			for _, hc := range s.hosts[string(acc)] {
				if d, ok := s.Cloud.Device(cloud.DeviceID(hc.id)); ok && string(d.Account) != string(acc) {
					moved = append(moved, hc.ws)
					continue
				}
				hosts = append(hosts, hc.ws)
			}
			s.mu.Unlock()
			for _, ws := range moved {
				ws.Close(closeMoved, "account merged")
			}
			if len(moved) > 0 {
				s.logf("moved account=%s hosts=%d", short(string(acc)), len(moved))
			}
			for _, ws := range kill {
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					writeJSON(ctx, ws, map[string]any{"t": "error", "code": "revoked"})
					cancel()
					ws.Close(closeRevoked, "revoked")
				}()
			}
			if len(kill) > 0 {
				s.logf("revoked account=%s connections=%d", short(string(acc)), len(kill))
			}
			for _, ws := range hosts {
				go s.sendRoster(ws, acc)
			}
		}
	}
}
