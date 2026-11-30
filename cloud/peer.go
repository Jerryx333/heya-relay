package cloud

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Peer copies ops between the two nodes. Each node pulls the other's ops
// (long poll); with Push the node also posts its own ops to the other, so
// one node can synchronize both even when it alone can initiate requests.
// Requests carry an HMAC of a shared secret.
type Peer struct {
	Self, Other NodeID
	URL         string // the other node, https://relay.example.com
	Secret      []byte
	Store       *Store
	Push        bool
	Client      *http.Client
	Log         func(format string, args ...any)
	Wait        time.Duration // long-poll hold; default 25 s
}

const (
	peerWindow = 60 * time.Second
	peerBatch  = 1000
	peerMax    = 8 << 20
)

func (p *Peer) logf(format string, args ...any) {
	if p.Log != nil {
		p.Log(format, args...)
	}
}

func (p *Peer) client() *http.Client {
	if p.Client != nil {
		return p.Client
	}
	return &http.Client{Timeout: 60 * time.Second}
}

func (p *Peer) wait() time.Duration {
	if p.Wait > 0 {
		return p.Wait
	}
	return 25 * time.Second
}

func peerMAC(secret []byte, from NodeID, method, uri, ts string, body []byte) string {
	sum := sha256.Sum256(body)
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("heya-peer-v1\n" + string(from) + "\n" + method + "\n" + uri + "\n" + ts + "\n" + hex.EncodeToString(sum[:])))
	return hex.EncodeToString(m.Sum(nil))
}

func (p *Peer) authorized(r *http.Request, body []byte) bool {
	ts := r.Header.Get("X-Heya-Peer-Time")
	ms, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || NodeID(r.Header.Get("X-Heya-Peer")) != p.Other {
		return false
	}
	if d := time.Since(time.UnixMilli(ms)); d > peerWindow || d < -peerWindow {
		return false
	}
	want := peerMAC(p.Secret, p.Other, r.Method, r.URL.RequestURI(), ts, body)
	return hmac.Equal([]byte(want), []byte(r.Header.Get("X-Heya-Peer-Sig")))
}

type pullReply struct {
	Ops     []Op   `json:"ops"`
	Current uint32 `json:"current"`
}

// ServePull: GET /v1/peer/ops?node=&epoch=&after=&wait=1 (or ?all=1).
func (p *Peer) ServePull(w http.ResponseWriter, r *http.Request) {
	if !p.authorized(r, nil) {
		http.Error(w, "unauthorized", 401)
		return
	}
	q := r.URL.Query()
	if q.Get("all") == "1" { // paged by position in the log, which only grows
		from, _ := strconv.Atoi(q.Get("from"))
		ops := p.Store.AllOps()
		if from < 0 || from > len(ops) {
			from = len(ops)
		}
		reply(w, 200, pullReply{Ops: ops[from:min(len(ops), from+peerBatch)]})
		return
	}
	node := NodeID(q.Get("node"))
	epoch, _ := strconv.ParseUint(q.Get("epoch"), 10, 32)
	after, _ := strconv.ParseUint(q.Get("after"), 10, 64)
	deadline := time.After(p.wait())
	for {
		changed := p.Store.Changed() // take it before reading, so no change slips between
		ops, current := p.Store.OpsAfter(node, uint32(epoch), after, peerBatch)
		if len(ops) > 0 || current != uint32(epoch) || q.Get("wait") != "1" {
			reply(w, 200, pullReply{Ops: ops, Current: current})
			return
		}
		select {
		case <-changed:
		case <-deadline:
			reply(w, 200, pullReply{Ops: []Op{}, Current: current})
			return
		case <-r.Context().Done():
			return
		}
	}
}

type pushReply struct {
	Seen uint64 `json:"seen"`
}

// ServePush: POST /v1/peer/ops {"epoch":E,"ops":[…]} from Other; replies
// with how far this node has Other's epoch E, gap or not.
func (p *Peer) ServePush(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, peerMax))
	if err != nil {
		http.Error(w, "too large", 413)
		return
	}
	if !p.authorized(r, body) {
		http.Error(w, "unauthorized", 401)
		return
	}
	var in struct {
		Epoch uint32 `json:"epoch"`
		Ops   []Op   `json:"ops"`
	}
	if json.Unmarshal(body, &in) != nil {
		http.Error(w, "invalid", 400)
		return
	}
	for _, op := range in.Ops {
		if op.Node != p.Other { // a peer only speaks for itself
			http.Error(w, "invalid", 400)
			return
		}
	}
	var gap *GapError
	if err := p.Store.ApplyRemote(in.Ops); err != nil && !errors.As(err, &gap) {
		http.Error(w, "store", 500)
		p.logf("peer: push from %s: %v", p.Other, err)
		return
	}
	reply(w, 200, pushReply{Seen: p.Store.Seen(p.Other, in.Epoch)})
}

func (p *Peer) do(ctx context.Context, method, path string, body []byte, out any) error {
	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
	req, err := http.NewRequestWithContext(ctx, method, p.URL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("X-Heya-Peer", string(p.Self))
	req.Header.Set("X-Heya-Peer-Time", ts)
	req.Header.Set("X-Heya-Peer-Sig", peerMAC(p.Secret, p.Self, method, req.URL.RequestURI(), ts, body))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("peer %s: %s", path, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, peerMax)).Decode(out)
}

// FetchAll gets the other node's whole log (for Store.Rebuild), a page at
// a time so no reply passes the size limit (codex-sol 评审 #2).
func (p *Peer) FetchAll(ctx context.Context) ([]Op, error) {
	var all []Op
	for {
		var out pullReply
		if err := p.do(ctx, "GET", "/v1/peer/ops?all=1&from="+strconv.Itoa(len(all)), nil, &out); err != nil {
			return nil, err
		}
		all = append(all, out.Ops...)
		if len(out.Ops) < peerBatch {
			return all, nil
		}
	}
}

// Run pulls (and with Push, pushes) until ctx ends.
func (p *Peer) Run(ctx context.Context) {
	go p.loop(ctx, "pull", p.pullOnce)
	if p.Push {
		go p.loop(ctx, "push", p.pushOnce)
	}
	<-ctx.Done()
}

func (p *Peer) loop(ctx context.Context, name string, once func(context.Context) error) {
	backoff := time.Second
	for ctx.Err() == nil {
		if err := once(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			p.logf("peer: %s %s: %v (retry in %s)", name, p.Other, err, backoff)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		backoff = time.Second
	}
}

// pullOnce asks for the other node's ops after what we have.
func (p *Peer) pullOnce(ctx context.Context) error {
	epoch := p.Store.MaxEpoch(p.Other)
	after := p.Store.Seen(p.Other, epoch)
	q := url.Values{"node": {string(p.Other)}, "epoch": {strconv.FormatUint(uint64(epoch), 10)},
		"after": {strconv.FormatUint(after, 10)}, "wait": {"1"}}
	var out pullReply
	if err := p.do(ctx, "GET", "/v1/peer/ops?"+q.Encode(), nil, &out); err != nil {
		return err
	}
	if len(out.Ops) > 0 {
		return p.Store.ApplyRemote(out.Ops)
	}
	if out.Current > epoch {
		// the other node rebuilt: start its new epoch from 0. An empty
		// apply does not record the epoch, so pull it directly.
		q.Set("epoch", strconv.FormatUint(uint64(out.Current), 10))
		q.Set("after", "0")
		q.Set("wait", "0")
		var next pullReply
		if err := p.do(ctx, "GET", "/v1/peer/ops?"+q.Encode(), nil, &next); err != nil {
			return err
		}
		if len(next.Ops) == 0 {
			// nothing written there yet; wait for a change here or there
			select {
			case <-ctx.Done():
			case <-time.After(p.wait()):
			}
			return nil
		}
		return p.Store.ApplyRemote(next.Ops)
	}
	return nil
}

// pushOnce posts our ops the other node does not have yet; with nothing to
// send it waits for a local change.
func (p *Peer) pushOnce(ctx context.Context) error {
	epoch := p.Store.Epoch()
	var seen pushReply
	b, _ := json.Marshal(map[string]any{"epoch": epoch, "ops": []Op{}})
	if err := p.do(ctx, "POST", "/v1/peer/ops", b, &seen); err != nil {
		return err
	}
	for ctx.Err() == nil {
		changed := p.Store.Changed()
		ops, _ := p.Store.OpsAfter(p.Self, epoch, seen.Seen, peerBatch)
		if len(ops) == 0 {
			select {
			case <-ctx.Done():
				return nil
			case <-changed:
				continue
			case <-time.After(p.wait()):
				return nil // re-ask what they have now and then
			}
		}
		b, _ := json.Marshal(map[string]any{"epoch": epoch, "ops": ops})
		if err := p.do(ctx, "POST", "/v1/peer/ops", b, &seen); err != nil {
			return err
		}
	}
	return nil
}
