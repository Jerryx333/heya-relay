package cloud

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Profile is durable; absent profiles are unnamed and hidden.
type Profile struct {
	Account AccountID `json:"account"`
	Name    string    `json:"name"`
	Named   bool      `json:"named"`
	Hidden  bool      `json:"hidden"`
	// NoThrows is not taking things thrown; the zero value takes them.
	NoThrows bool `json:"noThrows,omitempty"`
}
type profileReg struct {
	Profile
	at HLC
}

func validName(s string) bool {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) < 1 || utf8.RuneCountInString(s) > 20 {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return false
		}
	}
	return true
}
func (s *Store) circleProfile(acc AccountID) Profile {
	if p, ok := s.profiles[acc]; ok {
		return p.Profile
	}
	return Profile{Account: acc, Hidden: true}
}

// Caller holds Store.mu. Profile changes use the same HLC LWW rule as device names.
func (s *Store) applyProfile(op Op) {
	var p Profile
	if json.Unmarshal(op.Body, &p) != nil || p.Account == "" || (p.Named && !validName(p.Name)) || (!p.Named && (p.Name != "" || !p.Hidden)) {
		return
	}
	if old, ok := s.profiles[p.Account]; ok && !old.at.Less(op.At) {
		return
	}
	if s.profiles == nil {
		s.profiles = map[AccountID]profileReg{}
	}
	s.profiles[p.Account] = profileReg{p, op.At}
	if p.Hidden {
		for _, c := range s.circles {
			c.clear(p.Account)
		}
	} else if p.NoThrows { // the other node's op too: what waited goes, not to come back when taking again
		for _, c := range s.circles {
			c.clearInbox(p.Account)
		}
	}
}

// Activity is volatile, never written to ops or lastseen. No course data is accepted.
type Activity struct {
	Account AccountID `json:"account"`
	App     string    `json:"app"`
	Active  bool      `json:"active"`
	Day     int32     `json:"day"`
	Today   int32     `json:"today"`
	Streak  int32     `json:"streak"`
	Seq     int64     `json:"seq"`
	At      int64     `json:"at"`
}
type Circle struct {
	Store *Store
	Peer  *Peer
	mu    sync.Mutex                     // when both locks are needed, Store.mu always comes first
	here  map[AccountID]map[string]int64 // last here=1 (a page open with input), unix ms
	away  map[AccountID]map[string]int64 // last here=2 (page open but idle/locked), unix ms; never refreshes here
	input map[AccountID]map[string]int64 // last keyboard/mouse input: report time minus the reported idle, unix ms (Seen)
	act   map[AccountID]map[string]Activity
	// herePath keeps here, away and input on disk (circle_here.go); hereDirty is a change not written yet.
	herePath  string
	hereDirty bool
	hereWrite sync.Mutex // one FlushHere at a time: they share the .tmp file
	// inbox is circle_throw.go's.
	inbox map[AccountID][]Throw
	key   []byte
	now   func() time.Time
}

// NewCircle uses the peer shared secret for public keys. Standalone nodes use
// the stable cluster key instead; switching key configuration changes public keys.
func NewCircle(s *Store, p *Peer, key []byte) *Circle {
	c := &Circle{Store: s, Peer: p, key: append([]byte(nil), key...), now: time.Now}
	c.clearAll()
	s.mu.Lock()
	s.circles = append(s.circles, c)
	s.mu.Unlock()
	return c
}
func (c *Circle) clearAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.act = map[AccountID]map[string]Activity{}
	c.here = map[AccountID]map[string]int64{}
	c.away = map[AccountID]map[string]int64{}
	c.input = map[AccountID]map[string]int64{}
	// An interrupted rebuild clears local presence. The pushing node restores
	// peer presence on its next pull. Its peer receives fresh updates.
	c.hereDirty = true
	c.inbox = map[AccountID][]Throw{}
}
func (c *Circle) clear(a AccountID) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.act, a)
	delete(c.here, a)
	delete(c.away, a)
	delete(c.input, a)
	c.hereDirty = true
	delete(c.inbox, a)
}
func (c *Circle) publicKey(a AccountID) string {
	m := hmac.New(sha256.New, c.key)
	m.Write([]byte(a))
	return hex.EncodeToString(m.Sum(nil))[:12]
}

var circleApp = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

func validActivity(a Activity) bool {
	day := strconv.Itoa(int(a.Day))
	d, e := time.Parse("20060102", day)
	return circleApp.MatchString(a.App) && e == nil && d.Format("20060102") == day && a.Today >= 0 && a.Today <= 100000 && a.Streak >= 0 && a.Streak <= 100000
}
func circleDecode(b []byte, v any) bool {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	return d.Decode(v) == nil && d.Decode(new(any)) == io.EOF
}
func circleInvalid(w http.ResponseWriter) { reply(w, 400, map[string]string{"error": "invalid"}) }

type circleUpdate struct {
	Account  AccountID  `json:"account"`
	Activity *Activity  `json:"activity,omitempty"`
	App      string     `json:"app,omitempty"`
	Here     int64      `json:"here,omitempty"`
	Away     int64      `json:"away,omitempty"`  // here=2: page open but idle/locked; does not refresh here
	Input    int64      `json:"input,omitempty"` // last input time (report time minus idle)
	Clear    bool       `json:"clear,omitempty"`
	Throw    *Throw     `json:"throw,omitempty"`
	Seen     *throwSeen `json:"seen,omitempty"`
}

// validUpdate is what a peer may send: a clear, activity, here, away, throw or receipt of the account's.
func validUpdate(u circleUpdate) bool {
	if u.Account == "" {
		return false
	}
	if u.Clear {
		return true
	}
	if u.Activity == nil && u.Here == 0 && u.Away == 0 && u.Input == 0 && u.Throw == nil && u.Seen == nil {
		return false
	}
	return (u.Activity == nil || (u.Activity.Account == u.Account && validActivity(*u.Activity))) &&
		(u.Here == 0 || circleApp.MatchString(u.App)) && (u.Away == 0 || circleApp.MatchString(u.App)) &&
		(u.Input == 0 || circleApp.MatchString(u.App)) &&
		(u.Throw == nil || (u.Throw.From == u.Account && validThrow(*u.Throw))) &&
		(u.Seen == nil || (u.Seen.To == u.Account && circleApp.MatchString(u.App) && u.Seen.At > 0 && len(u.Seen.IDs) <= throwInbox))
}

// merge drops hidden/disabled updates, including delayed peer updates. Hidden
// reports are accepted with 204 but discarded, rather than retained invisibly.
func (c *Circle) merge(u circleUpdate) bool {
	c.Store.mu.Lock()
	defer c.Store.mu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if u.Clear {
		delete(c.act, u.Account)
		delete(c.here, u.Account)
		delete(c.away, u.Account)
		delete(c.input, u.Account)
		c.hereDirty = true
		delete(c.inbox, u.Account)
		return true
	}
	if u.Throw != nil {
		return c.mergeThrow(*u.Throw, c.now().UnixMilli())
	}
	if u.Seen != nil {
		return c.mergeSeen(u.App, *u.Seen, c.now().UnixMilli())
	}
	if c.Store.accounts[u.Account] == nil || c.Store.disabled(u.Account) || c.Store.circleProfile(u.Account).Hidden {
		return false
	}
	if a := u.Activity; a != nil {
		if c.act[u.Account] == nil {
			c.act[u.Account] = map[string]Activity{}
		}
		old, ok := c.act[u.Account][a.App]
		if ok && a.Seq <= old.Seq {
			return false
		}
		c.act[u.Account][a.App] = *a
	}
	// Every time only moves forward, so updates merge in any order, forwarded or
	// pulled.
	for _, f := range []struct {
		m map[AccountID]map[string]int64
		t int64
	}{{c.here, u.Here}, {c.away, u.Away}, {c.input, u.Input}} {
		if f.t == 0 {
			continue
		}
		if f.m[u.Account] == nil {
			f.m[u.Account] = map[string]int64{}
		}
		if f.t > f.m[u.Account][u.App] {
			f.m[u.Account][u.App] = f.t
			c.hereDirty = true
		}
	}
	return true
}

// forward sends an update to the other node at once. Only the pushing node
// (HEYA_PEER_PUSH=1) sends updates. It also pulls the other node's state
// every few seconds with RunPull.
func (c *Circle) forward(u circleUpdate) {
	if c.Peer == nil || !c.Peer.Push {
		return
	}
	b, _ := json.Marshal(u)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var out struct{}
		if err := c.Peer.do(ctx, "POST", "/v1/peer/circle", b, &out); err != nil {
			c.Peer.logf("circle: peer forward: %v", err)
		}
	}()
}
func (c *Circle) report(w http.ResponseWriter, r *http.Request, by Device, body []byte) {
	// Keep account and receipt time out of the public input shape.
	var in struct {
		App    string `json:"app"`
		Active bool   `json:"active"`
		Day    int32  `json:"day"`
		Today  int32  `json:"today"`
		Streak int32  `json:"streak"`
		Seq    int64  `json:"seq"`
	}
	if !circleDecode(body, &in) {
		circleInvalid(w)
		return
	}
	a := Activity{by.Account, in.App, in.Active, in.Day, in.Today, in.Streak, in.Seq, c.now().UnixMilli()}
	if !validActivity(a) {
		circleInvalid(w)
		return
	}
	u := circleUpdate{Account: by.Account, Activity: &a}
	if c.merge(u) {
		c.forward(u)
	}
	reply(w, 204, nil)
}
func (c *Circle) profile(w http.ResponseWriter, r *http.Request, by Device, body []byte) {
	var in struct {
		Name   *string `json:"name"`
		Hidden *bool   `json:"hidden"`
		Throws *bool   `json:"throws"`
	}
	if !circleDecode(body, &in) || (in.Name != nil && !validName(*in.Name)) {
		circleInvalid(w)
		return
	}
	c.Store.mu.Lock()
	p := c.Store.circleProfile(by.Account)
	if in.Name != nil {
		p.Name = *in.Name
		p.Named = true
	}
	if in.Hidden != nil {
		p.Hidden = *in.Hidden
	}
	if in.Throws != nil {
		p.NoThrows = !*in.Throws
	}
	// An unnamed account cannot become visible.
	if !p.Named {
		p.Hidden = true
	}
	var err error
	_, err = c.Store.commit("profile.set", p)
	if err == nil && p.Hidden {
		c.clear(by.Account)
	} else if err == nil && p.NoThrows {
		c.clearInbox(by.Account)
	}
	c.Store.mu.Unlock()
	if err != nil {
		reply(w, 500, map[string]string{"error": "store"})
		return
	}
	if p.Hidden {
		c.forward(circleUpdate{Account: by.Account, Clear: true})
	}
	reply(w, 204, nil)
}

type PeerView struct {
	Key    string         `json:"key"`
	Name   string         `json:"name"`
	Online bool           `json:"online"`
	Active bool           `json:"active"`
	Today  int32          `json:"today"`
	Streak int32          `json:"streak"`
	Gifts  map[string]int `json:"gifts,omitempty"`
	// Seen is when the page was last open with input (unix ms); absent: not since this node kept it.
	Seen int64 `json:"seen,omitempty"`
	// Away is true when the page is open but idle/locked (here=2 within 90 s).
	Away bool `json:"away,omitempty"`
}
type CircleView struct {
	Me struct {
		Key    string         `json:"key"`
		Name   string         `json:"name"`
		Hidden bool           `json:"hidden"`
		Named  bool           `json:"named"`
		Throws bool           `json:"throws"`
		Gifts  map[string]int `json:"gifts,omitempty"`
	} `json:"me"`
	Peers []PeerView `json:"peers"`
}

func (c *Circle) view(w http.ResponseWriter, r *http.Request, by Device, _ []byte) {
	app := r.URL.Query().Get("app")
	if !circleApp.MatchString(app) {
		circleInvalid(w)
		return
	}
	now := c.now()
	// idle is seconds since the last keyboard/mouse input. A here=1 without it
	// (older clients, phones) counts the report time as the last input; a
	// here=2 without it says nothing about input, so it leaves Seen alone.
	input, hasIdle := now.UnixMilli(), false
	if idle, err := strconv.Atoi(r.URL.Query().Get("idle")); err == nil && idle >= 0 && idle <= 86400 {
		input, hasIdle = input-int64(idle)*1000, true
	}
	var u circleUpdate
	switch r.URL.Query().Get("here") {
	case "1": // page open with input
		u = circleUpdate{Account: by.Account, App: app, Here: now.UnixMilli(), Input: input}
	case "2": // page open but idle/locked: record away, leave here alone
		u = circleUpdate{Account: by.Account, App: app, Away: now.UnixMilli()}
		if hasIdle {
			u.Input = input
		}
	}
	if u.Account != "" && c.merge(u) {
		c.forward(u)
	}
	c.Store.mu.Lock()
	c.mu.Lock()
	p := c.Store.circleProfile(by.Account)
	v := CircleView{Peers: []PeerView{}}
	v.Me.Key, v.Me.Name, v.Me.Hidden, v.Me.Named, v.Me.Throws = c.publicKey(by.Account), p.Name, p.Hidden, p.Named, !p.NoThrows
	v.Me.Gifts = c.gifts(by.Account, app, now.UnixMilli())
	// Publisher timezone is unknown. Approximate its today by zeroing dates
	// older than server UTC date minus one day (not at server local midnight).
	cutoff, _ := strconv.Atoi(now.UTC().AddDate(0, 0, -1).Format("20060102"))
	for acc := range c.Store.accounts {
		p := c.Store.circleProfile(acc)
		if acc == by.Account || p.Hidden || c.Store.disabled(acc) || c.Store.canon(acc) != acc {
			continue
		}
		a := c.act[acc][app]
		here := c.here[acc][app]
		away := c.away[acc][app]
		// The newer of here and away says which; either expires after 90 s.
		online := here > away && now.UnixMilli()-here <= 90000
		isAway := away != 0 && away >= here && now.UnixMilli()-away <= 90000
		seen := c.input[acc][app]
		if seen == 0 {
			seen = here // fallback for older presence records
		}
		today := a.Today
		if int(a.Day) < cutoff {
			today = 0
		}
		v.Peers = append(v.Peers, PeerView{Key: c.publicKey(acc), Name: p.Name, Online: online,
			Active: a.Active && now.UnixMilli()-a.At <= 180000, Today: today, Streak: a.Streak,
			Gifts: c.gifts(acc, app, now.UnixMilli()), Seen: seen, Away: isAway})
	}
	c.mu.Unlock()
	c.Store.mu.Unlock()
	sort.Slice(v.Peers, func(i, j int) bool {
		a, b := v.Peers[i], v.Peers[j]
		// Online, then away, then offline; names break ties.
		if a.Online != b.Online {
			return a.Online
		}
		if a.Away != b.Away {
			return a.Away
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Key < b.Key
	})
	reply(w, 200, v)
}
func (c *Circle) servePeer(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	b, ok := readBody(w, r)
	if !ok {
		return
	}
	if c.Peer == nil || !c.Peer.authorized(r, b) {
		reply(w, 401, map[string]string{"error": "unauthorized"})
		return
	}
	var u circleUpdate
	if !circleDecode(b, &u) || !validUpdate(u) {
		circleInvalid(w)
		return
	}
	c.merge(u)
	reply(w, 200, struct{}{})
}

// snapshot is everything this node holds, for the other node's pull. Hidden
// and disabled accounts are never in act/here (merge and clear keep them out).
func (c *Circle) snapshot() []circleUpdate {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := []circleUpdate{}
	for acc, apps := range c.act {
		for _, a := range apps {
			a := a
			out = append(out, circleUpdate{Account: acc, Activity: &a})
		}
	}
	for acc, apps := range c.here {
		for app, t := range apps {
			out = append(out, circleUpdate{Account: acc, App: app, Here: t})
		}
	}
	for acc, apps := range c.away {
		for app, t := range apps {
			out = append(out, circleUpdate{Account: acc, App: app, Away: t})
		}
	}
	for acc, apps := range c.input {
		for app, t := range apps {
			out = append(out, circleUpdate{Account: acc, App: app, Input: t})
		}
	}
	for _, box := range c.inbox {
		for _, t := range box {
			t := t
			out = append(out, circleUpdate{Account: t.From, Throw: &t})
		}
	}
	return out
}

// GET /v1/peer/circle: this node's state, for the pushing node's pull.
func (c *Circle) servePeerState(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if c.Peer == nil || !c.Peer.authorized(r, nil) {
		reply(w, 401, map[string]string{"error": "unauthorized"})
		return
	}
	reply(w, 200, map[string]any{"updates": c.snapshot()})
}

// RunPull, on the pushing node only, merges the other node's state every
// `every` until ctx ends. An update the merge drops (say the profile op that
// makes the account visible has not arrived yet) comes again next round.
func (c *Circle) RunPull(ctx context.Context, every time.Duration) {
	if c.Peer == nil || !c.Peer.Push {
		return
	}
	c.Peer.logf("circle: pulling %s every %s", c.Peer.Other, every)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		var out struct {
			Updates []circleUpdate `json:"updates"`
		}
		err := c.Peer.do(pctx, "GET", "/v1/peer/circle", nil, &out)
		cancel()
		if err != nil {
			c.Peer.logf("circle: pull %s: %v", c.Peer.Other, err)
			continue
		}
		merged := 0
		for _, u := range out.Updates {
			if u.Clear || !validUpdate(u) {
				continue
			}
			if c.merge(u) && u.Activity != nil {
				merged++
			}
		}
		if merged > 0 {
			c.Peer.logf("circle: pulled %d updates from %s, %d activity merged", len(out.Updates), c.Peer.Other, merged)
		}
	}
}
