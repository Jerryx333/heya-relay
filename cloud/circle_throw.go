package cloud

import (
	"net/http"
	"regexp"
	"slices"
	"sort"
)

// Throwing things at each other: someone who finished a
// sentence throws an egg at a companion, whose Heya shows it hitting. Only the
// item, count, the recipient's public key and an id come up; nothing of the lesson.

// ThrowItems is the one list of what can be thrown.
var ThrowItems = []string{"egg", "leaf", "tomato", "flower", "coffee"}

const (
	throwKeep  = 24 * 60 * 60 * 1000 // ms a throw stays, played or not
	throwInbox = 50                  // per recipient; the oldest gives way
)

var throwID = regexp.MustCompile(`^[0-9a-f]{16}$`)

// Throw is volatile like Activity: kept in memory, gone at a node restart.
type Throw struct {
	ID   string    `json:"id"`
	From AccountID `json:"from"`
	To   AccountID `json:"to"`
	App  string    `json:"app"`
	Item string    `json:"item"`
	At   int64     `json:"at"`
	N    int       `json:"n,omitempty"`
	Seen int64     `json:"seen,omitempty"`
}

func validThrow(t Throw) bool {
	return throwID.MatchString(t.ID) && t.From != "" && t.To != "" && t.From != t.To && circleApp.MatchString(t.App) && slices.Contains(ThrowItems, t.Item) && t.At > 0 && (t.N >= 0 && t.N <= 10) && t.Seen >= 0
}

func (t Throw) count() int {
	if t.N == 0 {
		return 1
	}
	return t.N
}

// throwOpen says whether to can be thrown at, and from can throw; caller holds Store.mu.
func (c *Circle) throwOpen(from, to AccountID) bool {
	s := c.Store
	if s.accounts[from] == nil || s.accounts[to] == nil || s.disabled(from) || s.disabled(to) {
		return false
	}
	pf, pt := s.circleProfile(from), s.circleProfile(to)
	return !pf.Hidden && !pt.Hidden && !pt.NoThrows
}

// clearInbox drops what waits for a, who no longer takes throws.
func (c *Circle) clearInbox(a AccountID) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.inbox, a)
}

// mergeThrow adds t to its recipient's inbox; caller holds Store.mu then c.mu.
// An id already there keeps the earliest nonzero receipt.
func (c *Circle) mergeThrow(t Throw, now int64) bool {
	if now-t.At > throwKeep || !c.throwOpen(t.From, t.To) {
		return false
	}
	box := c.inbox[t.To]
	if i := slices.IndexFunc(box, func(o Throw) bool { return o.ID == t.ID }); i >= 0 {
		if o := &box[i]; o.From == t.From && o.App == t.App && t.Seen > 0 && (o.Seen == 0 || t.Seen < o.Seen) {
			o.Seen = t.Seen
			return true
		}
		return false
	}
	box = append(box, t)
	sort.SliceStable(box, func(i, j int) bool { return box[i].At < box[j].At })
	if len(box) > throwInbox {
		box = box[len(box)-throwInbox:]
	}
	c.inbox[t.To] = box
	return true
}

// throw: POST /v1/circle/throw {app,to,item,id,n?} → 204, 400 invalid, 404
// no-peer, 403 closed (hidden, or not taking throws).
func (c *Circle) throw(w http.ResponseWriter, r *http.Request, by Device, body []byte) {
	var in struct {
		App  string `json:"app"`
		To   string `json:"to"`
		Item string `json:"item"`
		ID   string `json:"id"`
		N    int    `json:"n"`
	}
	if !circleDecode(body, &in) {
		circleInvalid(w)
		return
	}
	now := c.now().UnixMilli()
	c.Store.mu.Lock()
	to, found := AccountID(""), false
	for acc := range c.Store.accounts {
		if c.publicKey(acc) == in.To {
			to, found = c.Store.canon(acc), true // a merged account's old key reaches the account it is now
			break
		}
	}
	t := Throw{ID: in.ID, From: by.Account, To: to, App: in.App, Item: in.Item, At: now, N: in.N}
	if t.N == 1 {
		t.N = 0 // Keep single throws compatible with peers predating n.
	}
	if !found || to == by.Account {
		c.Store.mu.Unlock()
		t.To = "x"
		if in.To == "" || !validThrow(t) {
			circleInvalid(w)
			return
		}
		reply(w, 404, map[string]string{"error": "no-peer"})
		return
	}
	if !validThrow(t) {
		c.Store.mu.Unlock()
		circleInvalid(w)
		return
	}
	if !c.throwOpen(by.Account, to) {
		c.Store.mu.Unlock()
		reply(w, 403, map[string]string{"error": "closed"})
		return
	}
	c.mu.Lock()
	if slices.ContainsFunc(c.inbox[to], func(o Throw) bool { return o.ID == t.ID }) {
		c.mu.Unlock()
		c.Store.mu.Unlock()
		reply(w, 204, nil)
		return
	}
	c.mergeThrow(t, now)
	c.mu.Unlock()
	c.Store.mu.Unlock()
	c.forward(circleUpdate{Account: by.Account, Throw: &t})
	reply(w, 204, nil)
}

type throwSeen struct {
	To  AccountID `json:"to"`
	IDs []string  `json:"ids"`
	At  int64     `json:"at"`
}

// mergeSeen keeps the earliest receipt in the recipient's still visible inbox; caller
// holds Store.mu then c.mu. Unknown ids (including a delayed receipt) do nothing.
func (c *Circle) mergeSeen(app string, seen throwSeen, now int64) bool {
	changed := false
	for i := range c.inbox[seen.To] {
		t := &c.inbox[seen.To][i]
		if t.App == app && seen.At > 0 && (t.Seen == 0 || seen.At < t.Seen) && now-t.At <= throwKeep && c.throwOpen(t.From, t.To) && slices.Contains(seen.IDs, t.ID) {
			t.Seen = seen.At
			changed = true
		}
	}
	return changed
}

// seen: POST /v1/circle/seen {app,ids} → 204. The server supplies the
// recipient and time; playing a throw does not remove it from the inbox.
func (c *Circle) seen(w http.ResponseWriter, r *http.Request, by Device, body []byte) {
	var in struct {
		App string   `json:"app"`
		IDs []string `json:"ids"`
	}
	if !circleDecode(body, &in) || !circleApp.MatchString(in.App) || len(in.IDs) > throwInbox {
		circleInvalid(w)
		return
	}
	for _, id := range in.IDs {
		if !throwID.MatchString(id) {
			circleInvalid(w)
			return
		}
	}
	now := c.now().UnixMilli()
	var updates []circleUpdate
	c.Store.mu.Lock()
	c.mu.Lock()
	for i := range c.inbox[by.Account] {
		t := &c.inbox[by.Account][i]
		if t.App != in.App || now-t.At > throwKeep || !c.throwOpen(t.From, t.To) || !slices.Contains(in.IDs, t.ID) {
			continue
		}
		if t.Seen == 0 {
			t.Seen = now
		}
		// Retry even an existing receipt, retaining each item's original time.
		updates = append(updates, circleUpdate{Account: by.Account, App: in.App, Seen: &throwSeen{To: by.Account, IDs: []string{t.ID}, At: t.Seen}})
	}
	c.mu.Unlock()
	c.Store.mu.Unlock()
	for _, u := range updates {
		c.forward(u)
	}
	reply(w, 204, nil)
}

type ThrowView struct {
	ID   string `json:"id"`
	From struct {
		Key  string `json:"key"`
		Name string `json:"name"`
	} `json:"from"`
	Item string `json:"item"`
	N    int    `json:"n"`
	At   int64  `json:"at"`
}

type SentView struct {
	ID string `json:"id"`
	To struct {
		Key  string `json:"key"`
		Name string `json:"name"`
	} `json:"to"`
	Item string `json:"item"`
	N    int    `json:"n"`
	At   int64  `json:"at"`
	Seen int64  `json:"seen,omitempty"`
}

// inbox: GET /v1/circle/inbox?app= → {items,sent} oldest first, the last day's;
// the recipient's pal drops those it has shown (by id). Not taking throws or
// hidden, nothing; a sender since hidden is left out too.
func (c *Circle) inboxView(w http.ResponseWriter, r *http.Request, by Device, _ []byte) {
	app := r.URL.Query().Get("app")
	if !circleApp.MatchString(app) {
		circleInvalid(w)
		return
	}
	now := c.now().UnixMilli()
	out := []ThrowView{}
	sent := []SentView{}
	c.Store.mu.Lock()
	c.mu.Lock()
	kept := c.inbox[by.Account][:0]
	for _, t := range c.inbox[by.Account] {
		if now-t.At > throwKeep {
			continue
		}
		kept = append(kept, t)
		if t.App != app || !c.throwOpen(t.From, by.Account) {
			continue
		}
		v := ThrowView{ID: t.ID, Item: t.Item, N: t.count(), At: t.At}
		v.From.Key, v.From.Name = c.publicKey(t.From), c.Store.circleProfile(t.From).Name
		out = append(out, v)
	}
	if len(kept) == 0 {
		delete(c.inbox, by.Account)
	} else {
		c.inbox[by.Account] = kept
	}
	for _, box := range c.inbox {
		for _, t := range box {
			if t.From != by.Account || t.App != app || now-t.At > throwKeep || !c.throwOpen(t.From, t.To) {
				continue
			}
			v := SentView{ID: t.ID, Item: t.Item, N: t.count(), At: t.At, Seen: t.Seen}
			v.To.Key, v.To.Name = c.publicKey(t.To), c.Store.circleProfile(t.To).Name
			sent = append(sent, v)
		}
	}
	c.mu.Unlock()
	c.Store.mu.Unlock()
	sort.Slice(sent, func(i, j int) bool { return sent[i].At < sent[j].At })
	reply(w, 200, map[string]any{"items": out, "sent": sent})
}

// gifts counts gifts still visible in this app's inbox, played or not.
// Caller holds Store.mu then c.mu; an empty map stays absent in JSON.
func (c *Circle) gifts(acc AccountID, app string, now int64) map[string]int {
	var out map[string]int
	for _, t := range c.inbox[acc] {
		if t.App != app || now-t.At > throwKeep || (t.Item != "flower" && t.Item != "coffee") || !c.throwOpen(t.From, acc) {
			continue
		}
		if out == nil {
			out = map[string]int{}
		}
		out[t.Item] += t.count()
	}
	return out
}
