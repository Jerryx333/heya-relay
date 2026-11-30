package cloud

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func throwPost(t *testing.T, c *Circle, d Device, b string) int {
	t.Helper()
	w := httptest.NewRecorder()
	c.throw(w, httptest.NewRequest("POST", "/", strings.NewReader(b)), d, []byte(b))
	return w.Code
}
func throwInboxGet(t *testing.T, c *Circle, d Device) []ThrowView {
	t.Helper()
	items, _ := throwInboxAndSent(t, c, d)
	return items
}
func throwInboxAndSent(t *testing.T, c *Circle, d Device) ([]ThrowView, []SentView) {
	t.Helper()
	w := httptest.NewRecorder()
	c.inboxView(w, httptest.NewRequest("GET", "/v1/circle/inbox?app=english", nil), d, nil)
	if w.Code != 200 {
		t.Fatalf("inbox: %d %s", w.Code, w.Body)
	}
	var out struct {
		Items []ThrowView
		Sent  []SentView
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.Items, out.Sent
}
func throwBody(c *Circle, to Device, item, id string) string {
	b, _ := json.Marshal(map[string]string{"app": "english", "to": c.publicKey(to.Account), "item": item, "id": id})
	return string(b)
}

// TestThrow: a throw lands in the recipient's inbox with the
// sender's name; a retry is one throw; consecutive throws are accepted; hidden, not
// taking throws, unknown or bad input are refused; old ones go after a day.
func TestThrow(t *testing.T) {
	s := openStore(t, "cn")
	c := NewCircle(s, nil, []byte("k"))
	now := time.UnixMilli(1_800_000_000_000)
	c.now = func() time.Time { return now }
	a, b, x := circleAccount(t, s, "a"), circleAccount(t, s, "b"), circleAccount(t, s, "x")
	circleName(t, c, a, "Ann")
	circleName(t, c, b, "el")
	if got := throwPost(t, c, a, throwBody(c, b, "egg", "0123456789abcdef")); got != 204 {
		t.Fatal(got)
	}
	if got := throwPost(t, c, a, throwBody(c, b, "egg", "0123456789abcdef")); got != 204 {
		t.Fatal("retry", got)
	}
	if got := throwPost(t, c, a, throwBody(c, b, "leaf", "1123456789abcdef")); got != 204 {
		t.Fatal("consecutive throw", got)
	}
	items := throwInboxGet(t, c, b)
	if len(items) != 2 || items[1].Item != "leaf" || items[0].Item != "egg" || items[0].N != 1 || items[0].From.Name != "Ann" || items[0].From.Key != c.publicKey(a.Account) {
		t.Fatalf("%+v", items)
	}
	if len(throwInboxGet(t, c, a)) != 0 {
		t.Fatal("sender's inbox")
	}
	now = now.Add(3 * time.Second)
	if got := throwPost(t, c, a, throwBody(c, b, "leaf", "1123456789abcdef")); got != 204 {
		t.Fatal(got)
	}
	for _, bad := range []string{throwBody(c, b, "rock", "2123456789abcdef"), throwBody(c, b, "egg", "short"), `{"app":"english","to":"","item":"egg","id":"2123456789abcdef"}`, `{"x":1}`} {
		if got := throwPost(t, c, a, bad); got != 400 {
			t.Fatal(bad, got)
		}
	}
	if got := throwPost(t, c, a, throwBody(c, a, "egg", "3123456789abcdef")); got != 404 {
		t.Fatal("self", got)
	}
	if got := throwPost(t, c, a, throwBody(c, x, "egg", "4123456789abcdef")); got != 403 {
		t.Fatal("unnamed is hidden", got)
	}
	// Not taking throws: refused, and what waited is gone.
	if w := circlePost(t, c, b, true, `{"throws":false}`); w.Code != 204 {
		t.Fatal(w.Code)
	}
	if v := circleGet(t, c, b, false); v.Me.Throws {
		t.Fatal("me.throws")
	}
	if got := throwPost(t, c, a, throwBody(c, b, "egg", "5123456789abcdef")); got != 403 || len(throwInboxGet(t, c, b)) != 0 {
		t.Fatal("closed", got)
	}
	circlePost(t, c, b, true, `{"throws":true}`)
	now = now.Add(3 * time.Second)
	throwPost(t, c, a, throwBody(c, b, "tomato", "6123456789abcdef"))
	// The sender hiding takes it out of view.
	circlePost(t, c, a, true, `{"hidden":true}`)
	if len(throwInboxGet(t, c, b)) != 0 {
		t.Fatal("hidden sender")
	}
	circlePost(t, c, a, true, `{"hidden":false}`)
	now = now.Add(3 * time.Second)
	throwPost(t, c, a, throwBody(c, b, "flower", "7123456789abcdef"))
	now = now.Add(25 * time.Hour)
	if len(throwInboxGet(t, c, b)) != 0 {
		t.Fatal("a day later")
	}
}

func throwSeenPost(t *testing.T, c *Circle, d Device, body string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	c.seen(w, httptest.NewRequest("POST", "/v1/circle/seen", strings.NewReader(body)), d, []byte(body))
	return w
}

func TestThrowCount(t *testing.T) {
	s := openStore(t, "cn")
	c := NewCircle(s, nil, testCluster)
	now := time.UnixMilli(1_800_000_000_000)
	c.now = func() time.Time { return now }
	a, b := circleAccount(t, s, "a"), circleAccount(t, s, "b")
	circleName(t, c, a, "Ann")
	circleName(t, c, b, "el")
	body := throwBody(c, b, "coffee", "0123456789abcdef")
	for _, n := range []string{"-1", "11", "1.5", `"3"`} {
		bad := strings.TrimSuffix(body, "}") + `,"n":` + n + `}`
		w := httptest.NewRecorder()
		c.throw(w, httptest.NewRequest("POST", "/", nil), a, []byte(bad))
		if w.Code != 400 || strings.TrimSpace(w.Body.String()) != `{"error":"invalid"}` {
			t.Fatalf("n=%s: %d %s", n, w.Code, w.Body)
		}
	}
	for i, n := range []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10} {
		id := "0123456789abcd" + jsonNumber(i/10) + jsonNumber(i%10)
		body := strings.TrimSuffix(throwBody(c, b, "coffee", id), "}") + `,"n":` + jsonNumber(n) + `}`
		if got := throwPost(t, c, a, body); got != 204 {
			t.Fatal("batch", n, got)
		}
		if got := throwPost(t, c, a, body); got != 204 {
			t.Fatal("retry", n, got)
		}
	}
	items, sent := throwInboxAndSent(t, c, b)
	if len(items) != 11 || len(sent) != 0 {
		t.Fatal(items, sent)
	}
	_, sent = throwInboxAndSent(t, c, a)
	if len(sent) != 11 {
		t.Fatal(sent)
	}
	for i, n := range []int{1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10} {
		if items[i].N != n || sent[i].N != n || sent[i].Seen != 0 || sent[i].To.Key != c.publicKey(b.Account) || sent[i].To.Name != "el" {
			t.Fatal(items, sent)
		}
	}
}

func TestThrowSeen(t *testing.T) {
	s := openStore(t, "cn")
	c := NewCircle(s, nil, testCluster)
	now := time.UnixMilli(1_800_000_000_000)
	c.now = func() time.Time { return now }
	a, b, x := circleAccount(t, s, "a"), circleAccount(t, s, "b"), circleAccount(t, s, "x")
	for _, d := range []Device{a, b, x} {
		circleName(t, c, d, "friend")
	}
	if got := throwPost(t, c, a, throwBody(c, b, "egg", "0123456789abcdef")); got != 204 {
		t.Fatal(got)
	}
	body := `{"app":"english","ids":["0123456789abcdef","ffffffffffffffff"]}`
	for _, d := range []Device{a, x} {
		if w := throwSeenPost(t, c, d, body); w.Code != 204 {
			t.Fatal(w.Code)
		}
	}
	if w := throwSeenPost(t, c, b, strings.Replace(body, "english", "other", 1)); w.Code != 204 {
		t.Fatal(w.Code)
	}
	_, sent := throwInboxAndSent(t, c, a)
	if len(sent) != 1 || sent[0].Seen != 0 {
		t.Fatal("another account or app marked it", sent)
	}
	now = now.Add(time.Second)
	at := now.UnixMilli()
	if w := throwSeenPost(t, c, b, body); w.Code != 204 {
		t.Fatal(w.Code)
	}
	now = now.Add(time.Second)
	if w := throwSeenPost(t, c, b, body); w.Code != 204 {
		t.Fatal("retry", w.Code)
	}
	_, sent = throwInboxAndSent(t, c, a)
	if len(sent) != 1 || sent[0].Seen != at || len(throwInboxGet(t, c, b)) != 1 {
		t.Fatal("receipt must keep first time and inbox entry", sent)
	}
	for _, bad := range []string{`{"app":"English","ids":[]}`, `{"app":"english","ids":[1]}`, `{"app":"english","ids":[],"seen":1}`, `{"app":"english","ids":[],"to":"other"}`, `{"app":"english","ids":[` + strings.Repeat(`"unknown",`, 50) + `"unknown"]}`} {
		if w := throwSeenPost(t, c, b, bad); w.Code != 400 {
			t.Fatal(bad, w.Code)
		}
	}
	validIDs := make([]string, 50)
	for i := range validIDs {
		validIDs[i] = "ffffffffffffffff"
	}
	for _, ids := range [][]string{nil, {}, validIDs} {
		bdy, _ := json.Marshal(map[string]any{"app": "english", "ids": ids})
		if w := throwSeenPost(t, c, b, string(bdy)); w.Code != 204 {
			t.Fatal(w.Code)
		}
	}
	now = now.Add(24 * time.Hour)
	_, sent = throwInboxAndSent(t, c, a)
	if len(sent) != 0 || len(throwInboxGet(t, c, b)) != 0 {
		t.Fatal("expired receipt", sent)
	}
}

func TestThrowSeenAcrossNodes(t *testing.T) {
	a, b := openStore(t, "cn"), openStore(t, "intl")
	p := &Peer{Self: "cn", Other: "intl", Secret: testCluster, URL: "http://peer", Push: true}
	q := &Peer{Self: "intl", Other: "cn", Secret: testCluster, URL: "http://peer"}
	cn, intl := NewCircle(a, p, p.Secret), NewCircle(b, q, q.Secret)
	now := time.UnixMilli(1_800_000_000_000)
	cn.now = func() time.Time { return now }
	intl.now = cn.now
	sender, recipient := circleAccount(t, a, "sender"), circleAccount(t, a, "recipient")
	circleName(t, cn, sender, "Ann")
	circleName(t, cn, recipient, "el")
	if err := b.ApplyRemote(a.AllOps()); err != nil {
		t.Fatal(err)
	}
	forwarded := make(chan int, 10)
	circleLink(cn, intl, forwarded)
	for i := 0; i < 2; i++ {
		body := strings.TrimSuffix(throwBody(cn, recipient, "coffee", "0123456789abcde"+jsonNumber(i)), "}") + `,"n":3}`
		if got := throwPost(t, cn, sender, body); got != 204 {
			t.Fatal(got)
		}
		circleForwarded(t, forwarded)
		now = now.Add(3 * time.Second)
	}
	if w := throwSeenPost(t, cn, recipient, `{"app":"english","ids":["0123456789abcde0"]}`); w.Code != 204 {
		t.Fatal(w.Code)
	}
	circleForwarded(t, forwarded)
	_, sent := throwInboxAndSent(t, intl, sender)
	if len(sent) != 2 || sent[0].Seen != now.UnixMilli() || sent[0].N != 3 || sent[1].Seen != 0 {
		t.Fatal("forward lost receipt or count", sent)
	}
	// intl's receipt must travel back as part of the throw in its snapshot.
	if w := throwSeenPost(t, intl, recipient, `{"app":"english","ids":["0123456789abcde1"]}`); w.Code != 204 {
		t.Fatal(w.Code)
	}
	// A stale copy cannot erase the receipt, and a later receipt cannot replace it.
	for _, u := range intl.snapshot() {
		if u.Throw == nil {
			continue
		}
		u.Throw.Seen = 0
		intl.merge(u)
		u.Throw.Seen = now.UnixMilli() + 1
		intl.merge(u)
	}
	pulls := make(chan int, 10)
	p.Client = &http.Client{Transport: circleTransport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		intl.servePeerState(w, r)
		pulls <- w.Code
		return w.Result(), nil
	})}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		cn.RunPull(ctx, 10*time.Millisecond)
	}()
	defer func() { cancel(); <-stopped }()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case code := <-pulls:
			if code != 200 {
				t.Fatal(code)
			}
		case <-deadline:
			t.Fatal("receipt pull timeout")
		}
		_, sent = throwInboxAndSent(t, cn, sender)
		if len(sent) == 2 && sent[1].Seen == now.UnixMilli() {
			break
		}
	}
	_, other := throwInboxAndSent(t, intl, sender)
	if !reflect.DeepEqual(sent, other) || len(throwInboxGet(t, cn, recipient)) != 2 {
		t.Fatal("snapshot differs or duplicated entries", sent, other)
	}
	u := circleUpdate{Account: sender.Account, App: "english", Seen: &throwSeen{To: recipient.Account, IDs: []string{"0123456789abcde0"}, At: now.UnixMilli()}}
	if validUpdate(u) {
		t.Fatal("receipt must be its recipient's")
	}
}

func TestThrowSentAndGiftsPrivacy(t *testing.T) {
	for _, change := range []string{`{"hidden":true}`, `{"throws":false}`} {
		t.Run(change, func(t *testing.T) {
			s := openStore(t, "cn")
			c := NewCircle(s, nil, testCluster)
			now := time.UnixMilli(1_800_000_000_000)
			c.now = func() time.Time { return now }
			a, b, x := circleAccount(t, s, "a"), circleAccount(t, s, "b"), circleAccount(t, s, "x")
			for _, d := range []Device{a, b, x} {
				circleName(t, c, d, "friend")
			}
			// Different recipients still make one sent list in time order.
			for i, to := range []Device{b, x, b} {
				if got := throwPost(t, c, a, throwBody(c, to, "flower", "0123456789abcde"+jsonNumber(i))); got != 204 {
					t.Fatal(got)
				}
				now = now.Add(3 * time.Second)
			}
			other := strings.Replace(throwBody(c, b, "coffee", "1123456789abcdef"), "english", "other", 1)
			if got := throwPost(t, c, a, other); got != 204 {
				t.Fatal(got)
			}
			_, sent := throwInboxAndSent(t, c, a)
			if len(sent) != 3 || sent[0].ID != "0123456789abcde0" || sent[1].ID != "0123456789abcde1" || sent[2].ID != "0123456789abcde2" {
				t.Fatal("sent order or apps mixed", sent)
			}
			if w := circlePost(t, c, b, true, change); w.Code != 204 {
				t.Fatal(w.Code)
			}
			_, sent = throwInboxAndSent(t, c, a)
			if len(sent) != 1 || sent[0].To.Key != c.publicKey(x.Account) || len(circleGet(t, c, b, false).Me.Gifts) != 0 {
				t.Fatal("closed recipient leaked", sent)
			}
			for _, p := range circleGet(t, c, a, false).Peers {
				if p.Key == c.publicKey(b.Account) && len(p.Gifts) != 0 {
					t.Fatal("closed peer gifts", p)
				}
			}
			if w := circlePost(t, c, a, true, `{"hidden":true}`); w.Code != 204 {
				t.Fatal(w.Code)
			}
			_, sent = throwInboxAndSent(t, c, a)
			if len(sent) != 0 || len(circleGet(t, c, x, false).Me.Gifts) != 0 {
				t.Fatal("hidden sender leaked", sent)
			}
		})
	}
}

// TestThrowAcrossNodes: a throw taken on one node reaches the other by the
// peer update and by the snapshot pull, once.
func TestThrowAcrossNodes(t *testing.T) {
	s := openStore(t, "cn")
	one, two := NewCircle(s, nil, []byte("k")), NewCircle(s, nil, []byte("k"))
	a, b := circleAccount(t, s, "a"), circleAccount(t, s, "b")
	circleName(t, one, a, "Ann")
	circleName(t, one, b, "el")
	throwPost(t, one, a, throwBody(one, b, "egg", "0123456789abcdef"))
	for _, u := range one.snapshot() {
		if !validUpdate(u) {
			t.Fatalf("snapshot update not valid: %+v", u)
		}
		two.merge(u)
		two.merge(u)
	}
	if items := throwInboxGet(t, two, b); len(items) != 1 || items[0].Item != "egg" {
		t.Fatalf("%+v", items)
	}
	// A throw merged from one node does not delay another on the other node.
	at := throwInboxGet(t, two, b)[0].At
	two.now = func() time.Time { return time.UnixMilli(at + 1000) }
	if got := throwPost(t, two, a, throwBody(two, b, "leaf", "1123456789abcdef")); got != 204 {
		t.Fatal("consecutive throw on other node", got)
	}
	// Not taking throws, said on one: what waited on both goes.
	if w := circlePost(t, one, b, true, `{"throws":false}`); w.Code != 204 {
		t.Fatal(w.Code)
	}
	two.mu.Lock()
	left := len(two.inbox[b.Account])
	two.mu.Unlock()
	if left != 0 {
		t.Fatal("other node kept", left)
	}
	bad := circleUpdate{Account: b.Account, Throw: &Throw{ID: "0123456789abcdee", From: a.Account, To: b.Account, App: "english", Item: "egg", At: 1}}
	if validUpdate(bad) {
		t.Fatal("a throw must be its account's")
	}
}

func TestThrowSingleForwardLegacyJSON(t *testing.T) {
	s := openStore(t, "cn")
	c := NewCircle(s, nil, testCluster)
	c.now = func() time.Time { return time.UnixMilli(1_800_000_000_000) }
	a, b := circleAccount(t, s, "a"), circleAccount(t, s, "b")
	circleName(t, c, a, "sender")
	circleName(t, c, b, "recipient")
	forwarded := make(chan string, 2)
	c.Peer = &Peer{Self: "cn", Other: "intl", URL: "http://peer", Secret: testCluster, Push: true,
		Client: &http.Client{Transport: circleTransport(func(r *http.Request) (*http.Response, error) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			forwarded <- string(body)
			w := httptest.NewRecorder()
			w.Write([]byte(`{}`))
			return w.Result(), nil
		})}}
	var first string
	for _, suffix := range []string{"}", `,"n":1}`} {
		c.clearAll()
		body := strings.TrimSuffix(throwBody(c, b, "egg", "0123456789abcdef"), "}") + suffix
		if code := throwPost(t, c, a, body); code != 204 {
			t.Fatal(code)
		}
		select {
		case got := <-forwarded:
			if strings.Contains(got, `"n"`) {
				t.Fatal("single throw includes n", got)
			}
			if first == "" {
				first = got
			} else if got != first {
				t.Fatal("single throw wire format differs", first, got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("forward timeout")
		}
	}
}

func TestThrowSeenEarliestAcrossNodes(t *testing.T) {
	for _, mode := range []string{"snapshot", "receipt"} {
		t.Run(mode, func(t *testing.T) {
			s := openStore(t, "cn")
			cn, intl := NewCircle(s, nil, testCluster), NewCircle(s, nil, testCluster)
			now := time.UnixMilli(1_800_000_000_000)
			cn.now = func() time.Time { return now }
			intl.now = cn.now
			a, b := circleAccount(t, s, "a"), circleAccount(t, s, "b")
			circleName(t, cn, a, "sender")
			circleName(t, cn, b, "recipient")
			if code := throwPost(t, cn, a, throwBody(cn, b, "egg", "0123456789abcdef")); code != 204 {
				t.Fatal(code)
			}
			stale := cn.snapshot()[0]
			intl.merge(stale)
			t2, t1 := now.UnixMilli()+1000, now.UnixMilli()+2000
			body := `{"app":"english","ids":["0123456789abcdef"]}`
			now = time.UnixMilli(t1)
			if w := throwSeenPost(t, cn, b, body); w.Code != 204 {
				t.Fatal(w.Code)
			}
			now = time.UnixMilli(t2)
			if w := throwSeenPost(t, intl, b, body); w.Code != 204 {
				t.Fatal(w.Code)
			}
			cnUpdate, intlUpdate := cn.snapshot()[0], intl.snapshot()[0]
			if mode == "receipt" {
				cnUpdate = circleUpdate{Account: b.Account, App: "english", Seen: &throwSeen{To: b.Account, IDs: []string{"0123456789abcdef"}, At: t1}}
				intlUpdate = circleUpdate{Account: b.Account, App: "english", Seen: &throwSeen{To: b.Account, IDs: []string{"0123456789abcdef"}, At: t2}}
			}
			cn.merge(intlUpdate)
			intl.merge(cnUpdate)
			for _, c := range []*Circle{cn, intl} {
				c.merge(stale)
				_, sent := throwInboxAndSent(t, c, a)
				if len(sent) != 1 || sent[0].Seen != t2 {
					t.Fatal("receipt did not converge to earliest time", sent)
				}
			}
		})
	}
}

func TestThrowSeenRetryRepairsForward(t *testing.T) {
	s := openStore(t, "cn")
	cn, intl := NewCircle(s, nil, testCluster), NewCircle(s, nil, testCluster)
	now := time.UnixMilli(1_800_000_000_000)
	cn.now = func() time.Time { return now }
	intl.now = cn.now
	a, b := circleAccount(t, s, "a"), circleAccount(t, s, "b")
	circleName(t, cn, a, "sender")
	circleName(t, cn, b, "recipient")
	ids := []string{"0123456789abcde0", "0123456789abcde1"}
	for _, id := range ids {
		if code := throwPost(t, cn, a, throwBody(cn, b, "egg", id)); code != 204 {
			t.Fatal(code)
		}
		now = now.Add(3 * time.Second)
	}
	for _, u := range cn.snapshot() {
		intl.merge(u)
	}
	// The first receipts stay local, simulating lost forwards.
	want := map[string]int64{}
	for _, id := range ids {
		body := `{"app":"english","ids":["` + id + `"]}`
		if w := throwSeenPost(t, cn, b, body); w.Code != 204 {
			t.Fatal(w.Code)
		}
		want[id] = now.UnixMilli()
		now = now.Add(time.Second)
	}
	_, sent := throwInboxAndSent(t, intl, a)
	for _, v := range sent {
		if v.Seen != 0 {
			t.Fatal("receipt unexpectedly reached peer", sent)
		}
	}
	cn.Peer = &Peer{Self: "cn", Other: "intl", URL: "http://peer", Secret: testCluster, Push: true}
	intl.Peer = &Peer{Self: "intl", Other: "cn", Secret: testCluster}
	done := make(chan int, 2)
	circleLink(cn, intl, done)
	if w := throwSeenPost(t, cn, b, `{"app":"english","ids":["0123456789abcde0","0123456789abcde1"]}`); w.Code != 204 {
		t.Fatal(w.Code)
	}
	for range ids {
		circleForwarded(t, done)
	}
	for _, c := range []*Circle{cn, intl} {
		_, sent := throwInboxAndSent(t, c, a)
		if len(sent) != 2 {
			t.Fatal(sent)
		}
		for _, v := range sent {
			if v.Seen != want[v.ID] {
				t.Fatal("retry lost original per-item time", sent, want)
			}
		}
	}
}

func TestThrowSeenInvalidIDs(t *testing.T) {
	s := openStore(t, "cn")
	c := NewCircle(s, nil, testCluster)
	a, b := circleAccount(t, s, "a"), circleAccount(t, s, "b")
	circleName(t, c, a, "sender")
	circleName(t, c, b, "recipient")
	if code := throwPost(t, c, a, throwBody(c, b, "egg", "0123456789abcdef")); code != 204 {
		t.Fatal(code)
	}
	for _, id := range []string{"", "unknown", "0123456789abcde", "0123456789abcdef0", "0123456789abcdeG", "0123456789abcdeF"} {
		body, err := json.Marshal(map[string]any{"app": "english", "ids": []string{"0123456789abcdef", id}})
		if err != nil {
			t.Fatal(err)
		}
		w := throwSeenPost(t, c, b, string(body))
		if w.Code != 400 || strings.TrimSpace(w.Body.String()) != `{"error":"invalid"}` {
			t.Fatalf("id=%q: %d %s", id, w.Code, w.Body)
		}
	}
	_, sent := throwInboxAndSent(t, c, a)
	if len(sent) != 1 || sent[0].Seen != 0 {
		t.Fatal("invalid batch partially applied", sent)
	}
}
