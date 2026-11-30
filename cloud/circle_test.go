package cloud

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func circleAccount(t *testing.T, s *Store, name string) Device {
	t.Helper()
	a, _, err := s.SignIn(testCluster, IdentityHash(testCluster, "email", name+"@circle.test"), name, "cn")
	if err != nil {
		t.Fatal(err)
	}
	return Device{Account: a}
}
func circlePost(t *testing.T, c *Circle, d Device, profile bool, b string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/", strings.NewReader(b))
	if profile {
		c.profile(w, r, d, []byte(b))
	} else {
		c.report(w, r, d, []byte(b))
	}
	return w
}
func circleName(t *testing.T, c *Circle, d Device, name string) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"name": name, "hidden": false})
	if w := circlePost(t, c, d, true, string(b)); w.Code != 204 {
		t.Fatalf("profile: %d %s", w.Code, w.Body)
	}
}
func circleGet(t *testing.T, c *Circle, d Device, here bool) CircleView {
	t.Helper()
	path := "/v1/circle?app=english"
	if here {
		path += "&here=1"
	}
	return circleGetRaw(t, c, d, path)
}

// circleGetHere sends a presence view with a raw here value (1 = input, 2 = away, 0 = none).
func circleGetHere(t *testing.T, c *Circle, d Device, here string) CircleView {
	t.Helper()
	return circleGetRaw(t, c, d, "/v1/circle?app=english&here="+here)
}
func circleGetRaw(t *testing.T, c *Circle, d Device, path string) CircleView {
	t.Helper()
	w := httptest.NewRecorder()
	c.view(w, httptest.NewRequest("GET", path, nil), d, nil)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("view: %d %s", w.Code, w.Body)
	}
	var v CircleView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{string(d.Account), "@circle.test", "account"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatalf("identity leak: %s", w.Body)
		}
	}
	return v
}
func circleReport(t *testing.T, c *Circle, d Device, seq int64, today int) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"app": "english", "active": true, "day": 20261111, "today": today, "streak": 5, "seq": seq})
	if w := circlePost(t, c, d, false, string(b)); w.Code != 204 {
		t.Fatalf("report: %d %s", w.Code, w.Body)
	}
}
func TestCircleState(t *testing.T) {
	s := openStore(t, "cn")
	c := NewCircle(s, nil, testCluster)
	now := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	me := circleAccount(t, s, "reader")
	d := circleAccount(t, s, "writer")
	if v := circleGet(t, c, d, false); !v.Me.Hidden || v.Me.Named {
		t.Fatal("new profile defaults", v)
	}
	circleName(t, c, d, "测试者")
	circleReport(t, c, d, 5, 13)
	circleReport(t, c, d, 4, 99)
	circleReport(t, c, d, 5, 98)
	circleGet(t, c, d, true)
	v := circleGet(t, c, me, false)
	if len(v.Peers) != 1 || v.Peers[0].Today != 13 || !v.Peers[0].Active || !v.Peers[0].Online {
		t.Fatal(v)
	}
	now = now.Add(90 * time.Second)
	if !circleGet(t, c, me, false).Peers[0].Online {
		t.Fatal("90s boundary")
	}
	now = now.Add(time.Millisecond)
	if circleGet(t, c, me, false).Peers[0].Online {
		t.Fatal("here did not expire")
	}
	now = now.Add(90 * time.Second)
	if circleGet(t, c, me, false).Peers[0].Active {
		t.Fatal("active did not expire")
	}
	now = time.Date(2026, 11, 12, 0, 0, 0, 0, time.UTC)
	if circleGet(t, c, me, false).Peers[0].Today != 13 {
		t.Fatal("UTC yesterday must survive timezone approximation")
	}
	now = time.Date(2026, 11, 13, 0, 0, 0, 0, time.UTC)
	if circleGet(t, c, me, false).Peers[0].Today != 0 {
		t.Fatal("stale day")
	}
	if w := circlePost(t, c, d, true, `{"hidden":true}`); w.Code != 204 {
		t.Fatal(w.Code)
	}
	c.mu.Lock()
	_, a := c.act[d.Account]
	_, h := c.here[d.Account]
	c.mu.Unlock()
	if a || h || len(circleGet(t, c, me, false).Peers) != 0 {
		t.Fatal("hidden state retained")
	}
	circleReport(t, c, d, 10, 50)
	circleGet(t, c, d, true)
	c.mu.Lock()
	_, a = c.act[d.Account]
	_, h = c.here[d.Account]
	c.mu.Unlock()
	if a || h {
		t.Fatal("hidden report retained")
	}
	circleName(t, c, d, "visible")
	if err := s.SetDisabled(d.Account, true); err != nil {
		t.Fatal(err)
	}
	if len(circleGet(t, c, me, false).Peers) != 0 {
		t.Fatal("disabled visible")
	}
}
func TestCircleValidation(t *testing.T) {
	s := openStore(t, "cn")
	c := NewCircle(s, nil, testCluster)
	d := circleAccount(t, s, "writer")
	circleName(t, c, d, "writer")
	base := `{"app":"english","active":true,"day":20261111,"today":1,"streak":2,"seq":1}`
	for _, b := range []string{
		strings.Replace(base, `"today":1`, `"today":-1`, 1), strings.Replace(base, `"today":1`, `"today":100001`, 1),
		strings.Replace(base, `"streak":2`, `"streak":-1`, 1), strings.Replace(base, `"streak":2`, `"streak":100001`, 1),
		strings.Replace(base, `"day":20261111`, `"day":20260230`, 1), strings.Replace(base, "english", "English", 1),
		strings.Replace(base, `"active":true`, `"active":1`, 1), strings.Replace(base, `"seq":1`, `"seq":1,"sentence":"secret"`, 1),
	} {
		if w := circlePost(t, c, d, false, b); w.Code != 400 {
			t.Fatalf("%s: %d", b, w.Code)
		}
	}
	if len(c.act) != 0 {
		t.Fatal("invalid report partially stored")
	}
	for _, name := range []string{"", strings.Repeat("字", 21), "a\nb", "a\x00b", "a\u2028b"} {
		b, _ := json.Marshal(map[string]string{"name": name})
		if w := circlePost(t, c, d, true, string(b)); w.Code != 400 {
			t.Fatalf("name %q: %d", name, w.Code)
		}
	}
	for _, n := range []int{0, 100000} {
		b := strings.ReplaceAll(base, `"today":1`, `"today":`+jsonNumber(n))
		if w := circlePost(t, c, d, false, b); w.Code != 204 {
			t.Fatal(w.Code)
		}
	}
}
func jsonNumber(n int) string { b, _ := json.Marshal(n); return string(b) }

// Exercise the actual peer HTTP authentication and asynchronous forwarding without
// binding a local port (the task sandbox forbids listeners).
type circleTransport func(*http.Request) (*http.Response, error)

func (f circleTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func circleLink(from, to *Circle, done chan<- int) {
	from.Peer.Client = &http.Client{Transport: circleTransport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		to.servePeer(w, r)
		done <- w.Code
		return w.Result(), nil
	})}
}
func circleForwarded(t *testing.T, done <-chan int) {
	t.Helper()
	select {
	case code := <-done:
		if code != 200 {
			t.Fatal("peer", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("forward timeout")
	}
}
func TestCirclePeerAndReplay(t *testing.T) {
	a, b := openStore(t, "cn"), openStore(t, "intl")
	p := &Peer{Self: "cn", Other: "intl", Secret: testCluster, URL: "http://peer", Push: true}
	q := &Peer{Self: "intl", Other: "cn", Secret: testCluster, URL: "http://peer"}
	c, d := NewCircle(a, p, p.Secret), NewCircle(b, q, q.Secret)
	done := make(chan int, 10)
	circleLink(c, d, done)
	circleLink(d, c, done)
	now := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	d.now = c.now
	me := circleAccount(t, a, "reader")
	writer := circleAccount(t, a, "writer")
	circleName(t, c, writer, "朋友")
	if err := b.ApplyRemote(a.AllOps()); err != nil {
		t.Fatal(err)
	}
	circleReport(t, c, writer, 10, 13)
	circleForwarded(t, done)
	circleGet(t, c, writer, true)
	circleForwarded(t, done)
	circleReport(t, d, writer, 9, 100) // rejected by seq, no forward
	va, vb := circleGet(t, c, me, false), circleGet(t, d, me, false)
	if !reflect.DeepEqual(va, vb) || va.Peers[0].Key != vb.Peers[0].Key {
		t.Fatalf("views differ: %+v %+v", va, vb)
	}
	if len(va.Peers[0].Key) != 12 {
		t.Fatal("key length")
	}
	if w := circlePost(t, c, writer, true, `{"hidden":true}`); w.Code != 204 {
		t.Fatal(w.Code)
	}
	circleForwarded(t, done)
	d.mu.Lock()
	_, has := d.act[writer.Account]
	_, here := d.here[writer.Account]
	d.mu.Unlock()
	if has || here {
		t.Fatal("peer clear failed")
	}
	if err := b.ApplyRemote(a.AllOps()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(circleGet(t, c, me, false), circleGet(t, d, me, false)) {
		t.Fatal("hidden views differ")
	}
	// Reopen a physical log and compare the replayed profiles with both nodes.
	dir := t.TempDir()
	replay, err := Open(dir, "replay")
	if err != nil {
		t.Fatal(err)
	}
	if err = replay.ApplyRemote(a.AllOps()); err != nil {
		t.Fatal(err)
	}
	replay.Close()
	replay, err = Open(dir, "replay")
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Close()
	for _, s := range []*Store{a, b, replay} {
		s.mu.Lock()
		got := s.circleProfile(writer.Account)
		s.mu.Unlock()
		if !got.Hidden || !got.Named || got.Name != "朋友" {
			t.Fatal(got)
		}
	}
	// Authentication failures also carry no-store.
	w := httptest.NewRecorder()
	d.servePeer(w, httptest.NewRequest("POST", "/v1/peer/circle", bytes.NewBufferString(`{}`)))
	if w.Code != 401 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Code, w.Header())
	}
}

func TestCircleSignedRoutes(t *testing.T) {
	s := openStore(t, "cn")
	api := &API{Auth: &Auth{Store: s, Node: "cn", ClusterKey: testCluster}}
	mux := http.NewServeMux()
	api.Register(mux)
	for _, path := range []string{"/v1/circle?app=english", "/v1/circle/activity", "/v1/circle/profile", "/v1/circle/throw", "/v1/circle/inbox?app=english", "/v1/circle/seen"} {
		method := "POST"
		if strings.Contains(path, "?") {
			method = "GET"
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, path, io.NopCloser(strings.NewReader(`{}`))))
		if w.Code != 401 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
}

func TestCircleSignedSuccess(t *testing.T) {
	s := openStore(t, "cn")
	by := circleAccount(t, s, "signed")
	phone := newDevice(t, "private-device-name")
	dev, _, err := s.AddDevice(by.Account, KindClient, phone.name, phone.pub, nil)
	if err != nil {
		t.Fatal(err)
	}
	api := &API{Auth: &Auth{Store: s, Node: "cn", ClusterKey: testCluster}}
	mux := http.NewServeMux()
	api.Register(mux)
	for i, tc := range []struct {
		method, path, body string
		status             int
	}{
		{"POST", "/v1/circle/profile", `{"name":"Signed","hidden":false}`, 204},
		{"POST", "/v1/circle/activity", `{"app":"english","active":true,"day":20261111,"today":1,"streak":2,"seq":1}`, 204},
		{"GET", "/v1/circle?app=english&here=1", "", 200},
		{"POST", "/v1/circle/seen", `{"app":"english","ids":[]}`, 204},
		{"GET", "/v1/circle/inbox?app=english", "", 200},
	} {
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
		nonce := strings.Repeat("a", 21) + strconv.Itoa(i)
		r.Header.Set("X-Heya-Device", string(dev.ID))
		r.Header.Set("X-Heya-Timestamp", ts)
		r.Header.Set("X-Heya-Nonce", nonce)
		r.Header.Set("X-Heya-Signature", base64.StdEncoding.EncodeToString(phone.sign(SignedString("cn", tc.method, tc.path, ts, nonce, []byte(tc.body)))))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %d %s", tc.path, w.Code, w.Body)
		}
	}
}

func TestCircleGifts(t *testing.T) {
	s := openStore(t, "cn")
	c := NewCircle(s, nil, testCluster)
	now := time.UnixMilli(1_800_000_000_000)
	c.now = func() time.Time { return now }
	a, b := circleAccount(t, s, "a"), circleAccount(t, s, "b")
	circleName(t, c, a, "Ann")
	circleName(t, c, b, "el")
	for i, tc := range []struct {
		item, app string
		n         int
	}{
		{"flower", "english", 0}, {"flower", "english", 3}, {"coffee", "english", 10},
		{"egg", "english", 10}, {"leaf", "english", 3}, {"tomato", "english", 1},
		{"coffee", "other", 3},
	} {
		th := Throw{ID: "0123456789abcde" + jsonNumber(i), From: a.Account, To: b.Account, App: tc.app, Item: tc.item, N: tc.n, At: now.UnixMilli()}
		if !c.merge(circleUpdate{Account: a.Account, Throw: &th}) {
			t.Fatal(th)
		}
	}
	want := map[string]int{"flower": 4, "coffee": 10}
	for _, advance := range []time.Duration{0, 24 * time.Hour, time.Millisecond} {
		now = now.Add(advance)
		if advance == time.Millisecond {
			want = nil
		}
		me, peer := circleGet(t, c, b, false), circleGet(t, c, a, false)
		if !reflect.DeepEqual(me.Me.Gifts, want) || len(peer.Peers) != 1 || !reflect.DeepEqual(peer.Peers[0].Gifts, want) || len(peer.Me.Gifts) != 0 {
			t.Fatal("gift totals", me, peer)
		}
		w := httptest.NewRecorder()
		c.view(w, httptest.NewRequest("GET", "/v1/circle?app=english", nil), a, nil)
		if want == nil && strings.Contains(w.Body.String(), `"gifts"`) {
			t.Fatal("empty gifts must be absent", w.Body)
		}
	}
}

func TestCircleConcurrentMerge(t *testing.T) {
	s := openStore(t, "cn")
	c := NewCircle(s, nil, testCluster)
	d := circleAccount(t, s, "parallel")
	circleName(t, c, d, "parallel")
	var wg sync.WaitGroup
	for i := int64(1); i <= 100; i++ {
		wg.Add(1)
		go func(seq int64) {
			defer wg.Done()
			c.merge(circleUpdate{Account: d.Account, Activity: &Activity{Account: d.Account, App: "english", Seq: seq, Today: int32(seq)}})
		}(i)
	}
	wg.Wait()
	c.mu.Lock()
	a := c.act[d.Account]["english"]
	c.mu.Unlock()
	if a.Seq != 100 || a.Today != 100 {
		t.Fatal(a)
	}
}

func TestCircleRemoteHiddenOpClears(t *testing.T) {
	a, b := openStore(t, "cn"), openStore(t, "intl")
	c, d := NewCircle(a, nil, testCluster), NewCircle(b, nil, testCluster)
	writer := circleAccount(t, a, "writer")
	circleName(t, c, writer, "writer")
	if err := b.ApplyRemote(a.AllOps()); err != nil {
		t.Fatal(err)
	}
	circleReport(t, d, writer, 1, 10)
	circleGet(t, d, writer, true)
	circlePost(t, c, writer, true, `{"hidden":true}`)
	if err := b.ApplyRemote(a.AllOps()); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.act) != 0 || len(d.here) != 0 {
		t.Fatal("applying hidden op must clear memory without peer clear")
	}
}

func TestCircleSortingAndAppIsolation(t *testing.T) {
	s := openStore(t, "cn")
	c := NewCircle(s, nil, testCluster)
	reader := circleAccount(t, s, "reader")
	a, b, z := circleAccount(t, s, "a"), circleAccount(t, s, "b"), circleAccount(t, s, "z")
	circleName(t, c, a, "A")
	circleName(t, c, b, "B")
	circleName(t, c, z, "Z")
	circleReport(t, c, a, 1, 20)
	circleGet(t, c, z, true)
	v := circleGet(t, c, reader, false)
	if len(v.Peers) != 3 || v.Peers[0].Name != "Z" || v.Peers[1].Name != "A" || v.Peers[2].Name != "B" {
		t.Fatal(v)
	}
	w := httptest.NewRecorder()
	c.view(w, httptest.NewRequest("GET", "/v1/circle?app=other", nil), reader, nil)
	var other CircleView
	if err := json.Unmarshal(w.Body.Bytes(), &other); err != nil {
		t.Fatal(err)
	}
	for _, p := range other.Peers {
		if p.Active || p.Online || p.Today != 0 {
			t.Fatal("apps mixed", other)
		}
	}
}

// The pushing node pulls state from its peer when the peer does not forward updates.
func TestCirclePullFromIntl(t *testing.T) {
	a, b := openStore(t, "cn"), openStore(t, "intl")
	p := &Peer{Self: "cn", Other: "intl", Secret: testCluster, URL: "http://peer", Push: true}
	q := &Peer{Self: "intl", Other: "cn", Secret: testCluster, URL: "http://peer"}
	cn, intl := NewCircle(a, p, p.Secret), NewCircle(b, q, q.Secret)
	// circleReport's day is 20261111: pin the clocks there, or today reads 0 once that date is past.
	day := func() time.Time { return time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC) }
	cn.now, intl.now = day, day
	forwarded := make(chan int, 10)
	q.Client = &http.Client{Transport: circleTransport(func(r *http.Request) (*http.Response, error) {
		forwarded <- 1
		return nil, errors.New("intl must not call cn")
	})}
	pulls := make(chan int, 10)
	p.Client = &http.Client{Transport: circleTransport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		if r.Method == "GET" {
			intl.servePeerState(w, r)
			pulls <- w.Code
		} else {
			intl.servePeer(w, r)
		}
		return w.Result(), nil
	})}
	me := circleAccount(t, a, "reader")
	writer := circleAccount(t, a, "writer")
	circleName(t, cn, writer, "朋友")
	if err := b.ApplyRemote(a.AllOps()); err != nil {
		t.Fatal(err)
	}
	circleReport(t, intl, writer, 4, 7)
	circleGet(t, intl, writer, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go cn.RunPull(ctx, 10*time.Millisecond)
	deadline := time.After(5 * time.Second)
	for {
		select {
		case code := <-pulls:
			if code != 200 {
				t.Fatal("pull", code)
			}
		case <-deadline:
			t.Fatal("no pull")
		}
		v := circleGet(t, cn, me, false)
		if len(v.Peers) == 1 && v.Peers[0].Today == 7 && v.Peers[0].Online {
			break
		}
	}
	select {
	case <-forwarded:
		t.Fatal("intl forwarded to cn")
	default:
	}
	// A pull without the peer signature is refused.
	w := httptest.NewRecorder()
	intl.servePeerState(w, httptest.NewRequest("GET", "/v1/peer/circle", nil))
	if w.Code != 401 {
		t.Fatal("unsigned pull", w.Code)
	}
}

// The Mac polls every 30 s with idle seconds; the newer of here=1
// and here=2 decides, so the poll that crosses 5 min idle shows away at once
// (review: an unexpired here no longer hides it), Seen is the last input
// (review: idle polls no longer push it), and away expires after 90 s.
func TestCircleAwayLifecycle(t *testing.T) {
	s := openStore(t, "cn")
	c := NewCircle(s, nil, testCluster)
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	me := circleAccount(t, s, "reader")
	writer := circleAccount(t, s, "writer")
	circleName(t, c, writer, "朋友")

	circleGetHere(t, c, writer, "1")
	seenAt := now.UnixMilli()
	if p := circleGet(t, c, me, false).Peers[0]; !p.Online || p.Away || p.Seen != seenAt {
		t.Fatal("here=1 should be online with Seen", p)
	}

	// No input after that: the 30 s polls report growing idle and keep Seen put.
	for idle := 30; idle < 300; idle += 30 {
		now = now.Add(30 * time.Second)
		circleGetHere(t, c, writer, "1&idle="+strconv.Itoa(idle))
		if p := circleGet(t, c, me, false).Peers[0]; !p.Online || p.Away || p.Seen != seenAt {
			t.Fatal("idle poll moved Seen or left online", idle, p, seenAt)
		}
	}
	// The poll at 5 minutes idle says here=2: away right away, here 30 s old or not.
	now = now.Add(30 * time.Second)
	circleGetHere(t, c, writer, "2&idle=300")
	p := circleGet(t, c, me, false).Peers[0]
	if p.Online || !p.Away || p.Seen != seenAt {
		t.Fatal("here=2 should be away at once with Seen at the last input", p, seenAt)
	}
	if v := circleGet(t, c, me, false); len(v.Peers) != 1 || v.Peers[0].Online {
		t.Fatal("away still counted online", v)
	}

	// Away heartbeats keep the away flag fresh for 90 s.
	now = now.Add(80 * time.Second)
	if p := circleGet(t, c, me, false).Peers[0]; !p.Away {
		t.Fatal("away expired too soon", p)
	}
	now = now.Add(11 * time.Second)
	if p := circleGet(t, c, me, false).Peers[0]; p.Away || p.Online {
		t.Fatal("away did not expire after 90 s", p)
	}

	// here=1 again drops away and goes back online.
	now = now.Add(time.Second)
	circleGetHere(t, c, writer, "1")
	if p := circleGet(t, c, me, false).Peers[0]; !p.Online || p.Away {
		t.Fatal("here=1 did not clear away", p)
	}
}

// Away people sort between online and offline; an away flag never counts as online.
func TestCircleAwaySorting(t *testing.T) {
	s := openStore(t, "cn")
	c := NewCircle(s, nil, testCluster)
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	me := circleAccount(t, s, "reader")
	zon, aaway, moff := circleAccount(t, s, "zon"), circleAccount(t, s, "aaway"), circleAccount(t, s, "moff")
	circleName(t, c, zon, "Zoe")
	circleName(t, c, aaway, "Aaron") // alphabetically first, but away sorts after online
	circleName(t, c, moff, "Mia")

	circleGetHere(t, c, zon, "1")
	now = now.Add(-10 * time.Minute)
	circleGetHere(t, c, aaway, "1") // old here, so Aaron is no longer online
	now = now.Add(10 * time.Minute)
	circleGetHere(t, c, aaway, "2") // Aaron is now away

	v := circleGet(t, c, me, false)
	if len(v.Peers) != 3 {
		t.Fatal(v)
	}
	if v.Peers[0].Name != "Zoe" || v.Peers[1].Name != "Aaron" || v.Peers[2].Name != "Mia" {
		t.Fatal("want online, away, offline", v)
	}
	if !v.Peers[0].Online || !v.Peers[1].Away || v.Peers[2].Online || v.Peers[2].Away {
		t.Fatal(v)
	}

	// Once Aaron is back to here=1 he joins the online group and sorts by name.
	now = now.Add(30 * time.Second)
	circleGetHere(t, c, aaway, "1")
	v = circleGet(t, c, me, false)
	if v.Peers[0].Name != "Aaron" || !v.Peers[0].Online || v.Peers[0].Away {
		t.Fatal("here=1 did not clear away in sorting", v)
	}
}

// The away time rides the same peer paths as here: an immediate forward and the
// periodic snapshot/pull. A pulled old here time must not clear a newer away.
func TestCircleAwayPeerSync(t *testing.T) {
	a, b := openStore(t, "cn"), openStore(t, "intl")
	p := &Peer{Self: "cn", Other: "intl", Secret: testCluster, URL: "http://peer", Push: true}
	q := &Peer{Self: "intl", Other: "cn", Secret: testCluster, URL: "http://peer"}
	c, d := NewCircle(a, p, p.Secret), NewCircle(b, q, q.Secret)
	done := make(chan int, 10)
	circleLink(c, d, done)
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	c.now, d.now = func() time.Time { return now }, func() time.Time { return now }
	me := circleAccount(t, a, "reader")
	writer := circleAccount(t, a, "writer")
	circleName(t, c, writer, "朋友")
	if err := b.ApplyRemote(a.AllOps()); err != nil {
		t.Fatal(err)
	}

	circleGetHere(t, c, writer, "1") // here at now; forward
	circleForwarded(t, done)
	seenAt := now.UnixMilli()
	now = now.Add(5 * time.Minute)
	circleGetHere(t, c, writer, "2&idle=300") // away at now+5m, last input at seenAt; forward
	circleForwarded(t, done)

	// The peer that received the forwards sees away with the old Seen.
	dp := circleGet(t, d, me, false).Peers[0]
	if !dp.Away || dp.Online || dp.Seen != seenAt {
		t.Fatal("forwarded away", dp, seenAt)
	}

	// The snapshot carries away, and merging it into a fresh node keeps away
	// even though the here update is older (no AwayClear in snapshots).
	hasAway := false
	for _, u := range c.snapshot() {
		if u.Away != 0 {
			hasAway = true
		}
	}
	if !hasAway {
		t.Fatal("snapshot missing away")
	}
	sb := openStore(t, "intl")
	if err := sb.ApplyRemote(a.AllOps()); err != nil {
		t.Fatal(err)
	}
	e := NewCircle(sb, nil, testCluster)
	e.now = func() time.Time { return now }
	for _, u := range c.snapshot() {
		if !validUpdate(u) {
			t.Fatal("invalid snapshot update", u)
		}
		e.merge(u)
	}
	ep := circleGet(t, e, me, false).Peers[0]
	if !ep.Away || ep.Seen != seenAt {
		t.Fatal("pulled away", ep, seenAt)
	}
}

// An away report without idle leaves Seen at the last
// known input instead of moving it to now.
func TestCircleAwayWithoutIdleKeepsSeen(t *testing.T) {
	s := openStore(t, "cn")
	c := NewCircle(s, nil, testCluster)
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	me := circleAccount(t, s, "reader")
	writer := circleAccount(t, s, "writer")
	circleName(t, c, writer, "朋友")
	circleGetHere(t, c, writer, "1&idle=270")
	seenAt := now.UnixMilli() - 270000
	now = now.Add(30 * time.Second)
	circleGetHere(t, c, writer, "2")
	if p := circleGet(t, c, me, false).Peers[0]; !p.Away || p.Seen != seenAt {
		t.Fatal("away without idle moved Seen", p, seenAt)
	}
}

// Forwards travel on their own goroutines, so a newer away may
// land before an older here. Merging in either order gives the same answer.
func TestCircleAwayOutOfOrder(t *testing.T) {
	s := openStore(t, "intl")
	c := NewCircle(s, nil, testCluster)
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	me := circleAccount(t, s, "reader")
	writer := circleAccount(t, s, "writer")
	circleName(t, c, writer, "朋友")
	t0 := now.UnixMilli()
	c.merge(circleUpdate{Account: writer.Account, App: "english", Away: t0 + 30000, Input: t0 - 270000})
	c.merge(circleUpdate{Account: writer.Account, App: "english", Here: t0, Input: t0 - 240000})
	now = now.Add(30 * time.Second)
	p := circleGet(t, c, me, false).Peers[0]
	if !p.Away || p.Online || p.Seen != t0-240000 {
		t.Fatal("older here undid newer away", p)
	}
}
