package cloud

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// fakeGitHubUser is a GitHub whose signed-in user and /user/emails answer the test sets.
type fakeGitHubUser struct {
	srv          *httptest.Server
	mu           sync.Mutex
	user, emails string // JSON; emails "" answers 404 (no user:email grant)
}

func newFakeGitHubUser(t *testing.T, n *node) *fakeGitHubUser {
	g := &fakeGitHubUser{}
	mux := http.NewServeMux()
	mux.HandleFunc("/login/oauth/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if !strings.Contains(q.Get("scope"), "user:email") {
			http.Error(w, "scope", 400)
			return
		}
		http.Redirect(w, r, q.Get("redirect_uri")+"?code=c&state="+url.QueryEscape(q.Get("state")), 302)
	})
	mux.HandleFunc("/login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"access_token":"tok"}`)) })
	mux.HandleFunc("/user", func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		w.Write([]byte(g.user))
	})
	mux.HandleFunc("/user/emails", func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.emails == "" {
			http.Error(w, "not found", 404)
			return
		}
		w.Write([]byte(g.emails))
	})
	g.srv = httptest.NewServer(mux)
	t.Cleanup(g.srv.Close)
	if n.auth.OAuth == nil {
		n.auth.OAuth = map[string]OAuthProvider{}
	}
	n.auth.OAuth["github"] = &GitHub{ClientID: "id", ClientSecret: "s", AuthBase: g.srv.URL, APIBase: g.srv.URL}
	n.auth.PublicURL = n.srv.URL
	return g
}

func (g *fakeGitHubUser) as(user, emails string) {
	g.mu.Lock()
	g.user, g.emails = user, emails
	g.mu.Unlock()
}

// browse follows the provider's redirects as a browser would, to the heya:// result.
func browse(t *testing.T, u string) string {
	t.Helper()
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
	loc := resp.Header.Get("Location")
	r := strings.TrimPrefix(loc, "heya://login?r=")
	if r == loc || r == "" {
		t.Fatalf("app redirect %q", loc)
	}
	return r
}

// githubLogin signs p in on n with GitHub as whoever g says.
func (p *phone) githubLogin(n *node, g *fakeGitHubUser, user, emails string) (int, map[string]any) {
	p.t.Helper()
	g.as(user, emails)
	_, out := call(p.t, "POST", n.srv.URL+"/v1/auth/oauth/github/start", nil, nil)
	flow := out["flow"].(string)
	r := browse(p.t, out["url"].(string))
	st, out := call(p.t, "POST", n.srv.URL+"/v1/auth/oauth/finish", map[string]any{"flow": flow, "result": r,
		"device": NewDevice{Kind: KindClient, Name: p.name, Key: p.pub}, "sig": p.sign(JoinMessage(flow, p.pub))}, nil)
	if st == 200 {
		p.id, p.acc = DeviceID(out["device"].(string)), AccountID(out["account"].(string))
	}
	return st, out
}

func emails(email string, primary, verified bool) string {
	b := func(v bool) string {
		if v {
			return "true"
		}
		return "false"
	}
	return `[{"email":"other@x.com","primary":false,"verified":true},{"email":"` + email + `","primary":` + b(primary) + `,"verified":` + b(verified) + `}]`
}

func deviceNames(t *testing.T, p *phone, n *node) []string {
	t.Helper()
	st, out := p.signed(n, "GET", "/v1/devices", nil)
	if st != 200 {
		t.Fatalf("devices %d %v", st, out)
	}
	var names []string
	for _, d := range out["devices"].([]any) {
		names = append(names, d.(map[string]any)["name"].(string))
	}
	return names
}

// confirmMailed confirms a merge offer that needs a mailed code: the first confirm mails
// it to addr (masked shown), the second brings it.
func confirmMailed(t *testing.T, p *phone, n *node, token any, addr, shown string) (int, map[string]any) {
	t.Helper()
	st, out := p.signed(n, "POST", "/v1/account/merge", map[string]any{"token": token})
	if st != 202 || out["codeTo"] != shown {
		t.Fatalf("first confirm %d %v, want 202 codeTo %s", st, out, shown)
	}
	return p.signed(n, "POST", "/v1/account/merge", map[string]any{"token": token, "code": n.mail.last(addr)})
}

// GitHub 说已验证的主邮箱是别人账号的，不直接进那个账号：单建 GitHub 账号，
// 带合并提议，确认时要当场发到那个邮箱的验证码。以前拥有这个地址的人（离职员工的公司邮箱）收不到码，
// 就接管不了；码输错五次提议作废。信是合并专用的，写明哪个 GitHub 在请求。
func TestGitHubVerifiedEmailMergesOnlyWithMailedCode(t *testing.T) {
	_, intl := twoNodes(t)
	g := newFakeGitHubUser(t, intl)
	mac := newDevice(t, "mac")
	if st, out := mac.emailLogin(intl, "Ann@Corp.com"); st != 200 {
		t.Fatalf("email %d %v", st, out)
	}
	resetSends(intl)
	iphone := newDevice(t, "iphone")
	st, out := iphone.githubLogin(intl, g, `{"id":1,"login":"ann"}`, emails("ann@corp.com", true, true))
	m, _ := out["merge"].(map[string]any)
	if st != 200 || iphone.acc == mac.acc || out["new"] != true || m == nil || m["codeTo"] != "a***@corp.com" || out["suggestEmail"] != nil {
		t.Fatalf("github %d %v", st, out)
	}
	if n := len(intl.store.Identities(iphone.acc)); n != 1 {
		t.Fatalf("the GitHub account has %d identities", n)
	}
	// Without the code, or with a wrong one, nothing is merged.
	if st, _ := iphone.signed(intl, "POST", "/v1/account/merge", map[string]any{"token": m["token"], "code": "123456"}); st != 400 {
		t.Fatalf("a code before any was mailed: %d", st)
	}
	st, out = iphone.signed(intl, "POST", "/v1/account/merge", map[string]any{"token": m["token"]})
	if st != 202 || out["codeTo"] != "a***@corp.com" || intl.mail.last("ann@corp.com") == "" || intl.mail.mergeFrom("ann@corp.com") != "ann" {
		t.Fatalf("first confirm %d %v, letter for GitHub %q", st, out, intl.mail.mergeFrom("ann@corp.com"))
	}
	if st, _ := iphone.signed(intl, "POST", "/v1/account/merge", map[string]any{"token": m["token"], "code": "x"}); st != 400 || intl.store.SameAccount(iphone.acc, mac.acc) {
		t.Fatalf("a wrong code: %d", st)
	}
	st, out = iphone.signed(intl, "POST", "/v1/account/merge", map[string]any{"token": m["token"], "code": intl.mail.last("ann@corp.com")})
	if st != 200 || !intl.store.SameAccount(iphone.acc, mac.acc) {
		t.Fatalf("merge with the code %d %v", st, out)
	}
	if names := deviceNames(t, iphone, intl); len(names) != 2 {
		t.Fatalf("the iPhone sees %v", names)
	}

	// The address's former owner: GitHub still says verified, the mail goes to its owner now.
	victim := newDevice(t, "victim")
	resetSends(intl)
	if st, out := victim.emailLogin(intl, "ops@corp.com"); st != 200 {
		t.Fatalf("victim %d %v", st, out)
	}
	resetSends(intl)
	former := newDevice(t, "former")
	_, out = former.githubLogin(intl, g, `{"id":2,"login":"former"}`, emails("ops@corp.com", true, true))
	token := out["merge"].(map[string]any)["token"]
	if st, _ := former.signed(intl, "POST", "/v1/account/merge", map[string]any{"token": token}); st != 202 {
		t.Fatalf("first confirm %d", st)
	}
	for i := 0; i < codeTries; i++ {
		if st, _ := former.signed(intl, "POST", "/v1/account/merge", map[string]any{"token": token, "code": "00000" + string(rune('0'+i))}); st != 400 {
			t.Fatalf("guess %d: %d", i, st)
		}
	}
	if st, _ := former.signed(intl, "POST", "/v1/account/merge", map[string]any{"token": token, "code": intl.mail.last("ops@corp.com")}); st != 410 {
		t.Fatalf("the offer outlived five wrong codes: %d", st)
	}
	if intl.store.SameAccount(former.acc, victim.acc) || former.acc == victim.acc {
		t.Fatal("the former owner got in")
	}

}

// 要邀请码时，新 GitHub 账号照样要邀请码，哪怕它的主邮箱已经有账号（不然受邀的人把自己的
// 邮箱轮流挂到别人的 GitHub 上就能给人白建账号）。这时回 use-email：先用邮箱登录，再到账号页添加 GitHub，
// 添加不要邀请码。
func TestGitHubWithAnAccountsAddressStillNeedsAnInvite(t *testing.T) {
	_, intl := twoNodes(t)
	g := newFakeGitHubUser(t, intl)
	mac := newDevice(t, "mac")
	if st, out := mac.emailLogin(intl, "ann@corp.com"); st != 200 {
		t.Fatalf("email %d %v", st, out)
	}
	intl.auth.Invites = true
	for i, gh := range []string{`{"id":11,"login":"ann"}`, `{"id":12,"login":"friend"}`} {
		p := newDevice(t, "p")
		if st, out := p.githubLogin(intl, g, gh, emails("ann@corp.com", true, true)); st != 403 || out["error"] != "use-email" {
			t.Fatalf("%d: new GitHub with an account's address, no invite: %d %v", i, st, out)
		}
	}
	nobody := newDevice(t, "nobody")
	if st, out := nobody.githubLogin(intl, g, `{"id":13,"login":"new"}`, emails("new@corp.com", true, true)); st != 403 || out["error"] != "invite-required" {
		t.Fatalf("new GitHub, address no one's, no invite %d %v", st, out)
	}
	// The way in: the address's account adds GitHub; no invite for that.
	g.as(`{"id":11,"login":"ann"}`, emails("ann@corp.com", true, true))
	_, out := mac.signed(intl, "POST", "/v1/identities/oauth/github/start", nil)
	st, out := mac.signed(intl, "POST", "/v1/identities/oauth/finish", map[string]any{"flow": out["flow"], "result": browse(t, out["url"].(string))})
	if st != 200 || out["linked"] != true || out["merge"] != nil || out["suggestEmail"] != nil {
		t.Fatalf("add GitHub %d %v", st, out)
	}
	again := newDevice(t, "again")
	if st, out := again.githubLogin(intl, g, `{"id":11,"login":"ann"}`, emails("ann@corp.com", true, true)); st != 200 || again.acc != mac.acc {
		t.Fatalf("GitHub after adding %d %v", st, out)
	}
}

// Google 担保的是审核邮箱时，不进审核账号、不把审核邮箱挂到别的账号上，也不提议合并。
func TestGoogleWithTheReviewAddressStaysApart(t *testing.T) {
	_, intl := twoNodes(t)
	a := intl.auth
	a.ReviewEmail, a.ReviewCode = "review@example.com", "837281845219"
	reviewHash := IdentityHash(testCluster, "email", "review@example.com")
	google := func(sub string) Login {
		t.Helper()
		l, err := a.signIn(&flow{id: "f" + sub, kind: "google", subject: sub, display: "google: r***@example.com", email: "review@example.com", region: "intl"},
			NewDevice{Kind: KindClient, Name: "g", Key: key(t)})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	// Before the reviewer ever signed in: the address is not taken by the Google account.
	l := google("g-1")
	if _, ok := intl.store.AccountByIdentity(reviewHash); ok || len(intl.store.Identities(l.Account)) != 1 {
		t.Fatalf("the review address went to the Google account: %v", intl.store.Identities(l.Account))
	}
	rev := newDevice(t, "Reviewer iPhone")
	if st, out := rev.codeLogin(intl, "review@example.com", "837281845219"); st != 200 || rev.acc == l.Account {
		t.Fatalf("reviewer %d %v", st, out)
	}
	// After: a new Google is its own account, no offer; the reviewer's account gains nothing.
	l = google("g-2")
	if l.Account == rev.acc || l.Merge != nil || len(intl.store.Identities(rev.acc)) != 1 {
		t.Fatalf("Google with the review address: %+v, reviewer has %v", l, intl.store.Identities(rev.acc))
	}
}

// Adding a Google that vouches for the review address, before the reviewer ever signed
// in, links the Google only: the address stays free for the reviewer's fixed code.
func TestAddingGoogleLeavesTheReviewAddress(t *testing.T) {
	_, intl := twoNodes(t)
	a := intl.auth
	a.ReviewEmail, a.ReviewCode = "review@example.com", "837281845219"
	reviewHash := IdentityHash(testCluster, "email", "review@example.com")
	owner := newDevice(t, "owner")
	if st, out := owner.emailLogin(intl, "owner@example.com"); st != 200 {
		t.Fatalf("owner %d %v", st, out)
	}
	by, _ := intl.store.Device(owner.id)
	out, err := a.linkProven(by, &flow{kind: "google", subject: "g-9", display: "google: r***@example.com", email: "review@example.com"})
	if err != nil || !out.Linked || out.Merge != nil {
		t.Fatalf("link: %+v %v", out, err)
	}
	if _, ok := intl.store.AccountByIdentity(reviewHash); ok {
		t.Fatal("the review address was added to the owner's account")
	}
}

// GitHub 的邮箱不自动挂到新账号或已有的 GitHub 账号上，免得有人先用 GitHub 把别人的
// 邮箱占了；只回「建议添加这个邮箱」，用邮箱验证码添加后，邮箱登录才进这个账号。
func TestGitHubEmailIsOnlySuggested(t *testing.T) {
	cn, intl := twoNodes(t)
	g := newFakeGitHubUser(t, intl)
	squatter := newDevice(t, "squatter")
	st, out := squatter.githubLogin(intl, g, `{"id":5,"login":"sq"}`, emails("carol@corp.com", true, true))
	if st != 200 || out["new"] != true || out["suggestEmail"] != "carol@corp.com" || out["merge"] != nil {
		t.Fatalf("github %d %v", st, out)
	}
	if n := len(intl.store.Identities(squatter.acc)); n != 1 {
		t.Fatalf("the address was linked: %d identities", n)
	}
	carol := newDevice(t, "carol")
	if st, _ := carol.emailLogin(cn, "carol@corp.com"); st != 200 || carol.acc == squatter.acc {
		t.Fatal("the address signs in to the GitHub account")
	}

	// A known GitHub account gets the suggestion too; added by email code, it is that account's.
	bob := newDevice(t, "bob-mac")
	if st, out := bob.githubLogin(intl, g, `{"id":6,"login":"bob"}`, ""); st != 200 || out["suggestEmail"] != nil {
		t.Fatalf("bob %d %v", st, out)
	}
	bob2 := newDevice(t, "bob-mini")
	_, out = bob2.githubLogin(intl, g, `{"id":6,"login":"bob"}`, emails("bob@corp.com", true, true))
	if bob2.acc != bob.acc || out["suggestEmail"] != "bob@corp.com" || len(intl.store.Identities(bob.acc)) != 1 {
		t.Fatalf("bob again %v", out)
	}
	_, out = bob2.signed(intl, "POST", "/v1/identities/code/start", map[string]any{"kind": "email", "to": out["suggestEmail"]})
	if st, out := bob2.signed(intl, "POST", "/v1/identities/code/finish", map[string]any{"flow": out["flow"], "code": intl.mail.last("bob@corp.com")}); st != 200 || out["linked"] != true {
		t.Fatalf("add the address %d %v", st, out)
	}
	eventually(t, "cn learns bob's address", func() bool { return len(cn.store.Identities(bob.acc)) == 2 })
	phone := newDevice(t, "bob-phone")
	if st, _ := phone.emailLogin(cn, "bob@corp.com"); st != 200 || phone.acc != bob.acc {
		t.Fatalf("bob email: %s, want %s", phone.acc, bob.acc)
	}
	// Signed in with GitHub again: the address is the account's already, nothing to suggest.
	_, out = newDevice(t, "bob-air").githubLogin(intl, g, `{"id":6,"login":"bob"}`, emails("bob@corp.com", true, true))
	if out["suggestEmail"] != nil || out["merge"] != nil {
		t.Fatalf("bob third %v", out)
	}
}

// 审核员的账号（身份里有 Auth.ReviewEmail）不能绑别的登录方式、不能合并，也不给它或
// 别人发和它合并的提议。
func TestReviewAccountNeitherLinksNorMerges(t *testing.T) {
	_, intl := twoNodes(t)
	g := newFakeGitHubUser(t, intl)
	intl.auth.ReviewEmail, intl.auth.ReviewCode = "review@example.com", "837281845219"
	rev := newDevice(t, "Reviewer iPhone")
	if st, out := rev.codeLogin(intl, "review@example.com", "837281845219"); st != 200 {
		t.Fatalf("reviewer %d %v", st, out)
	}
	ann := newDevice(t, "ann")
	ann.emailLogin(intl, "ann@corp.com")
	for _, c := range []struct {
		path string
		body map[string]any
	}{
		{"/v1/identities/code/start", map[string]any{"kind": "email", "to": "x@corp.com"}},
		{"/v1/identities/code/finish", map[string]any{"flow": "f", "code": "1"}},
		{"/v1/identities/oauth/github/start", nil},
		{"/v1/identities/oauth/finish", map[string]any{"flow": "f", "result": "r"}},
		{"/v1/account/merge", map[string]any{"token": "t"}},
	} {
		if st, out := rev.signed(intl, "POST", c.path, c.body); st != 403 {
			t.Fatalf("reviewer %s: %d %v", c.path, st, out)
		}
	}
	// Someone proving the reviewer's address (Apple has it; the code is mailed): no offer.
	resetSends(intl)
	_, out := ann.signed(intl, "POST", "/v1/identities/code/start", map[string]any{"kind": "email", "to": "review@example.com"})
	if st, out := ann.signed(intl, "POST", "/v1/identities/code/finish", map[string]any{"flow": out["flow"], "code": intl.mail.last("review@example.com")}); st != 409 || out["merge"] != nil {
		t.Fatalf("link the reviewer's address %d %v", st, out)
	}
	// A GitHub vouching for it: its own account, no offer, no suggestion.
	gh := newDevice(t, "gh")
	if st, out := gh.githubLogin(intl, g, `{"id":9,"login":"r"}`, emails("review@example.com", true, true)); st != 200 || gh.acc == rev.acc || out["merge"] != nil || out["suggestEmail"] != nil {
		t.Fatalf("github with the reviewer's address %d %v", st, out)
	}
	// An offer made before the address became the reviewer's is refused at confirm.
	resetSends(intl)
	other := newDevice(t, "other")
	other.emailLogin(intl, "late@corp.com")
	resetSends(intl)
	_, out = ann.signed(intl, "POST", "/v1/identities/code/start", map[string]any{"kind": "email", "to": "late@corp.com"})
	_, out = ann.signed(intl, "POST", "/v1/identities/code/finish", map[string]any{"flow": out["flow"], "code": intl.mail.last("late@corp.com")})
	token := out["merge"].(map[string]any)["token"]
	intl.auth.ReviewEmail = "late@corp.com"
	if st, _ := ann.signed(intl, "POST", "/v1/account/merge", map[string]any{"token": token}); st != 403 || intl.store.SameAccount(ann.acc, other.acc) {
		t.Fatalf("merged into the reviewer's account: %d", st)
	}
}

// GitHub 的邮箱没验证过、不是主邮箱、是 noreply 的、或没给读邮箱的权限，都不算；
// 各是各的账号，也不给合并的提议，那个邮箱的验证码登录照旧进原来的账号。
func TestGitHubUnverifiedEmailCannotJoin(t *testing.T) {
	_, intl := twoNodes(t)
	g := newFakeGitHubUser(t, intl)
	for i, c := range []struct{ email, list string }{
		{"v1@corp.com", emails("v1@corp.com", true, false)}, // primary, not verified
		{"v2@corp.com", `[{"email":"v2@corp.com","primary":false,"verified":true},{"email":"x2@corp.com","primary":true,"verified":false}]`}, // verified, not primary
		{"v3@corp.com", ""},   // no user:email grant
		{"v4@corp.com", `[]`}, // none
		{"5+v5@users.noreply.github.com", emails("5+v5@users.noreply.github.com", true, true)},
	} {
		victim := newDevice(t, "victim")
		if st, out := victim.emailLogin(intl, c.email); st != 200 {
			t.Fatalf("%d email %d %v", i, st, out)
		}
		attacker := newDevice(t, "attacker")
		st, out := attacker.githubLogin(intl, g, `{"id":`+[]string{"101", "102", "103", "104", "105"}[i]+`,"login":"x"}`, c.list)
		if st != 200 || attacker.acc == victim.acc || out["merge"] != nil {
			t.Fatalf("%d %s: github %d %v, joined the victim: %v", i, c.list, st, out, attacker.acc == victim.acc)
		}
		if len(intl.store.Identities(attacker.acc)) != 1 {
			t.Fatalf("%d: an unproven address was linked: %v", i, intl.store.Identities(attacker.acc))
		}
		resetSends(intl)
		again := newDevice(t, "victim-2")
		if st, _ := again.emailLogin(intl, c.email); st != 200 || again.acc != victim.acc {
			t.Fatalf("%d: the address now signs in to %s, want %s", i, again.acc, victim.acc)
		}
	}
}

// 已经分成两个账号的人（改动之前的 GitHub 账号带一台 Mac 和它的 pal，邮箱账号
// 带一部 iPhone）。用 GitHub 登录时提议合并，在新设备上点合并、输入发到邮箱的验证码后两个账号成一个：
// iPhone 看得到 Mac 和 pal，邮箱和 GitHub 都进这个账号，两个节点一致。
func TestMergeSplitAccountsAtSignIn(t *testing.T) {
	cn, intl := twoNodes(t)
	g := newFakeGitHubUser(t, intl)
	ghUser := `{"id":77,"login":"ann"}`
	// Before this change: GitHub gave no address, so the GitHub account has none.
	mac := newDevice(t, "Ann 的 Mac")
	g.as(ghUser, "")
	if st, out := mac.githubLogin(intl, g, ghUser, ""); st != 200 {
		t.Fatalf("old github %d %v", st, out)
	}
	pal, _, err := intl.store.AddDeviceFor(mac.id, mac.acc, KindHost, "mac-a", key(t), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	iphone := newDevice(t, "Ann 的 iPhone")
	if st, out := iphone.emailLogin(cn, "ann@corp.com"); st != 200 || iphone.acc == mac.acc {
		t.Fatalf("email %d %v", st, out)
	}
	eventually(t, "intl learns the email account", func() bool {
		_, ok := intl.store.AccountByIdentity(IdentityHash(testCluster, "email", "ann@corp.com"))
		return ok
	})

	// Now GitHub vouches for the address: the sign-in lands in the GitHub account and offers the merge.
	mac2 := newDevice(t, "Ann 的 Mac mini")
	st, out := mac2.githubLogin(intl, g, ghUser, emails("ann@corp.com", true, true))
	if st != 200 || mac2.acc != mac.acc {
		t.Fatalf("github %d %v", st, out)
	}
	m, _ := out["merge"].(map[string]any)
	if m == nil || m["token"] == "" {
		t.Fatalf("no merge offer: %v", out)
	}
	if ids := m["identities"].([]any); len(ids) != 1 || ids[0] != "a***@corp.com" {
		t.Fatalf("offer identities %v", ids)
	}
	if devs := m["devices"].([]any); len(devs) != 1 || devs[0].(map[string]any)["name"] != "Ann 的 iPhone" {
		t.Fatalf("offer devices %v", devs)
	}
	// Not someone else's token, and not on the other node (offers live where they were made).
	if st, _ := mac.signed(intl, "POST", "/v1/account/merge", map[string]any{"token": m["token"]}); st != 410 {
		t.Fatalf("another device used the offer: %d", st)
	}
	// that try used the token up: sign in again for a fresh offer
	mac3 := newDevice(t, "Ann 的 MacBook")
	_, out = mac3.githubLogin(intl, g, ghUser, emails("ann@corp.com", true, true))
	token := out["merge"].(map[string]any)["token"]
	if st, _ := mac3.signed(cn, "POST", "/v1/account/merge", map[string]any{"token": token}); st != 410 {
		t.Fatalf("the offer worked on the other node: %d", st)
	}
	_, out = mac3.githubLogin(intl, g, ghUser, emails("ann@corp.com", true, true))
	token = out["merge"].(map[string]any)["token"]
	st, out = confirmMailed(t, mac3, intl, token, "ann@corp.com", "a***@corp.com")
	if st != 200 {
		t.Fatalf("merge %d %v", st, out)
	}
	if st, _ := mac3.signed(intl, "POST", "/v1/account/merge", map[string]any{"token": token}); st != 410 {
		t.Fatalf("the offer worked twice: %d", st)
	}
	merged := AccountID(out["account"].(string))
	if merged != mac.acc { // the GitHub account was made first
		t.Fatalf("merged into %s, want the older %s", merged, mac.acc)
	}

	// The iPhone, signed in to the email account, sees the Mac and its pal, on either node.
	for _, n := range []*node{intl, cn} {
		eventually(t, "the merge reaches "+string(n.id), func() bool { return n.store.Canon(iphone.acc) == merged })
		names := deviceNames(t, iphone, n)
		if len(names) != 5 || !strings.Contains(strings.Join(names, ","), "mac-a") {
			t.Fatalf("%s: the iPhone sees %v", n.id, names)
		}
		st, out := iphone.signed(n, "GET", "/v1/hosts", nil)
		if hosts := out["hosts"].([]any); st != 200 || len(hosts) != 1 || hosts[0].(map[string]any)["id"] != string(pal.ID) {
			t.Fatalf("%s: hosts %d %v", n.id, st, out)
		}
		if d, _ := n.store.Device(iphone.id); d.Account != merged {
			t.Fatalf("%s: the iPhone reads as %s", n.id, d.Account)
		}
	}
	if snapshot(cn.store) != snapshot(intl.store) {
		t.Fatalf("diverged:\n%s\n%s", snapshot(cn.store), snapshot(intl.store))
	}
	// Every way in is the one account now; the iPhone may remove the Mac.
	resetSends(cn)
	ipad := newDevice(t, "ipad")
	if st, _ := ipad.emailLogin(cn, "ann@corp.com"); st != 200 || ipad.acc != merged {
		t.Fatalf("email after merge: %s", ipad.acc)
	}
	if st, _ := iphone.signed(intl, "DELETE", "/v1/devices/"+string(mac2.id), nil); st != 204 {
		t.Fatalf("remove across the merge: %d", st)
	}
	_, acct := iphone.signed(intl, "GET", "/v1/account", nil)
	if acct["account"] != string(merged) || len(acct["identities"].([]any)) != 2 {
		t.Fatalf("account %v", acct)
	}
}

// 已登录的 iPhone 在账号页绑 GitHub，这个 GitHub 已经是另一个账号的，
// 不直接绑，而是提议合并；别的账号的设备、别人的码都合并不了。
func TestMergeByLinkingAnotherMethod(t *testing.T) {
	_, intl := twoNodes(t)
	g := newFakeGitHubUser(t, intl)
	ghUser := `{"id":88,"login":"cat"}`
	mac := newDevice(t, "mac")
	if st, out := mac.githubLogin(intl, g, ghUser, ""); st != 200 {
		t.Fatalf("github %d %v", st, out)
	}
	iphone := newDevice(t, "iphone")
	if st, out := iphone.emailLogin(intl, "cat@corp.com"); st != 200 || iphone.acc == mac.acc {
		t.Fatalf("email %d %v", st, out)
	}
	link := func(p *phone, user, list string) (string, string) {
		g.as(user, list)
		st, out := p.signed(intl, "POST", "/v1/identities/oauth/github/start", nil)
		if st != 200 {
			t.Fatalf("link start %d %v", st, out)
		}
		return out["flow"].(string), browse(t, out["url"].(string))
	}
	// A stranger cannot finish the iPhone's flow, nor finish it as a sign-in.
	flow, r := link(iphone, ghUser, "")
	stranger := newDevice(t, "stranger")
	stranger.emailLogin(intl, "evil@corp.com")
	if st, _ := stranger.signed(intl, "POST", "/v1/identities/oauth/finish", map[string]any{"flow": flow, "result": r}); st != 410 {
		t.Fatalf("a stranger finished the link: %d", st)
	}
	if st, _ := call(t, "POST", intl.srv.URL+"/v1/auth/oauth/finish", map[string]any{"flow": flow, "result": r,
		"device": NewDevice{Kind: KindClient, Name: "x", Key: stranger.pub}, "sig": stranger.sign(JoinMessage(flow, stranger.pub))}, nil); st != 410 {
		t.Fatalf("a link flow finished as a sign-in: %d", st)
	}
	st, out := iphone.signed(intl, "POST", "/v1/identities/oauth/finish", map[string]any{"flow": flow, "result": r})
	m, _ := out["merge"].(map[string]any)
	if st != 200 || out["linked"] != false || m == nil {
		t.Fatalf("link a taken GitHub: %d %v", st, out)
	}
	if st, _ := stranger.signed(intl, "POST", "/v1/account/merge", map[string]any{"token": m["token"]}); st != 410 {
		t.Fatalf("a stranger used the offer: %d", st)
	}
	flow, r = link(iphone, ghUser, "")
	_, out = iphone.signed(intl, "POST", "/v1/identities/oauth/finish", map[string]any{"flow": flow, "result": r})
	if st, out := iphone.signed(intl, "POST", "/v1/account/merge", map[string]any{"token": out["merge"].(map[string]any)["token"]}); st != 200 {
		t.Fatalf("merge %d %v", st, out)
	}
	if !intl.store.SameAccount(mac.acc, iphone.acc) || intl.store.SameAccount(mac.acc, stranger.acc) {
		t.Fatal("wrong accounts merged")
	}

	// A free GitHub links straight in; its verified address is only suggested.
	dog := newDevice(t, "dog")
	dog.emailLogin(intl, "dog@corp.com")
	flow, r = link(dog, `{"id":99,"login":"dog"}`, emails("dog2@corp.com", true, true))
	if st, out := dog.signed(intl, "POST", "/v1/identities/oauth/finish", map[string]any{"flow": flow, "result": r}); st != 200 || out["linked"] != true || out["merge"] != nil || out["suggestEmail"] != "dog2@corp.com" {
		t.Fatalf("link a free GitHub %d %v", st, out)
	}
	if n := len(intl.store.Identities(dog.acc)); n != 2 {
		t.Fatalf("identities %d", n)
	}
	// A GitHub whose address is another account's links, and offers the merge behind a mailed code.
	resetSends(intl)
	flow, r = link(dog, `{"id":98,"login":"dog-old"}`, emails("cat@corp.com", true, true))
	st, out = dog.signed(intl, "POST", "/v1/identities/oauth/finish", map[string]any{"flow": flow, "result": r})
	if m, _ := out["merge"].(map[string]any); st != 200 || out["linked"] != true || m == nil || m["codeTo"] != "c***@corp.com" {
		t.Fatalf("link a GitHub with a taken address %d %v", st, out)
	}
	if st, _ := dog.signed(intl, "POST", "/v1/account/merge", map[string]any{"token": out["merge"].(map[string]any)["token"]}); st != 202 || intl.store.SameAccount(dog.acc, iphone.acc) {
		t.Fatalf("merged without the code: %d", st)
	}
	// An email code for an address of another account offers the merge too; one of a switched-off account does not.
	resetSends(intl)
	_, out = dog.signed(intl, "POST", "/v1/identities/code/start", map[string]any{"kind": "email", "to": "evil@corp.com"})
	st, out = dog.signed(intl, "POST", "/v1/identities/code/finish", map[string]any{"flow": out["flow"], "code": intl.mail.last("evil@corp.com")})
	if st != 200 || out["merge"] == nil {
		t.Fatalf("code link of a taken address %d %v", st, out)
	}
	if err := intl.store.SetDisabled(stranger.acc, true); err != nil {
		t.Fatal(err)
	}
	if st, _ := dog.signed(intl, "POST", "/v1/account/merge", map[string]any{"token": out["merge"].(map[string]any)["token"]}); st != 403 {
		t.Fatalf("merged a switched-off account: %d", st)
	}
	resetSends(intl)
	_, out = dog.signed(intl, "POST", "/v1/identities/code/start", map[string]any{"kind": "email", "to": "evil@corp.com"})
	if st, out := dog.signed(intl, "POST", "/v1/identities/code/finish", map[string]any{"flow": out["flow"], "code": intl.mail.last("evil@corp.com")}); st != 409 {
		t.Fatalf("offer for a switched-off account: %d %v", st, out)
	}
	// A wrong code proves nothing.
	resetSends(intl)
	_, out = dog.signed(intl, "POST", "/v1/identities/code/start", map[string]any{"kind": "email", "to": "cat@corp.com"})
	if st, _ := dog.signed(intl, "POST", "/v1/identities/code/finish", map[string]any{"flow": out["flow"], "code": "000000x"}); st != 400 {
		t.Fatalf("wrong code: %d", st)
	}
}

// A merged account switched off is off as a whole; switched on again, as a whole.
func TestMergedAccountDisabledTogether(t *testing.T) {
	s := openStore(t, "intl")
	a, _, _ := s.SignIn(testCluster, IdentityHash(testCluster, "email", "a@x.com"), "a", "intl")
	b, _, _ := s.SignIn(testCluster, IdentityHash(testCluster, "github", "1"), "github: a", "intl")
	da, _, _ := s.AddDevice(a, KindClient, "a", key(t), nil)
	db, _, _ := s.AddDevice(b, KindClient, "b", key(t), nil)
	if acc, err := s.MergeAccounts(b, a); err != nil || acc != a {
		t.Fatalf("merge %s %v", acc, err)
	}
	if err := s.SetDisabled(b, true); err != nil {
		t.Fatal(err)
	}
	for _, id := range []DeviceID{da.ID, db.ID} {
		if d, _ := s.Device(id); d.Revoked == nil {
			t.Fatalf("%s still in use", id)
		}
	}
	if _, err := s.MergeAccounts(a, b); err != ErrAccountDisabled {
		t.Fatalf("merge a switched-off account: %v", err)
	}
	c, _, _ := s.SignIn(testCluster, IdentityHash(testCluster, "email", "c@x.com"), "c", "intl")
	if _, err := s.MergeAccounts(c, a); err != ErrAccountDisabled {
		t.Fatalf("merge into a switched-off account: %v", err)
	}
	if err := s.SetDisabled(a, false); err != nil || s.Disabled(b) {
		t.Fatalf("switch on %v %v", err, s.Disabled(b))
	}
}

// Two merges that cross during a partition (cn: A+B, intl: B+A and B+C) give the same
// account on both nodes, the oldest.
func TestCrossedMergesConverge(t *testing.T) {
	cn, intl := openStore(t, "cn"), openStore(t, "intl")
	var accs []AccountID
	for _, h := range []string{"a", "b", "c"} {
		acc, _, _ := intl.SignIn(testCluster, IdentityHash(testCluster, "email", h+"@x.com"), h, "intl")
		intl.AddDevice(acc, KindClient, h, key(t), nil)
		accs = append(accs, acc)
	}
	sync2(t, cn, intl)
	if _, err := cn.MergeAccounts(accs[0], accs[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := intl.MergeAccounts(accs[1], accs[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := intl.MergeAccounts(accs[2], accs[1]); err != nil {
		t.Fatal(err)
	}
	sync2(t, cn, intl)
	if snapshot(cn) != snapshot(intl) {
		t.Fatalf("diverged:\n%s\n%s", snapshot(cn), snapshot(intl))
	}
	for _, s := range []*Store{cn, intl} {
		if s.Canon(accs[2]) != accs[0] || len(s.Devices(accs[1])) != 3 || len(s.Identities(accs[2])) != 3 {
			t.Fatalf("%s: canon %s devices %d", s.Node, s.Canon(accs[2]), len(s.Devices(accs[1])))
		}
	}
	// reopening replays the merges
	dir := intl.dir
	intl.Close()
	again, err := Open(dir, "intl")
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if snapshot(again) != snapshot(cn) {
		t.Fatal("replay lost the merges")
	}
}
