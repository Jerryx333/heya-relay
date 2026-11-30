package cloud

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeGoogle answers the three Google endpoints; who signs in is whatever
// userinfo JSON the test set last.
type fakeGoogle struct {
	srv  *httptest.Server
	mu   sync.Mutex
	user string
}

func newFakeGoogle(t *testing.T, n *node) *fakeGoogle {
	g := &fakeGoogle{}
	mux := http.NewServeMux()
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		http.Redirect(w, r, q.Get("redirect_uri")+"?code=c&state="+url.QueryEscape(q.Get("state")), 302)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"access_token":"tok"}`)) })
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		w.Write([]byte(g.user))
	})
	g.srv = httptest.NewServer(mux)
	t.Cleanup(g.srv.Close)
	n.auth.OAuth = map[string]OAuthProvider{"google": &Google{ClientID: "id", ClientSecret: "s",
		AuthURLBase: g.srv.URL + "/auth", TokenURL: g.srv.URL + "/token", Info: g.srv.URL + "/userinfo"}}
	n.auth.PublicURL = n.srv.URL
	return g
}

// googleLogin signs p in on n as the Google user whose userinfo is user.
func (g *fakeGoogle) login(n *node, p *phone, user, invite string) (int, map[string]any) {
	p.t.Helper()
	g.mu.Lock()
	g.user = user
	g.mu.Unlock()
	_, out := call(p.t, "POST", n.srv.URL+"/v1/auth/oauth/google/start", nil, nil)
	flow := out["flow"].(string)
	c := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme == "heya" {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	resp, err := c.Get(out["url"].(string))
	if err != nil {
		p.t.Fatal(err)
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	r := strings.TrimPrefix(loc, "heya://login?r=")
	if r == loc || r == "" {
		p.t.Fatalf("app redirect %q", loc)
	}
	st, out := call(p.t, "POST", n.srv.URL+"/v1/auth/oauth/finish", map[string]any{"flow": flow, "result": r,
		"device": NewDevice{Kind: KindClient, Name: p.name, Key: p.pub, Invite: invite}, "sig": p.sign(JoinMessage(flow, p.pub))}, nil)
	if st == 200 {
		p.id, p.acc = DeviceID(out["device"].(string)), AccountID(out["account"].(string))
	}
	return st, out
}

const annGoogle = `{"sub":"g-1","email":"Ann@Gmail.com","email_verified":true}`

// 先用邮箱验证码注册，再用同一个邮箱的 Google 登录，进的是原来的
// 账号、设备都在；要邀请码时也不用再填。
func TestSameEmailCodeThenGoogle(t *testing.T) {
	_, intl := twoNodes(t)
	g := newFakeGoogle(t, intl)
	mac := newDevice(t, "mac")
	if st, out := mac.emailLogin(intl, "ann@gmail.com"); st != 200 {
		t.Fatalf("email %d %v", st, out)
	}
	intl.auth.Invites = true
	iphone := newDevice(t, "iphone")
	st, out := g.login(intl, iphone, annGoogle, "")
	if st != 200 || iphone.acc != mac.acc || out["new"] != false {
		t.Fatalf("google %d %v: %s, want %s", st, out, iphone.acc, mac.acc)
	}
	if devs := intl.store.Devices(mac.acc); len(devs) != 2 {
		t.Fatalf("devices %v", devs)
	}
	ids := intl.store.Identities(mac.acc)
	if len(ids) != 2 || ids[0].Display != "a***@gmail.com" || ids[1].Display != "google: A***@Gmail.com" {
		t.Fatalf("identities %v", ids)
	}
	// And again: the Google identity now is this account's own.
	again := newDevice(t, "ipad")
	if st, _ := g.login(intl, again, annGoogle, ""); st != 200 || again.acc != mac.acc {
		t.Fatalf("google again %d %s", st, again.acc)
	}
}

// 先 Google 注册，再用同一个邮箱收验证码登录，也是同一个账号（在另一台
// 服务器上登也一样）。
func TestSameEmailGoogleThenCode(t *testing.T) {
	cn, intl := twoNodes(t)
	g := newFakeGoogle(t, intl)
	mac := newDevice(t, "mac")
	st, out := g.login(intl, mac, annGoogle, "")
	if st != 200 || out["new"] != true {
		t.Fatalf("google %d %v", st, out)
	}
	if mac.acc != AccountIDFor(testCluster, IdentityHash(testCluster, "email", "ann@gmail.com")) {
		t.Fatalf("the account is not the one the address derives: %s", mac.acc)
	}
	eventually(t, "cn learns the account", func() bool { _, ok := cn.store.Account(mac.acc); return ok && len(cn.store.Identities(mac.acc)) == 2 })
	iphone := newDevice(t, "iphone")
	if st, out := iphone.emailLogin(cn, "ANN@gmail.com"); st != 200 || iphone.acc != mac.acc || out["new"] != false {
		t.Fatalf("email %d %v: %s, want %s", st, out, iphone.acc, mac.acc)
	}
}

// 改动之前的 Google 账号没留下邮箱。它再用 Google 登一次，邮箱就补
// 上了，之后邮箱验证码也进这个账号；可要是这个邮箱已经另有账号，两个账号各归各，不合并。
func TestSameEmailOldGoogleAccount(t *testing.T) {
	_, intl := twoNodes(t)
	g := newFakeGoogle(t, intl)
	old, _, err := intl.store.SignIn(testCluster, IdentityHash(testCluster, "google", "g-1"), "google: a***@gmail.com", "intl")
	if err != nil {
		t.Fatal(err)
	}
	mac := newDevice(t, "mac")
	if st, _ := g.login(intl, mac, annGoogle, ""); st != 200 || mac.acc != old {
		t.Fatalf("google %d %s, want %s", st, mac.acc, old)
	}
	iphone := newDevice(t, "iphone")
	if st, _ := iphone.emailLogin(intl, "ann@gmail.com"); st != 200 || iphone.acc != old {
		t.Fatalf("email after google %d %s, want %s", st, iphone.acc, old)
	}

	// Already split: bob has a Google account from before and an email account.
	oldBob, _, _ := intl.store.SignIn(testCluster, IdentityHash(testCluster, "google", "g-2"), "google: b***@gmail.com", "intl")
	bobMail := newDevice(t, "bob-mail")
	if st, _ := bobMail.emailLogin(intl, "bob@gmail.com"); st != 200 || bobMail.acc == oldBob {
		t.Fatalf("bob email %d %s", st, bobMail.acc)
	}
	bobGoogle := newDevice(t, "bob-google")
	if st, _ := g.login(intl, bobGoogle, `{"sub":"g-2","email":"bob@gmail.com","email_verified":true}`, ""); st != 200 || bobGoogle.acc != oldBob {
		t.Fatalf("bob google %d %s, want %s", st, bobGoogle.acc, oldBob)
	}
	resetSends(intl)
	again := newDevice(t, "bob-mail-2")
	if st, _ := again.emailLogin(intl, "bob@gmail.com"); st != 200 || again.acc != bobMail.acc {
		t.Fatalf("bob email again %d %s, want %s", st, again.acc, bobMail.acc)
	}
	if a, b := len(intl.store.Identities(oldBob)), len(intl.store.Identities(bobMail.acc)); a != 1 || b != 1 {
		t.Fatalf("identities moved: %d %d", a, b)
	}
	if a, b := len(intl.store.Devices(oldBob)), len(intl.store.Devices(bobMail.acc)); a != 1 || b != 2 {
		t.Fatalf("devices moved: %d %d", a, b)
	}
}

// Google 没说这个邮箱验证过、或者只是拿别家邮箱注册的 Google 账号，不并，
// 冒领不了邮箱那个账号；公司版 Google（hd）自己域名下的邮箱算数。
func TestSameEmailOnlyWhenGoogleVouches(t *testing.T) {
	_, intl := twoNodes(t)
	g := newFakeGoogle(t, intl)
	for i, c := range []struct {
		email, user string
		same        bool
	}{
		{"v1@gmail.com", `{"sub":"s1","email":"v1@gmail.com","email_verified":false}`, false},
		{"v2@gmail.com", `{"sub":"s2","email":"v2@gmail.com"}`, false},
		{"v3@qq.com", `{"sub":"s3","email":"v3@qq.com","email_verified":true}`, false},
		{"v4@corp.com", `{"sub":"s4","email":"v4@corp.com","email_verified":true,"hd":"other.com"}`, false},
		{"v5@corp.com", `{"sub":"s5","email":"v5@corp.com","email_verified":true,"hd":"corp.com"}`, true},
		{"v6@gmail.com", `{"sub":"s6","email":"v6@gmail.com","email_verified":"true"}`, true},
	} {
		victim, other := newDevice(t, "victim"), newDevice(t, "other")
		if st, out := victim.emailLogin(intl, c.email); st != 200 {
			t.Fatalf("%d email %d %v", i, st, out)
		}
		if st, out := g.login(intl, other, c.user, ""); st != 200 || (other.acc == victim.acc) != c.same {
			t.Fatalf("%d %s: google %d %v, same account %v, want %v", i, c.user, st, out, other.acc == victim.acc, c.same)
		}
	}
}

// 新账号照旧要邀请码；账号停用了，换 Google 也登不进。
func TestSameEmailInviteAndDisabled(t *testing.T) {
	_, intl := twoNodes(t)
	g := newFakeGoogle(t, intl)
	mac := newDevice(t, "mac")
	if st, _ := mac.emailLogin(intl, "ann@gmail.com"); st != 200 {
		t.Fatal(st)
	}
	intl.auth.Invites = true
	stranger := newDevice(t, "stranger")
	if st, out := g.login(intl, stranger, `{"sub":"g-9","email":"new@gmail.com","email_verified":true}`, ""); st == 200 || out["error"] != "invite-required" {
		t.Fatalf("new account without an invite: %d %v", st, out)
	}
	if err := intl.store.AddInvite("ABCDE-FGHJK", "", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if st, out := g.login(intl, stranger, `{"sub":"g-9","email":"new@gmail.com","email_verified":true}`, "ABCDE-FGHJK"); st != 200 || out["new"] != true {
		t.Fatalf("new account with an invite: %d %v", st, out)
	}
	if len(intl.store.Identities(stranger.acc)) != 2 {
		t.Fatalf("identities %v", intl.store.Identities(stranger.acc))
	}
	if err := intl.store.SetDisabled(mac.acc, true); err != nil {
		t.Fatal(err)
	}
	iphone := newDevice(t, "iphone")
	if st, out := g.login(intl, iphone, annGoogle, ""); st == 200 || out["error"] != "account-disabled" {
		t.Fatalf("disabled account by Google: %d %v", st, out)
	}
	if n := len(intl.store.Identities(mac.acc)); n != 1 {
		t.Fatalf("a refused sign-in linked an identity: %d", n)
	}
}

// Both nodes at once, apart: Google on intl and an email code on cn for the same address
// make the same account, and the nodes converge.
func TestSameEmailBothSidesIsOneAccount(t *testing.T) {
	cn, intl := openStore(t, "cn"), openStore(t, "intl")
	mail := SignInIdentity{IdentityHash(testCluster, "email", "ann@gmail.com"), "a***@gmail.com"}
	a1, new1, err1 := intl.SignInSame(testCluster, SignInIdentity{IdentityHash(testCluster, "google", "g-1"), "google: a***@gmail.com"}, &mail, "intl", "", false)
	a2, new2, err2 := cn.SignIn(testCluster, mail.Hash, mail.Display, "cn")
	if err1 != nil || err2 != nil || a1 != a2 || !new1 || !new2 {
		t.Fatalf("accounts %s %s %v %v", a1, a2, err1, err2)
	}
	sync2(t, cn, intl)
	if snapshot(cn) != snapshot(intl) {
		t.Fatalf("diverged:\n%s\n%s", snapshot(cn), snapshot(intl))
	}
	if n := len(cn.Identities(a1)); n != 2 {
		t.Fatalf("identities %d", n)
	}
}

// 改动之前的 Google 账号 A 在 intl 用 Google 登录（邮箱补链到 A），
// 同一段分区里这个人又在 cn 用邮箱注册出账号 B。合并后邮箱只归一边（HLC 小的赢，设计 §合并
// 规则），两个节点一致；输的那边账号和设备都还在、照旧能用，只是邮箱登录从此进赢的那个账号：
// 等于回到改动前「两个账号」的样子，不会有登不进或两边不一致。
func TestSameEmailPartitionOldGoogleAndEmailSignUp(t *testing.T) {
	cn, intl := openStore(t, "cn"), openStore(t, "intl")
	google := SignInIdentity{IdentityHash(testCluster, "google", "g-1"), "google: a***@gmail.com"}
	mail := SignInIdentity{IdentityHash(testCluster, "email", "ann@gmail.com"), "a***@gmail.com"}
	a, _, _ := intl.SignIn(testCluster, google.Hash, google.Display, "intl")
	sync2(t, cn, intl)
	// apart
	if got, created, err := intl.SignInSame(testCluster, google, &mail, "intl", "", false); err != nil || got != a || created {
		t.Fatalf("google on intl: %s %v %v", got, created, err)
	}
	b, created, err := cn.SignIn(testCluster, mail.Hash, mail.Display, "cn")
	if err != nil || !created || b == a {
		t.Fatalf("email on cn: %s %v %v", b, created, err)
	}
	dev, _, err := cn.AddDevice(b, KindClient, "phone", key(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	sync2(t, cn, intl)
	if snapshot(cn) != snapshot(intl) {
		t.Fatalf("diverged:\n%s\n%s", snapshot(cn), snapshot(intl))
	}
	owner, ok := cn.AccountByIdentity(mail.Hash)
	if other, _ := intl.AccountByIdentity(mail.Hash); !ok || other != owner || (owner != a && owner != b) {
		t.Fatalf("the address: %s %s", owner, other)
	}
	if g, _ := intl.AccountByIdentity(google.Hash); g != a {
		t.Fatalf("the Google identity moved: %s", g)
	}
	// B and its device are still there on both nodes, whoever won the address.
	for _, s := range []*Store{cn, intl} {
		if _, ok := s.Account(b); !ok {
			t.Fatal("account B gone")
		}
		if devs := s.Devices(b); len(devs) != 1 || devs[0].ID != dev.ID || devs[0].Revoked != nil {
			t.Fatalf("B's device: %v", devs)
		}
	}
	t.Logf("the address went to %s (A=%s B=%s)", owner, a, b)
}
