package cloud

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Errors the API turns into {"error": "<code>"}.
var (
	ErrMethod      = errors.New("method-unavailable") // this node has no sender/provider for it
	ErrUseNode     = errors.New("use-node")           // OAuth must start on the other node
	ErrInvalid     = errors.New("invalid")
	ErrBadCode     = errors.New("bad-code")
	ErrFlowGone    = errors.New("flow-gone") // unknown, used or expired
	ErrRateLimited = errors.New("rate-limited")
	ErrBadSig      = errors.New("bad-signature")
	ErrUnauth      = errors.New("unauthorized")
	ErrRevoked     = errors.New("revoked")
	ErrStarting    = errors.New("starting")
	ErrPending     = errors.New("pending")   // device code not approved yet
	ErrForbidden   = errors.New("forbidden") // only a Heya (client) approves a device code
	// ErrUseEmail: a new GitHub account needs an invite, and GitHub's address already has
	// an account: sign in with the address, then add GitHub.
	ErrUseEmail = errors.New("use-email")
)

// CodeSender delivers a sign-in code: email (SMTP) or sms (Tencent Cloud).
type CodeSender interface {
	Kind() string
	Send(ctx context.Context, to, code string) error
}

// MergeCodeSender is an email CodeSender that also mails the code confirming a merge
// in a separate email naming the GitHub account requesting the merge.
// A sender without it cannot confirm such merges (ErrMethod).
type MergeCodeSender interface {
	SendMerge(ctx context.Context, to, code, github string) error
}

// OAuthProvider is GitHub or Google. The node is the confidential client:
// it keeps the PKCE verifier and the client secret.
type OAuthProvider interface {
	Kind() string
	AuthURL(state, challenge, redirect string) string
	Exchange(ctx context.Context, code, verifier, redirect string) (ProviderUser, error)
}

// ProviderUser is who a provider says signed in.
type ProviderUser struct {
	Subject string // the provider's own ID for the user, never reused
	Display string
	// Email: the user's address, lower case, only when the provider vouches that it is theirs.
	// The account then is the one the address signs in to with an email code.
	Email string
}

// NewDevice is what a signing-in device says about itself; Sig is its key's
// signature over the purpose string, proving it holds the private key.
type NewDevice struct {
	Kind DeviceKind `json:"kind"`
	// Platform: what the client runs on, for the account page ("ios", "mac", "android", "windows"; empty when an older app did not
	// say). Shown, never trusted for anything.
	Platform string `json:"platform,omitempty"`
	Name     string `json:"name"`
	Key      []byte `json:"key"`
	HostKey  []byte `json:"hostKey,omitempty"`
	// Invite: the invite code a new account signs up with; not signed, it only
	// matters once, and the flow's own code proves who is signing in.
	Invite string `json:"invite,omitempty"`
}

type Login struct {
	Account AccountID `json:"account"`
	Device  DeviceID  `json:"device"`
	New     bool      `json:"new"` // the account was created by this sign-in
	// Merge: the address this sign-in proved is another account's; the App asks whether
	// to make the two one (link.go). Absent otherwise.
	Merge *MergeOffer `json:"merge,omitempty"`
	// SuggestEmail: GitHub's verified primary address, on no account yet; the App offers to
	// add it with an email code (link.go). Absent otherwise.
	SuggestEmail string `json:"suggestEmail,omitempty"`
}

const (
	codeTTL   = 5 * time.Minute
	codeTries = 5
	// Apple's reviewer: the fixed code's least length, and the wrong
	// tries a node takes a day before it stops honouring it.
	ReviewCodeLen     = 12
	reviewFailsPerDay = 30
	oauthTTL          = 10 * time.Minute
	enrollTTL         = 5 * time.Minute
	deviceCodeTTL     = 10 * time.Minute
	sigWindow         = 60 * time.Second
	noncesPerDev      = 512
	// caps on what a node keeps in memory between requests (codex-sol 评审 #6)
	maxFlows       = 20000
	maxEnrolls     = 5000
	enrollsPerDev  = 5
	maxDeviceCodes = 5000
	maxIPs         = 50000
	maxIdentities  = 50000
	maxMerges      = 5000
	mergeTTL       = 10 * time.Minute
)

type flow struct {
	id       string
	purpose  string // login | link
	kind     string
	subject  string // normalised identity
	email    string // oauth: ProviderUser.Email
	display  string
	region   string
	codeHash [32]byte
	tries    int
	expires  time.Time
	state    string // oauth
	verifier string // oauth PKCE, never leaves the node
	done     bool   // oauth callback came back
	result   string // oauth: one-time code handed to the App by the heya:// redirect
	linkTo   AccountID
	reviewer bool     // Apple's reviewer: the fixed code, no mail, no invite
	by       DeviceID // link: the device that started it, the only one that may finish it
}

type enrollment struct {
	account AccountID
	by      DeviceID
	expires time.Time
}

type deviceCode struct {
	userCode string
	dev      NewDevice
	account  AccountID // set on approve
	by       DeviceID  // who approved; must still be live when pal collects
	login    *Login    // set on first successful poll
	expires  time.Time
}

// Auth runs sign-in on one node. Flows, codes and nonces live only in this
// process: a sign-in starts and finishes on the same node, and a restart
// makes the user start over.
type Auth struct {
	Store       *Store
	Node        NodeID
	ClusterKey  []byte
	Codes       map[string]CodeSender    // by kind: email, sms
	OAuth       map[string]OAuthProvider // by kind: github, google
	PublicURL   string                   // https://relay.example.com, for OAuth callbacks
	AppRedirect string                   // where the browser goes after OAuth; default heya://login
	StartGuard  time.Duration            // refuse signed requests this long after start (pal's 60 s)
	DailyCodes  int                      // codes sent per UTC day across the node; default 500
	Now         func() time.Time
	Seen        *LastSeen // nil: not kept
	Invites     bool      // a new account needs an invite code (admin.go)
	// Apple's TestFlight reviewer: this one email signs in with
	// ReviewCode, nothing is mailed and a new account needs no invite. Both
	// come from the server's config, never the code; empty is off.
	ReviewEmail string
	ReviewCode  string
	reviewFails []time.Time // wrong reviewer codes in the last day; reviewFailsPerDay shuts it

	once        sync.Once
	started     time.Time
	mu          sync.Mutex
	flows       map[string]*flow
	byState     map[string]*flow
	enrolls     map[string]*enrollment
	devCodes    map[string]*deviceCode // by device code
	byUser      map[string]string      // user code → device code
	nonces      map[DeviceID]map[string]time.Time
	sentAt      map[string][]time.Time // identity hash → sends in the last day
	ipHits      map[string][]time.Time // ip → code/oauth starts in the last hour
	approveHits map[DeviceID][]time.Time
	renameHits  map[DeviceID][]time.Time
	verifyHits  map[string][]time.Time
	merges      map[string]*mergeOffer // link.go
	day         string
	dayCount    int
	swept       time.Time
}

// Start anchors the start guard to process start; call it once at startup
// (DeepSeek 代码评审 #2). Without it the first request anchors it.
func (a *Auth) Start() { a.init() }

func (a *Auth) starting(now time.Time) bool { return now.Before(a.started.Add(a.StartGuard)) }

// VerifyAllowed: the unsigned finish/claim endpoints check an ECDSA
// signature before anything else, so each IP gets 120 tries an hour
// (DeepSeek 代码评审 #3). Separate from the code-sending budget so that
// many people behind one carrier NAT can still finish.
func (a *Auth) VerifyAllowed(ip string) bool {
	a.init()
	now := a.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	hits := prune(a.verifyHits[ip], now.Add(-time.Hour))
	if len(hits) >= 120 || (len(hits) == 0 && len(a.verifyHits) >= maxIPs) {
		a.verifyHits[ip] = hits
		return false
	}
	a.verifyHits[ip] = append(hits, now)
	return true
}

func (a *Auth) init() {
	a.once.Do(func() {
		if a.Now == nil {
			a.Now = time.Now
		}
		a.started = a.Now()
		a.flows, a.byState = map[string]*flow{}, map[string]*flow{}
		a.enrolls, a.devCodes, a.byUser = map[string]*enrollment{}, map[string]*deviceCode{}, map[string]string{}
		a.nonces = map[DeviceID]map[string]time.Time{}
		a.sentAt, a.ipHits, a.approveHits = map[string][]time.Time{}, map[string][]time.Time{}, map[DeviceID][]time.Time{}
		a.renameHits, a.verifyHits = map[DeviceID][]time.Time{}, map[string][]time.Time{}
		a.merges = map[string]*mergeOffer{}
		if a.DailyCodes == 0 {
			a.DailyCodes = 500
		}
		if a.AppRedirect == "" {
			a.AppRedirect = "heya://login"
		}
	})
}

// Methods lists the sign-in kinds this node offers.
func (a *Auth) Methods() []string {
	out := []string{}
	for _, k := range []string{"email", "sms", "github", "google"} {
		if a.Codes[k] != nil || a.OAuth[k] != nil {
			out = append(out, k)
		}
	}
	return out
}

// Elsewhere returns sign-in methods the app should start on the other node.
// The app can display these methods locally and follow the 421 use-node response.
func (a *Auth) Elsewhere() map[string]NodeID {
	out := map[string]NodeID{}
	if a.Node == "intl" {
		return out
	}
	for _, k := range []string{"github", "google"} {
		if a.OAuth[k] == nil {
			out[k] = "intl"
		}
	}
	return out
}

func randToken(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return b64.EncodeToString(b)
}

func sixDigits() string {
	n, _ := rand.Int(rand.Reader, big.NewInt(1_000_000))
	return fmt.Sprintf("%06d", n.Int64())
}

// ---- identities ----

var (
	emailRe = regexp.MustCompile(`^[^\s@]{1,64}@[^\s@]+\.[^\s@]{2,}$`)
	phoneRe = regexp.MustCompile(`^\+[1-9][0-9]{7,14}$`)
)

// Normalize turns user input into the identity subject and a masked form
// for the account page. Mainland numbers may be typed without +86.
func Normalize(kind, to string) (subject, display string, err error) {
	to = strings.TrimSpace(to)
	switch kind {
	case "email":
		to = strings.ToLower(to)
		if len(to) > 254 || !emailRe.MatchString(to) {
			return "", "", ErrInvalid
		}
		at := strings.IndexByte(to, '@')
		return to, to[:1] + "***" + to[at:], nil
	case "sms":
		to = strings.NewReplacer(" ", "", "-", "").Replace(to)
		if len(to) == 11 && to[0] == '1' {
			to = "+86" + to
		}
		if !phoneRe.MatchString(to) {
			return "", "", ErrInvalid
		}
		return to, to[:len(to)-8] + "****" + to[len(to)-4:], nil
	}
	return "", "", ErrInvalid
}

// identityKind: phone numbers are stored as "phone" whichever sender sent them.
func identityKind(kind string) string {
	if kind == "sms" {
		return "phone"
	}
	return kind
}

// ---- rate limits (caller holds mu) ----

func prune(ts []time.Time, cut time.Time) []time.Time {
	kept := ts[:0]
	for _, t := range ts {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	return kept
}

func (a *Auth) ipAllowed(ip string, now time.Time) bool {
	hits := prune(a.ipHits[ip], now.Add(-time.Hour))
	if len(hits) == 0 && len(a.ipHits) >= maxIPs {
		return false
	}
	a.ipHits[ip] = hits
	if len(hits) >= 20 {
		return false
	}
	a.ipHits[ip] = append(a.ipHits[ip], now)
	return true
}

// sendAllowed: one code a minute and ten a day per identity, DailyCodes a
// day per node (SMS costs money).
func (a *Auth) sendAllowed(hash string, now time.Time) bool {
	day := now.UTC().Format("2006-01-02")
	if day != a.day {
		a.day, a.dayCount = day, 0
	}
	ts := prune(a.sentAt[hash], now.Add(-24*time.Hour))
	if a.dayCount >= a.DailyCodes || len(ts) >= 10 || (len(ts) > 0 && now.Sub(ts[len(ts)-1]) < time.Minute) ||
		(len(ts) == 0 && len(a.sentAt) >= maxIdentities) {
		return false
	}
	a.sentAt[hash] = append(ts, now)
	a.dayCount++
	return true
}

func (a *Auth) sweep(now time.Time) {
	for id, f := range a.flows {
		if now.After(f.expires) {
			delete(a.flows, id)
			delete(a.byState, f.state)
		}
	}
	for c, e := range a.enrolls {
		if now.After(e.expires) {
			delete(a.enrolls, c)
		}
	}
	for c, d := range a.devCodes {
		if now.After(d.expires) {
			delete(a.devCodes, c)
			delete(a.byUser, d.userCode)
		}
	}
	for t, m := range a.merges {
		if now.After(m.expires) {
			delete(a.merges, t)
		}
	}
	for ip, ts := range a.verifyHits {
		if len(prune(ts, now.Add(-time.Hour))) == 0 {
			delete(a.verifyHits, ip)
		}
	}
	for ip, ts := range a.ipHits {
		if len(prune(ts, now.Add(-time.Hour))) == 0 {
			delete(a.ipHits, ip)
		}
	}
	for h, ts := range a.sentAt {
		if len(prune(ts, now.Add(-24*time.Hour))) == 0 {
			delete(a.sentAt, h)
		}
	}
	for id, ts := range a.renameHits {
		if len(prune(ts, now.Add(-24*time.Hour))) == 0 {
			delete(a.renameHits, id)
		}
	}
	for id, ts := range a.approveHits {
		if len(prune(ts, now.Add(-10*time.Minute))) == 0 {
			delete(a.approveHits, id)
		}
	}
}

// sweepEvery: sweeping walks every map; do it at most once a second.
func (a *Auth) maybeSweep(now time.Time) {
	if now.Sub(a.swept) >= time.Second {
		a.swept = now
		a.sweep(now)
	}
}

// ---- codes ----

// StartCode sends a code to an email or phone. purpose "link" adds the
// identity to by's account instead of signing in.
func (a *Auth) StartCode(ctx context.Context, kind, to, ip string, link *Device) (string, error) {
	a.init()
	sender := a.Codes[kind]
	if sender == nil {
		return "", ErrMethod
	}
	subject, display, err := Normalize(kind, to)
	if err != nil {
		return "", err
	}
	if link != nil && a.reviewAccount(link.Account) {
		return "", ErrForbidden
	}
	hash := IdentityHash(a.ClusterKey, identityKind(kind), subject)
	code := sixDigits()
	// Nothing is mailed to the reviewer, so the per-identity send limit is not
	// charged: anyone asking codes for that address cannot lock the reviewer out.
	// The IP limit and five tries per flow still hold; the code is long (main.go).
	reviewer := kind == "email" && link == nil && a.ReviewEmail != "" && len(a.ReviewCode) >= ReviewCodeLen && subject == a.ReviewEmail
	now := a.Now()
	a.mu.Lock()
	if reviewer {
		// The same code for every flow: the whole node gets reviewFailsPerDay wrong
		// tries a day, then the address is an ordinary one (mailed codes) till they age out.
		a.reviewFails = prune(a.reviewFails, now.Add(-24*time.Hour))
		if reviewer = len(a.reviewFails) < reviewFailsPerDay; reviewer {
			code = a.ReviewCode
		}
	}
	a.maybeSweep(now)
	if len(a.flows) >= maxFlows || !a.ipAllowed(ip, now) || (!reviewer && !a.sendAllowed(hash, now)) {
		a.mu.Unlock()
		return "", ErrRateLimited
	}
	f := &flow{id: randToken(24), purpose: "login", kind: identityKind(kind), subject: subject, display: display,
		region: string(a.Node), codeHash: sha256.Sum256([]byte(code)), expires: now.Add(codeTTL), reviewer: reviewer}
	if link != nil {
		f.purpose, f.linkTo, f.by = "link", link.Account, link.ID
	}
	a.flows[f.id] = f
	a.mu.Unlock()
	if reviewer {
		return f.id, nil
	}
	if err := sender.Send(ctx, subject, code); err != nil {
		a.mu.Lock()
		delete(a.flows, f.id)
		// nothing reached them: give the identity its try back (DeepSeek 代码评审 #4);
		// the IP keeps the charge, so a broken sender cannot be used to probe
		if ts := a.sentAt[hash]; len(ts) > 0 {
			a.sentAt[hash] = ts[:len(ts)-1]
		}
		if a.dayCount > 0 {
			a.dayCount--
		}
		a.mu.Unlock()
		return "", fmt.Errorf("send: %w", err)
	}
	return f.id, nil
}

// takeCode checks a code; five wrong tries end the flow.
func (a *Auth) takeCode(flowID, code, purpose string) (*flow, error) {
	a.init()
	a.mu.Lock()
	defer a.mu.Unlock()
	f := a.flows[flowID]
	if f == nil || f.purpose != purpose || f.state != "" || a.Now().After(f.expires) {
		return nil, ErrFlowGone
	}
	got := sha256.Sum256([]byte(code))
	if subtle.ConstantTimeCompare(got[:], f.codeHash[:]) != 1 {
		f.tries++
		if f.reviewer {
			a.reviewFails = append(a.reviewFails, a.Now())
		}
		if f.tries >= codeTries {
			delete(a.flows, flowID)
		}
		return nil, ErrBadCode
	}
	delete(a.flows, flowID)
	return f, nil
}

// JoinMessage is what a signing-in device signs: binds this flow to its key.
func JoinMessage(flowID string, key []byte) []byte {
	return []byte("heya-cloud-v1 join\n" + flowID + "\n" + base64.StdEncoding.EncodeToString(key))
}

// FinishCode signs in with the code; the device must sign JoinMessage.
func (a *Auth) FinishCode(flowID, code string, d NewDevice, sig []byte) (Login, error) {
	if err := checkNewDevice(d, KindClient); err != nil {
		return Login{}, err
	}
	if !VerifySig(d.Key, JoinMessage(flowID, d.Key), sig) {
		return Login{}, ErrBadSig
	}
	f, err := a.takeCode(flowID, code, "login")
	if err != nil {
		return Login{}, err
	}
	return a.signIn(f, d)
}

// LinkFinish adds the identity of a link flow to the account that started it. When the
// identity is another account's, nothing is linked and the offer to merge the two comes
// back (link.go).
func (a *Auth) LinkFinish(by Device, flowID, code string) (Linked, error) {
	if a.reviewAccount(by.Account) {
		return Linked{}, ErrForbidden
	}
	f, err := a.takeCode(flowID, code, "link")
	if err != nil {
		return Linked{}, err
	}
	if f.by != by.ID || !a.Store.SameAccount(f.linkTo, by.Account) {
		return Linked{}, ErrFlowGone
	}
	return a.linkProven(by, f)
}

// flowIdentities: who a finished flow proved, and the address its provider vouched for.
func (a *Auth) flowIdentities(f *flow) (SignInIdentity, *SignInIdentity) {
	id := SignInIdentity{Hash: IdentityHash(a.ClusterKey, f.kind, f.subject), Display: f.display}
	var email *SignInIdentity
	if f.email != "" && f.kind != "email" {
		if subject, display, err := Normalize("email", f.email); err == nil {
			email = &SignInIdentity{Hash: IdentityHash(a.ClusterKey, "email", subject), Display: display}
		}
	}
	return id, email
}

// signIn finishes a proven sign-in flow. Google's address is the account's as SignInSame
// says. GitHub's never joins or is linked by itself: its "verified" only
// says the address was verified once, so whoever had it before (a former employee's work
// address) could otherwise walk into the account of whoever has it now, or put an address
// on their own account before its owner signs up. A GitHub sign-in is the GitHub identity's
// account; its address only brings a merge offer that needs a code mailed there, or a
// suggestion to add it by email code (githubEmail).
func (a *Auth) signIn(f *flow, d NewDevice) (Login, error) {
	id, email := a.flowIdentities(f)
	joins := email
	if f.kind == "github" {
		joins = nil
	}
	// The reviewer's address (Google vouching for it) neither joins the reviewer's account,
	// gets linked to another, nor brings an offer: that account is shared with Apple.
	if joins != nil && a.ReviewEmail != "" && joins.Hash == IdentityHash(a.ClusterKey, "email", a.ReviewEmail) {
		joins = nil
	}
	acc, created, other, err := a.Store.signInSame(a.ClusterKey, id, joins, f.region, d.Invite, a.Invites && !f.reviewer)
	if errors.Is(err, ErrInviteRequired) && f.kind == "github" && email != nil {
		// A new GitHub account still needs an invite even when its address has an account
		// (评审: otherwise anyone invited lends their address to others' GitHubs, one by one,
		// and invites mean nothing). That person signs in by the address and adds GitHub.
		if owner, ok := a.Store.AccountByIdentity(email.Hash); ok && !a.Store.Disabled(owner) && !a.reviewAccount(owner) {
			err = ErrUseEmail
		}
	}
	if err != nil {
		return Login{}, err
	}
	dev, _, err := a.Store.AddDeviceOn(acc, d.Kind, d.Platform, d.Name, d.Key, nil)
	if errors.Is(err, ErrKeyRevoked) {
		// The Mac tries again at once with a new key (Heya's signIn): the flow it proved
		// stays open for that, as it was before this try. Every Mac of an account switched
		// back on comes this way.
		a.mu.Lock()
		if !a.Now().After(f.expires) {
			a.flows[f.id] = f
		}
		a.mu.Unlock()
	}
	if err != nil {
		return Login{}, err
	}
	l := Login{Account: dev.Account, Device: dev.ID, New: created}
	if f.kind == "github" {
		l.Merge, l.SuggestEmail = a.githubEmail(dev.ID, dev.Account, f)
	} else if other != "" {
		l.Merge = a.offerMerge(dev.ID, dev.Account, other, email.Hash, nil)
	}
	return l, nil
}

func checkNewDevice(d NewDevice, want DeviceKind) error {
	n := utf8.RuneCountInString(d.Name)
	if d.Kind != want || n < 1 || n > 40 || !utf8.ValidString(d.Name) || len(d.Key) != 65 || d.Key[0] != 4 {
		return ErrInvalid
	}
	if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), d.Key); err != nil {
		return ErrInvalid
	}
	if want == KindHost && len(d.HostKey) != 32 {
		return ErrInvalid
	}
	if want == KindClient && len(d.HostKey) != 0 {
		return ErrInvalid
	}
	if d.Platform != "" && (want != KindClient || (d.Platform != "ios" && d.Platform != "mac" && d.Platform != "android" && d.Platform != "windows")) {
		return ErrInvalid
	}
	return nil
}

// VerifySig checks an ECDSA P-256 / SHA-256 DER signature by an x963 key
// (the format pal's App API already uses).
func VerifySig(key, msg, sig []byte) bool {
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), key)
	if err != nil {
		return false
	}
	h := sha256.Sum256(msg)
	return ecdsa.VerifyASN1(pub, h[:], sig)
}

// ---- OAuth ----

func (a *Auth) callbackURL(kind string) string {
	return strings.TrimRight(a.PublicURL, "/") + "/v1/auth/oauth/" + kind + "/callback"
}

// OAuthStart opens a flow; the App opens url in a browser session and keeps
// flow (secret) for OAuthFinish.
func (a *Auth) OAuthStart(kind, ip string) (flowID, url string, err error) {
	return a.oauthStart(kind, ip, nil)
}

func (a *Auth) oauthStart(kind, ip string, link *Device) (flowID, url string, err error) {
	a.init()
	p := a.OAuth[kind]
	if p == nil {
		if a.Node != "intl" && (kind == "github" || kind == "google") {
			return "", "", ErrUseNode
		}
		return "", "", ErrMethod
	}
	now := a.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.maybeSweep(now)
	if len(a.flows) >= maxFlows || !a.ipAllowed(ip, now) {
		return "", "", ErrRateLimited
	}
	f := &flow{id: randToken(24), purpose: "login", kind: kind, region: string(a.Node), state: randToken(24),
		verifier: randToken(32), expires: now.Add(oauthTTL)}
	if link != nil {
		f.purpose, f.linkTo, f.by = "link", link.Account, link.ID
	}
	a.flows[f.id], a.byState[f.state] = f, f
	sum := sha256.Sum256([]byte(f.verifier))
	return f.id, p.AuthURL(f.state, b64.EncodeToString(sum[:]), a.callbackURL(kind)), nil
}

// OAuthCallback is where the provider sends the browser back. It returns
// the App's URL carrying a one-time result code. OAuthFinish needs both the
// flow ID (only the App that started holds it) and this code (only the
// browser that signed in gets it): someone who starts a flow and gets a
// victim to open the provider link never sees the result code.
func (a *Auth) OAuthCallback(ctx context.Context, kind, state, code string) (string, error) {
	a.init()
	a.mu.Lock()
	f := a.byState[state]
	if f == nil || f.kind != kind || f.done || a.Now().After(f.expires) || code == "" {
		a.mu.Unlock()
		return a.AppRedirect + "?error=flow-gone", ErrFlowGone
	}
	delete(a.byState, state) // one callback per flow
	verifier := f.verifier
	a.mu.Unlock()
	user, err := a.OAuth[kind].Exchange(ctx, code, verifier, a.callbackURL(kind))
	if err != nil || user.Subject == "" {
		a.mu.Lock()
		delete(a.flows, f.id)
		a.mu.Unlock()
		return a.AppRedirect + "?error=provider", fmt.Errorf("oauth %s: %w", kind, err)
	}
	a.mu.Lock()
	f.subject, f.display, f.email, f.done, f.result = user.Subject, kind+": "+user.Display, user.Email, true, randToken(24)
	r := f.result
	a.mu.Unlock()
	return a.AppRedirect + "?r=" + r, nil
}

// OAuthFinish completes a flow whose callback came back.
func (a *Auth) OAuthFinish(flowID, result string, d NewDevice, sig []byte) (Login, error) {
	a.init()
	if err := checkNewDevice(d, KindClient); err != nil {
		return Login{}, err
	}
	if !VerifySig(d.Key, JoinMessage(flowID, d.Key), sig) {
		return Login{}, ErrBadSig
	}
	f, err := a.takeOAuth(flowID, result, "login")
	if err != nil {
		return Login{}, err
	}
	return a.signIn(f, d)
}

// takeOAuth is an OAuth flow of purpose whose callback came back with result.
func (a *Auth) takeOAuth(flowID, result, purpose string) (*flow, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f := a.flows[flowID]
	if f == nil || f.state == "" || f.purpose != purpose || a.Now().After(f.expires) {
		return nil, ErrFlowGone
	}
	if !f.done {
		return nil, ErrPending
	}
	if subtle.ConstantTimeCompare([]byte(result), []byte(f.result)) != 1 {
		f.tries++
		if f.tries >= codeTries {
			delete(a.flows, flowID)
		}
		return nil, ErrBadCode
	}
	delete(a.flows, flowID)
	return f, nil
}

// ---- hosts: a signed-in Heya Mac brings its own pal in ----

var userAlphabet = base32.NewEncoding("ABCDEFGHJKLMNPQRSTUVWXYZ23456789").WithPadding(base32.NoPadding)

// HostEnroll gives a signed-in client a one-time code for the pal on the
// same Mac (`pal cloud join <code> --trust <its key>`).
func (a *Auth) HostEnroll(by Device) (string, error) {
	a.init()
	if by.Kind != KindClient {
		return "", ErrInvalid
	}
	b := make([]byte, 10)
	rand.Read(b)
	code := userAlphabet.EncodeToString(b)
	now := a.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.maybeSweep(now)
	mine := 0
	for _, e := range a.enrolls {
		if e.by == by.ID {
			mine++
		}
	}
	if mine >= enrollsPerDev || len(a.enrolls) >= maxEnrolls {
		return "", ErrRateLimited
	}
	a.enrolls[code] = &enrollment{account: by.Account, by: by.ID, expires: now.Add(enrollTTL)}
	return code, nil
}

// HostMessage is what a pal signs to claim an enrollment or a device code.
func HostMessage(purpose, code string, key, hostKey []byte) []byte {
	return []byte("heya-cloud-v1 " + purpose + "\n" + code + "\n" + base64.StdEncoding.EncodeToString(key) + "\n" + base64.StdEncoding.EncodeToString(hostKey))
}

func (a *Auth) HostClaim(code string, d NewDevice, sig []byte) (Login, error) {
	a.init()
	if err := checkNewDevice(d, KindHost); err != nil {
		return Login{}, err
	}
	if !VerifySig(d.Key, HostMessage("claim", code, d.Key, d.HostKey), sig) {
		return Login{}, ErrBadSig
	}
	a.mu.Lock()
	e := a.enrolls[code]
	if e == nil || a.Now().After(e.expires) {
		a.mu.Unlock()
		return Login{}, ErrFlowGone
	}
	delete(a.enrolls, code)
	a.mu.Unlock()
	dev, _, err := a.Store.AddDeviceFor(e.by, e.account, KindHost, d.Name, d.Key, d.HostKey)
	if err != nil {
		return Login{}, err
	}
	return Login{Account: e.account, Device: dev.ID}, nil
}

// ---- device code: a device signs in by a code a signed-in Heya approves ----
// A pal from the terminal (`pal cloud login`), or Heya on a new iPhone or Mac
// can request a code. Only a Heya client can approve it, after DeviceCodeShow
// identifies the requesting device.

func (a *Auth) DeviceCodeStart(d NewDevice, sig []byte, ip string) (code, user string, err error) {
	a.init()
	if err := checkNewDevice(d, d.Kind); err != nil || (d.Kind != KindHost && d.Kind != KindClient) {
		return "", "", ErrInvalid
	}
	if !VerifySig(d.Key, HostMessage("devicecode", "", d.Key, d.HostKey), sig) {
		return "", "", ErrBadSig
	}
	now := a.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.maybeSweep(now)
	if len(a.devCodes) >= maxDeviceCodes || !a.ipAllowed(ip, now) {
		return "", "", ErrRateLimited
	}
	b := make([]byte, 5)
	rand.Read(b)
	user = userAlphabet.EncodeToString(b)
	user = user[:4] + "-" + user[4:]
	code = randToken(32)
	a.devCodes[code] = &deviceCode{userCode: user, dev: d, expires: now.Add(deviceCodeTTL)}
	a.byUser[user] = code
	return code, user, nil
}

// DeviceCodeAsking is what DeviceCodeShow tells the approver: the device
// that shows the code, and the ID it will have in the approver's account.
type DeviceCodeAsking struct {
	Device   DeviceID   `json:"device"`
	Kind     DeviceKind `json:"kind"`
	Platform string     `json:"platform,omitempty"`
	Name     string     `json:"name"`
}

// codeFor is the waiting code a signed-in Heya typed, counted against its
// tries (10 in 10 minutes, show and approve together). Under a.mu.
func (a *Auth) codeFor(by Device, user string, now time.Time) (*deviceCode, error) {
	if by.Kind != KindClient {
		return nil, ErrForbidden
	}
	a.approveHits[by.ID] = prune(a.approveHits[by.ID], now.Add(-10*time.Minute))
	if len(a.approveHits[by.ID]) >= 10 {
		return nil, ErrRateLimited
	}
	a.approveHits[by.ID] = append(a.approveHits[by.ID], now)
	dc := a.devCodes[a.byUser[strings.ToUpper(strings.TrimSpace(user))]]
	if dc == nil || now.After(dc.expires) || dc.account != "" {
		return nil, ErrFlowGone
	}
	return dc, nil
}

// DeviceCodeShow: which device shows this code, before the person approves.
func (a *Auth) DeviceCodeShow(by Device, user string) (DeviceCodeAsking, error) {
	a.init()
	a.mu.Lock()
	defer a.mu.Unlock()
	dc, err := a.codeFor(by, user, a.Now())
	if err != nil {
		return DeviceCodeAsking{}, err
	}
	return DeviceCodeAsking{Device: DeviceIDFor(by.Account, dc.dev.Key), Kind: dc.dev.Kind, Platform: dc.dev.Platform, Name: dc.dev.Name}, nil
}

// DeviceCodeApprove: a signed-in Heya approves the code the device shows; it
// joins by.Account when it next polls. The ID it will have comes back.
func (a *Auth) DeviceCodeApprove(by Device, user string) (DeviceID, error) {
	a.init()
	a.mu.Lock()
	defer a.mu.Unlock()
	dc, err := a.codeFor(by, user, a.Now())
	if err != nil {
		return "", err
	}
	dc.account, dc.by = by.Account, by.ID
	return DeviceIDFor(by.Account, dc.dev.Key), nil
}

func (a *Auth) DeviceCodePoll(code string) (Login, error) {
	a.init()
	a.mu.Lock()
	dc := a.devCodes[code]
	if dc == nil || a.Now().After(dc.expires) {
		a.mu.Unlock()
		return Login{}, ErrFlowGone
	}
	if dc.login != nil {
		l := *dc.login
		a.mu.Unlock()
		return l, nil
	}
	if dc.account == "" {
		a.mu.Unlock()
		return Login{}, ErrPending
	}
	acc, d, approver := dc.account, dc.dev, dc.by
	a.mu.Unlock()
	dev, _, err := a.Store.addDevice(approver, acc, d.Kind, d.Platform, d.Name, d.Key, d.HostKey)
	if err != nil {
		return Login{}, err
	}
	l := Login{Account: acc, Device: dev.ID}
	a.mu.Lock()
	dc.login = &l
	a.mu.Unlock()
	return l, nil
}

// RenameAllowed: every rename stays in the op log for good, so a device
// gets 30 a day.
func (a *Auth) RenameAllowed(by DeviceID) bool {
	a.init()
	now := a.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.renameHits[by] = prune(a.renameHits[by], now.Add(-24*time.Hour))
	if len(a.renameHits[by]) >= 30 {
		return false
	}
	a.renameHits[by] = append(a.renameHits[by], now)
	return true
}

// ---- signed requests ----

// SignedString is what a device signs for each cloud API request. The node
// line stops a request signed for one node being replayed at the other.
func SignedString(node NodeID, method, path, ts, nonce string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte("heya-cloud-v1\n" + string(node) + "\n" + method + "\n" + path + "\n" + ts + "\n" + nonce + "\n" + hex.EncodeToString(sum[:]))
}

var nonceRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

// Verify authenticates a device-signed request (headers X-Heya-Device,
// X-Heya-Timestamp, X-Heya-Nonce, X-Heya-Signature).
func (a *Auth) Verify(r *http.Request, body []byte) (Device, error) {
	a.init()
	id := DeviceID(r.Header.Get("X-Heya-Device"))
	ts, nonce := r.Header.Get("X-Heya-Timestamp"), r.Header.Get("X-Heya-Nonce")
	sig, err := base64.StdEncoding.DecodeString(r.Header.Get("X-Heya-Signature"))
	ms, perr := strconv.ParseInt(ts, 10, 64)
	if id == "" || err != nil || perr != nil || !nonceRe.MatchString(nonce) {
		return Device{}, ErrUnauth
	}
	now := a.Now()
	at := time.UnixMilli(ms)
	if d := now.Sub(at); d > sigWindow || d < -sigWindow {
		return Device{}, ErrUnauth
	}
	if a.StartGuard > 0 && (a.starting(now) || !at.After(a.started)) {
		return Device{}, ErrStarting
	}
	dev, ok := a.Store.Device(id)
	if !ok {
		return Device{}, ErrUnauth
	}
	if !VerifySig(dev.Key, SignedString(a.Node, r.Method, r.URL.RequestURI(), ts, nonce, body), sig) {
		return Device{}, ErrUnauth
	}
	if dev.Revoked != nil || a.Store.Disabled(dev.Account) {
		return Device{}, ErrRevoked
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	seen := a.nonces[id]
	if seen == nil {
		seen = map[string]time.Time{}
		a.nonces[id] = seen
	}
	for n, exp := range seen {
		if now.After(exp) {
			delete(seen, n)
		}
	}
	if _, dup := seen[nonce]; dup {
		return Device{}, ErrUnauth
	}
	if len(seen) >= noncesPerDev {
		return Device{}, ErrRateLimited
	}
	seen[nonce] = now.Add(2 * sigWindow)
	a.Seen.Touch(id)
	return dev, nil
}
