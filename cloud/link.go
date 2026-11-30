package cloud

// Another way to sign in, and merging split accounts.
//
// A signed-in device adds a sign-in method to its account by proving it right there: an
// email code (StartCode with link), or a GitHub / Google sign-in in the browser
// (OAuthLinkStart / OAuthLinkFinish). Both flows are bound to the device that started
// them: the finish must be signed by that device.
//
// When what was proved already belongs to another account, the person holds both: a
// signed-in device of one, and a fresh proof that would sign in to the other. They are
// offered a merge (MergeOffer): a one-time token, kept in this node's memory for ten
// minutes, bound to that device, that account and the proof. Confirming it (MergeConfirm)
// makes the two one account (merge.go). The same offer comes with a sign-in whose
// provider vouches for an address that is another account's (signIn).
//
// GitHub's address is weaker proof (评审): "verified" only says the address was verified
// once, so it never joins, links or merges by itself. A merge it offers carries CodeTo: the
// first confirm mails a code to that address, the second must bring it. An address on no
// account comes back as SuggestEmail, added like any other by an email code. Google's
// address and the identities themselves (email code, GitHub or Google account) are proof
// enough for the offer alone.
//
// No merge happens without the person saying yes on a signed-in device, and no merge
// happens on a proof the plain sign-in would not accept (providers.go). The account Apple's
// reviewer signs in to (Auth.ReviewEmail) is never linked to or merged, nor offered.

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"strings"
	"time"
)

// MergeOffer is what the App shows before asking "make these one account?".
type MergeOffer struct {
	Token string `json:"token"`
	// Identities: the other account's sign-in methods, masked as on the account page.
	Identities []string `json:"identities"`
	// Devices: the other account's devices in use; they come along.
	Devices []MergeDevice `json:"devices"`
	// CodeTo: the address (masked) the confirm needs a code from, mailed by the first
	// confirm (MergeConfirm). Only for GitHub's address; absent otherwise.
	CodeTo string `json:"codeTo,omitempty"`
}

type MergeDevice struct {
	Kind     DeviceKind `json:"kind"`
	Platform string     `json:"platform,omitempty"`
	Name     string     `json:"name"`
}

type mergeOffer struct {
	device  DeviceID  // the signed-in device that may confirm it
	mine    AccountID // that device's account when offered
	other   AccountID // the account proved
	proof   string    // the identity hash that proved it; must still be other's at confirm
	expires time.Time
	// GitHub's address (mail != ""): the code mailed there must come with the confirm.
	mail, mailShown string
	github          string // the GitHub login asking, named in the letter
	codeHash        [32]byte
	codeExpires     time.Time // zero: no code mailed yet
	tries           int
}

// mailTo is an address a merge's code goes to: as mailed, and masked; and the GitHub
// account (its login) asking, for the letter.
type mailTo struct{ subject, display, github string }

// Linked is the result of adding a sign-in method: linked, or the offer to merge.
type Linked struct {
	Linked bool        `json:"linked"`
	Merge  *MergeOffer `json:"merge,omitempty"`
	// SuggestEmail: as in Login, the linked GitHub's verified address on no account yet.
	SuggestEmail string `json:"suggestEmail,omitempty"`
}

// reviewAccount: acc is (merged with) the account Apple's reviewer signs in to. It is
// shared with Apple, so nothing of anyone's may be linked to it or merged with it.
func (a *Auth) reviewAccount(acc AccountID) bool {
	if a.ReviewEmail == "" {
		return false
	}
	owner, ok := a.Store.AccountByIdentity(IdentityHash(a.ClusterKey, "email", a.ReviewEmail))
	return ok && a.Store.SameAccount(owner, acc)
}

// offerMerge keeps an offer for device and describes the other account; nil when either
// account is the reviewer's or the node holds too many offers (the sign-in or link itself
// still stands). mail: the confirm needs a code mailed there (GitHub's address).
func (a *Auth) offerMerge(device DeviceID, mine, other AccountID, proof string, mail *mailTo) *MergeOffer {
	a.init()
	if a.reviewAccount(mine) || a.reviewAccount(other) {
		return nil
	}
	o := &MergeOffer{Token: randToken(24), Identities: []string{}, Devices: []MergeDevice{}}
	for _, i := range a.Store.Identities(other) {
		o.Identities = append(o.Identities, i.Display)
	}
	for _, d := range a.Store.Devices(other) {
		if d.Revoked == nil {
			o.Devices = append(o.Devices, MergeDevice{Kind: d.Kind, Platform: d.Platform, Name: d.Name})
		}
	}
	m := &mergeOffer{device: device, mine: mine, other: other, proof: proof}
	if mail != nil {
		m.mail, m.mailShown, m.github, o.CodeTo = mail.subject, mail.display, mail.github, mail.display
	}
	now := a.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.maybeSweep(now)
	if len(a.merges) >= maxMerges {
		return nil
	}
	m.expires = now.Add(mergeTTL)
	a.merges[o.Token] = m
	return o
}

// githubEmail is what a GitHub sign-in or link on device of acc brings for the address
// GitHub vouched for: a merge offer needing a code mailed there when the address is
// another account's, or the address to suggest adding when it is no one's.
func (a *Auth) githubEmail(device DeviceID, acc AccountID, f *flow) (*MergeOffer, string) {
	if f.email == "" {
		return nil, ""
	}
	subject, display, err := Normalize("email", f.email)
	if err != nil || a.reviewAccount(acc) {
		return nil, ""
	}
	hash := IdentityHash(a.ClusterKey, "email", subject)
	owner, ok := a.Store.AccountByIdentity(hash)
	switch {
	case !ok:
		return nil, subject
	case a.Store.SameAccount(owner, acc) || a.Store.Disabled(owner):
		return nil, ""
	}
	return a.offerMerge(device, acc, owner, hash, &mailTo{subject, display, strings.TrimPrefix(f.display, "github: ")}), ""
}

// linkProven adds what the link flow f proved to by's account. An identity of another
// account is not linked: the merge offer comes back instead. Google's address is linked
// too when free, and offers the merge when another account's; GitHub's only offers
// (githubEmail).
func (a *Auth) linkProven(by Device, f *flow) (Linked, error) {
	id, email := a.flowIdentities(f)
	if err := a.Store.LinkIdentity(by.Account, id.Hash, id.Display); err == ErrIdentityTaken {
		return a.offerFor(by, id.Hash)
	} else if err != nil {
		return Linked{}, err
	}
	out := Linked{Linked: true}
	if f.kind == "github" {
		out.Merge, out.SuggestEmail = a.githubEmail(by.ID, by.Account, f)
		return out, nil
	}
	// The address the reviewer signs in with is never added this way either.
	if email != nil && a.ReviewEmail != "" && email.Hash == IdentityHash(a.ClusterKey, "email", a.ReviewEmail) {
		email = nil
	}
	if email != nil && email.Hash != id.Hash {
		if err := a.Store.LinkIdentity(by.Account, email.Hash, email.Display); err == ErrIdentityTaken {
			if o, err := a.offerFor(by, email.Hash); err == nil {
				out.Merge = o.Merge
			}
		} else if err != nil {
			return Linked{}, err
		}
	}
	return out, nil
}

// offerFor: the identity hash is another account's; offer by a merge with it.
func (a *Auth) offerFor(by Device, hash string) (Linked, error) {
	other, ok := a.Store.AccountByIdentity(hash)
	if !ok || a.Store.Disabled(other) || a.reviewAccount(other) {
		return Linked{}, ErrIdentityTaken
	}
	o := a.offerMerge(by.ID, by.Account, other, hash, nil)
	if o == nil {
		return Linked{}, ErrRateLimited
	}
	return Linked{Merge: o}, nil
}

// OAuthLinkStart is OAuthStart for a signed-in device adding GitHub or Google to its
// account.
func (a *Auth) OAuthLinkStart(by Device, kind, ip string) (flowID, url string, err error) {
	if by.Kind != KindClient || a.reviewAccount(by.Account) {
		return "", "", ErrForbidden
	}
	return a.oauthStart(kind, ip, &by)
}

// OAuthLinkFinish adds the GitHub or Google identity whose callback came back to by's
// account; only the device that started the flow finishes it.
func (a *Auth) OAuthLinkFinish(by Device, flowID, result string) (Linked, error) {
	a.init()
	if a.reviewAccount(by.Account) {
		return Linked{}, ErrForbidden
	}
	a.mu.Lock()
	f := a.flows[flowID]
	mine := f != nil && f.purpose == "link" && f.by == by.ID
	a.mu.Unlock()
	if !mine {
		return Linked{}, ErrFlowGone
	}
	f, err := a.takeOAuth(flowID, result, "link")
	if err != nil {
		return Linked{}, err
	}
	if !a.Store.SameAccount(f.linkTo, by.Account) {
		return Linked{}, ErrFlowGone
	}
	return a.linkProven(by, f)
}

// MergeResult: the account the two show as once merged; or, for an offer that needs a
// code, the masked address a code was just mailed to (confirm again with it).
type MergeResult struct {
	Account AccountID `json:"account,omitempty"`
	CodeTo  string    `json:"codeTo,omitempty"`
}

// MergeConfirm makes by's account and the offer's other account one. The token must be
// by's own, and the proof must still be the other account's. An offer with CodeTo takes
// two calls: without code it mails one (charged like StartCode) and stays; with it, it
// checks it (five wrong tries end the offer). Otherwise the token is used up whatever
// happens.
func (a *Auth) MergeConfirm(ctx context.Context, by Device, token, code, ip string) (MergeResult, error) {
	a.init()
	if a.reviewAccount(by.Account) {
		return MergeResult{}, ErrForbidden
	}
	now := a.Now()
	a.mu.Lock()
	o := a.merges[token]
	if o == nil || o.device != by.ID || by.Kind != KindClient || now.After(o.expires) {
		delete(a.merges, token)
		a.mu.Unlock()
		return MergeResult{}, ErrFlowGone
	}
	if o.mail != "" && code == "" {
		a.mu.Unlock()
		if err := a.mergeStands(by, o); err != nil {
			a.dropMerge(token)
			return MergeResult{}, err
		}
		return a.mailMergeCode(ctx, token, o, ip)
	}
	if o.mail != "" {
		sum := sha256.Sum256([]byte(code))
		if o.codeExpires.IsZero() || now.After(o.codeExpires) || subtle.ConstantTimeCompare(sum[:], o.codeHash[:]) != 1 {
			if o.tries++; o.tries >= codeTries {
				delete(a.merges, token)
			}
			a.mu.Unlock()
			return MergeResult{}, ErrBadCode
		}
	}
	delete(a.merges, token)
	a.mu.Unlock()
	if err := a.mergeStands(by, o); err != nil {
		return MergeResult{}, err
	}
	acc, err := a.Store.MergeAccounts(by.Account, o.other)
	return MergeResult{Account: acc}, err
}

// mergeStands: by is still on the account offered, the proof still the other account's,
// and neither is the reviewer's.
func (a *Auth) mergeStands(by Device, o *mergeOffer) error {
	if !a.Store.SameAccount(o.mine, by.Account) {
		return ErrFlowGone
	}
	if owner, ok := a.Store.AccountByIdentity(o.proof); !ok || !a.Store.SameAccount(owner, o.other) {
		return ErrFlowGone
	}
	if a.reviewAccount(o.other) {
		return ErrForbidden
	}
	return nil
}

func (a *Auth) dropMerge(token string) {
	a.mu.Lock()
	delete(a.merges, token)
	a.mu.Unlock()
}

// mailMergeCode mails a fresh code for offer o to its address. The address's and the
// IP's budgets are StartCode's, so offers cannot be used to mail anyone more often.
func (a *Auth) mailMergeCode(ctx context.Context, token string, o *mergeOffer, ip string) (MergeResult, error) {
	sender, ok := a.Codes["email"].(MergeCodeSender)
	if !ok {
		return MergeResult{}, ErrMethod
	}
	code := sixDigits()
	now := a.Now()
	a.mu.Lock()
	if a.merges[token] != o {
		a.mu.Unlock()
		return MergeResult{}, ErrFlowGone
	}
	if !a.ipAllowed(ip, now) || !a.sendAllowed(o.proof, now) {
		a.mu.Unlock()
		return MergeResult{}, ErrRateLimited
	}
	o.codeHash, o.codeExpires = sha256.Sum256([]byte(code)), now.Add(codeTTL)
	a.mu.Unlock()
	if err := sender.SendMerge(ctx, o.mail, code, o.github); err != nil {
		a.mu.Lock()
		o.codeExpires = time.Time{}
		if ts := a.sentAt[o.proof]; len(ts) > 0 {
			a.sentAt[o.proof] = ts[:len(ts)-1]
		}
		if a.dayCount > 0 {
			a.dayCount--
		}
		a.mu.Unlock()
		return MergeResult{}, fmt.Errorf("send: %w", err)
	}
	return MergeResult{CodeTo: o.mailShown}, nil
}

// LoginMethod is a sign-in method on the account page: its kind (email, phone, github,
// google) and how it shows, masked.
type LoginMethod struct {
	Kind    string `json:"kind"`
	Display string `json:"display"`
}

// methodOf: an identity keeps only its masked display; the kind is in its shape.
func methodOf(display string) LoginMethod {
	for _, k := range []string{"github", "google"} {
		if strings.HasPrefix(display, k+": ") {
			return LoginMethod{Kind: k, Display: display}
		}
	}
	if strings.Contains(display, "@") {
		return LoginMethod{Kind: "email", Display: display}
	}
	return LoginMethod{Kind: "phone", Display: display}
}
