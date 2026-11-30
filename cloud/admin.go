package cloud

// Who may have an account: with invites required a new
// account needs an invite code, and the owner can switch an account off. Admins are
// accounts named in the node's configuration; they act through signed requests.
//
// Both are ops like the rest, so the two nodes agree:
//   invite.add     a code (only its hash) that lets one new account in, until it expires
//   invite.use     the account it let in; the earliest use wins
//   account.status disabled or not, last writer (by HLC) wins; disabling also revokes
//                  every device of the account, which is what pal and Heya act on
//                  (a device revoke is the existing, already replicated signal).

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

var (
	ErrInviteRequired  = errors.New("invite-required")  // a new account, and no valid invite code
	ErrAccountDisabled = errors.New("account-disabled") // the owner switched this account off
)

const (
	opInviteAdd     = "invite.add"
	opInviteUse     = "invite.use"
	opAccountStatus = "account.status"
)

type Invite struct {
	Hash    string
	Note    string
	Expires int64 // unix seconds
	Added   HLC
	UsedBy  AccountID
	UsedAt  HLC
}

type inviteAddBody struct {
	Hash    string `json:"hash"`
	Note    string `json:"note,omitempty"`
	Expires int64  `json:"expires"`
}

type inviteUseBody struct {
	Hash    string    `json:"hash"`
	Account AccountID `json:"account"`
}

type accountStatusBody struct {
	Account  AccountID `json:"account"`
	Disabled bool      `json:"disabled"`
}

type statusReg struct {
	disabled bool
	at       HLC
}

// InviteHash: the log keeps no invite code itself. Codes are typed by people, so
// case and separators do not matter.
func InviteHash(code string) string {
	c := strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
	h := sha256.Sum256([]byte("heya-invite-v1\n" + c))
	return hex.EncodeToString(h[:])
}

// NewInviteCode: ten letters and digits people do not confuse, shown as XXXXX-XXXXX.
func NewInviteCode() string {
	b := make([]byte, 7)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	c := userAlphabet.EncodeToString(b)[:10]
	return c[:5] + "-" + c[5:]
}

// applyAdmin folds the ops of this file; apply hands it the kinds it does not know.
func (s *Store) applyAdmin(op Op) {
	switch op.Kind {
	case opInviteAdd:
		var b inviteAddBody
		if json.Unmarshal(op.Body, &b) != nil || b.Hash == "" {
			return
		}
		inv := s.invite(b.Hash)
		if inv.Added.IsZero() || op.At.Less(inv.Added) {
			inv.Note, inv.Expires, inv.Added = b.Note, b.Expires, op.At
		}
	case opInviteUse:
		var b inviteUseBody
		if json.Unmarshal(op.Body, &b) != nil || b.Hash == "" || b.Account == "" {
			return
		}
		inv := s.invite(b.Hash)
		if s.accInv == nil {
			s.accInv = map[AccountID]string{}
		}
		s.accInv[b.Account] = b.Hash
		if inv.UsedAt.IsZero() || op.At.Less(inv.UsedAt) {
			if inv.UsedBy != "" {
				s.mark(inv.UsedBy) // it lost the invite: its roster changes
			}
			inv.UsedBy, inv.UsedAt = b.Account, op.At
		}
		s.mark(b.Account)
	case opAccountStatus:
		var b accountStatusBody
		if json.Unmarshal(op.Body, &b) != nil || b.Account == "" {
			return
		}
		if s.statuses == nil {
			s.statuses = map[AccountID]statusReg{}
		}
		if cur, ok := s.statuses[b.Account]; !ok || cur.at.Less(op.At) {
			s.statuses[b.Account] = statusReg{disabled: b.Disabled, at: op.At}
			s.mark(b.Account)
		}
	}
}

// invite is the entry for hash, made when an op names it first (a use can arrive before its add).
func (s *Store) invite(hash string) *Invite {
	if s.invites == nil {
		s.invites = map[string]*Invite{}
	}
	inv := s.invites[hash]
	if inv == nil {
		inv = &Invite{Hash: hash}
		s.invites[hash] = inv
	}
	return inv
}

// disabled: switched off by the owner, or (with no word from the owner) it signed up
// with an invite another account used first, on another node before the two heard of
// each other (codex-sol #1). What the owner set last wins over the race.
//
// A merged account (merge.go) is off when any of its members is: a merge never switches
// an account back on.
func (s *Store) disabled(acc AccountID) bool {
	_, off := s.disabledBy(acc)
	return off
}

// disabledBy: whether acc's group is off, and since when (for the revoked time reads show).
func (s *Store) disabledBy(acc AccountID) (HLC, bool) {
	for _, m := range s.members(acc) {
		if st, ok := s.statuses[m]; ok {
			if st.disabled {
				return st.at, true
			}
			continue
		}
		if h, ok := s.accInv[m]; ok {
			if inv := s.invites[h]; inv != nil && inv.UsedBy != m {
				return inv.UsedAt, true
			}
		}
	}
	return HLC{}, false
}

// shown is a device as reads give it: a disabled account's devices read as revoked, so
// the relay and pal refuse them too (an owner's switch-off also revokes them for good;
// one that lost an invite race reads revoked only while it stays disabled).
//
// A device of a merged account shows the account it was merged into (merge.go).
func (s *Store) shown(d *Device) Device {
	c := copyDevice(d)
	c.Account = s.canon(d.Account)
	if t, off := s.disabledBy(d.Account); c.Revoked == nil && off {
		if t.IsZero() {
			t = d.Added
		}
		c.Revoked = &t
	}
	return c
}

// Disabled reports whether the owner switched acc off.
func (s *Store) Disabled(acc AccountID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.disabled(acc)
}

// AddInvite records a new invite code valid until expires.
func (s *Store) AddInvite(code, note string, expires time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.commit(opInviteAdd, inviteAddBody{Hash: InviteHash(code), Note: note, Expires: expires.Unix()})
	return err
}

// Invites lists every invite, newest first.
func (s *Store) Invites() []Invite {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Invite, 0, len(s.invites))
	for _, inv := range s.invites {
		if !inv.Added.IsZero() {
			out = append(out, *inv)
		}
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j-1].Added.Less(out[j].Added); j-- {
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	return out
}

// SetDisabled switches acc off (every device revoked, sign-in refused) or back on (its
// people sign in again; revoked devices stay revoked, they come back as new devices).
// Switching on an account that was off revokes its devices too: one that lost an invite
// race was off without them revoked (shown() only reads them so), and pal keeps such a
// revocation for good, so they must come back as new devices like everyone else's.
func (s *Store) SetDisabled(acc AccountID, disabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accounts[acc] == nil {
		return ErrNotFound
	}
	// A merged account is switched as a whole: every member gets the status.
	wasOff := s.disabled(acc)
	for _, m := range s.members(acc) {
		if s.accounts[m] == nil {
			continue
		}
		if _, err := s.commit(opAccountStatus, accountStatusBody{Account: m, Disabled: disabled}); err != nil {
			return err
		}
	}
	if !disabled && !wasOff {
		return nil
	}
	for _, m := range s.members(acc) {
		for id := range s.byAcct[m] {
			if d := s.devices[id]; d != nil && d.Revoked == nil {
				if _, err := s.commit(opDeviceRevoke, deviceIDBody{ID: id}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// SignInInvited is SignIn with the account rules: a disabled account cannot sign in, and
// when invites are required a new account needs an unused, unexpired invite code, used
// up by the same commit that creates the account.
func (s *Store) SignInInvited(clusterKey []byte, hash, display, region, invite string, required bool) (AccountID, bool, error) {
	return s.SignInSame(clusterKey, SignInIdentity{Hash: hash, Display: display}, nil, region, invite, required)
}

// SignInIdentity is an identity as it is linked: its hash and how it shows, masked.
type SignInIdentity struct{ Hash, Display string }

// SignInSame is SignInInvited for a sign-in that also proves an email address (Google):
// signing in with the same address reaches the same account. Auth.signIn
// omits the address for GitHub.
//
//   - id is known: its account; the address is linked to it too when no account has it yet,
//     so an email code finds this account from then on. An address already on another
//     account stays there: nothing is merged here (signInSame reports that account, and the
//     person is asked whether to merge, merge.go).
//   - id is new and the address is known: the address's account, id linked to it. No
//     invite: nothing is created.
//   - both new: one account, its ID derived from the address, so a sign-up by email code
//     on the other node during a partition is the same account.
//
// Check and commits are under one lock. A failure after the invite's commit leaves it used;
// the owner makes another.
func (s *Store) SignInSame(clusterKey []byte, id SignInIdentity, email *SignInIdentity, region, invite string, required bool) (AccountID, bool, error) {
	acc, created, _, err := s.signInSame(clusterKey, id, email, region, invite, required)
	return acc, created, err
}

// signInSame also returns the account that owns the proven email address if
// it differs from the account being signed in to. Otherwise it returns an empty ID.
func (s *Store) signInSame(clusterKey []byte, id SignInIdentity, email *SignInIdentity, region, invite string, required bool) (AccountID, bool, AccountID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, created, err := s.signInSameLocked(clusterKey, id, email, region, invite, required)
	if err != nil || email == nil {
		return acc, created, "", err
	}
	if e := s.idents[email.Hash]; e != nil && !s.sameAccount(e.Account, acc) && !s.disabled(e.Account) {
		return acc, created, s.canon(e.Account), nil
	}
	return acc, created, "", nil
}

func (s *Store) signInSameLocked(clusterKey []byte, id SignInIdentity, email *SignInIdentity, region, invite string, required bool) (AccountID, bool, error) {
	link := func(i SignInIdentity, acc AccountID) error {
		_, err := s.commit(opIdentityLink, identityLinkBody{Hash: i.Hash, Account: acc, Display: i.Display})
		return err
	}
	if email != nil && email.Hash == id.Hash {
		email = nil
	}
	if i := s.idents[id.Hash]; i != nil {
		acc := s.canon(i.Account)
		if s.disabled(acc) {
			return "", false, ErrAccountDisabled
		}
		if email != nil && s.idents[email.Hash] == nil {
			if err := link(*email, acc); err != nil {
				return "", false, err
			}
		}
		return acc, false, nil
	}
	if email != nil {
		if i := s.idents[email.Hash]; i != nil {
			acc := s.canon(i.Account)
			if s.disabled(acc) {
				return "", false, ErrAccountDisabled
			}
			if err := link(id, acc); err != nil {
				return "", false, err
			}
			return acc, false, nil
		}
	}
	first, rest := id, []SignInIdentity(nil)
	if email != nil {
		first, rest = *email, []SignInIdentity{id}
	}
	acc := AccountIDFor(clusterKey, first.Hash)
	if s.disabled(acc) {
		return "", false, ErrAccountDisabled
	}
	created := s.accounts[acc] == nil
	if created {
		if required {
			h := InviteHash(invite)
			inv := s.invites[h]
			if strings.TrimSpace(invite) == "" || inv == nil || inv.Added.IsZero() || !inv.UsedAt.IsZero() || s.now().Unix() > inv.Expires {
				return "", false, ErrInviteRequired
			}
			if _, err := s.commit(opInviteUse, inviteUseBody{Hash: h, Account: acc}); err != nil {
				return "", false, err
			}
		}
		if _, err := s.commit(opAccountCreate, accountCreateBody{Account: acc, Region: region}); err != nil {
			return "", false, err
		}
	}
	for _, i := range append([]SignInIdentity{first}, rest...) {
		if err := link(i, acc); err != nil {
			return "", false, err
		}
	}
	return s.canon(acc), created, nil
}
