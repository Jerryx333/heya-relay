package cloud

// One person, two accounts: someone who signed up once with GitHub and once
// with an email code has two accounts, and the iPhone on one does not see the Mac on the
// other. account.merge joins two accounts into one; whoever asks must have proved, in the
// same flow, that both are theirs (auth.go: a signed-in device of one, and a fresh sign-in
// proof of an identity of the other).
//
// A merge never moves or rewrites anything. Accounts that were merged form a group; the
// group shows as one account, its canonical member: the one created first (HLC, then ID).
// Every read resolves an account to its canonical member, so a device keeps its ID and
// key (pal, the relay and the App's pins see the same device), and identities, devices,
// disabled and sign-in all act on the group.
//
//   account.merge {a, b}   a and b are one group from now on. Undirected and never undone,
//                          so ops commute: the groups are the connected components of all
//                          merges, whatever order they arrive in, and both nodes pick the
//                          same canonical member.

import (
	"encoding/json"
	"sort"
)

const opAccountMerge = "account.merge"

type accountMergeBody struct {
	A AccountID `json:"a"`
	B AccountID `json:"b"`
}

// group is a set of merged accounts; every member maps to the same *group.
type group struct{ members []AccountID }

// applyMerge folds account.merge. Caller holds mu.
func (s *Store) applyMerge(op Op) {
	var b accountMergeBody
	if json.Unmarshal(op.Body, &b) != nil || b.A == "" || b.B == "" || b.A == b.B {
		return
	}
	if s.groups == nil {
		s.groups = map[AccountID]*group{}
	}
	ga, gb := s.groups[b.A], s.groups[b.B]
	if ga != nil && ga == gb {
		return
	}
	if ga == nil {
		ga = &group{members: []AccountID{b.A}}
		s.groups[b.A] = ga
	}
	if gb == nil {
		gb = &group{members: []AccountID{b.B}}
	}
	for _, m := range gb.members {
		ga.members = append(ga.members, m)
		s.groups[m] = ga
	}
	sort.Slice(ga.members, func(i, j int) bool { return ga.members[i] < ga.members[j] })
	for _, m := range ga.members {
		s.mark(m) // every member's roster changes: the relay re-sends it and moves hosts over
	}
}

// members is acc's group, acc alone when never merged. Caller holds mu.
func (s *Store) members(acc AccountID) []AccountID {
	if g := s.groups[acc]; g != nil {
		return g.members
	}
	return []AccountID{acc}
}

// canon is the account acc shows as: the member of its group created first. A member
// whose account.create has not arrived yet (it comes from the other node) ranks last.
// Caller holds mu.
func (s *Store) canon(acc AccountID) AccountID {
	g := s.groups[acc]
	if g == nil {
		return acc
	}
	best := AccountID("")
	var bestAt *HLC
	for _, m := range g.members {
		a := s.accounts[m]
		switch {
		case a == nil:
			if best == "" {
				best = m
			}
		case bestAt == nil || a.Created.Less(*bestAt) || (a.Created == *bestAt && m < best):
			best, bestAt = m, &a.Created
		}
	}
	return best
}

func (s *Store) sameAccount(a, b AccountID) bool { return a == b || s.canon(a) == s.canon(b) }

// Canon is the account acc shows as (itself unless it was merged into an older one).
func (s *Store) Canon(acc AccountID) AccountID {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.canon(acc)
}

// Members lists the accounts merged with acc, acc included.
func (s *Store) Members(acc AccountID) []AccountID {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]AccountID(nil), s.members(acc)...)
}

// MergeAccounts makes a and b one account and returns the account they show as. Both
// must exist and neither be switched off (a merge must not bring a disabled account
// back, nor let one switch off another). The caller has checked that the person asking
// proved both accounts are theirs.
func (s *Store) MergeAccounts(a, b AccountID) (AccountID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accounts[a] == nil || s.accounts[b] == nil {
		return "", ErrNotFound
	}
	if s.disabled(a) || s.disabled(b) {
		return "", ErrAccountDisabled
	}
	if s.sameAccount(a, b) {
		return s.canon(a), nil
	}
	if _, err := s.commit(opAccountMerge, accountMergeBody{A: a, B: b}); err != nil {
		return "", err
	}
	return s.canon(a), nil
}

// SameAccount reports whether a and b are one account (the same, or merged).
func (s *Store) SameAccount(a, b AccountID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sameAccount(a, b)
}
