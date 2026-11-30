package cloud

import (
	"testing"
	"time"
)

// codeLogin signs in with the code given, not the one mailed.
func (p *phone) codeLogin(n *node, email, code string) (int, map[string]any) {
	p.t.Helper()
	st, out := call(p.t, "POST", n.srv.URL+"/v1/auth/code/start", map[string]any{"kind": "email", "to": email}, nil)
	if st != 200 {
		return st, out
	}
	flow := out["flow"].(string)
	st, out = call(p.t, "POST", n.srv.URL+"/v1/auth/code/finish", map[string]any{"flow": flow, "code": code,
		"device": NewDevice{Kind: KindClient, Name: p.name, Key: p.pub}, "sig": p.sign(JoinMessage(flow, p.pub))}, nil)
	if st == 200 {
		p.id, p.acc = DeviceID(out["device"].(string)), AccountID(out["account"].(string))
	}
	return st, out
}

// Apple's reviewer: the fixed code works for that one email, nothing is
// mailed, no invite is asked; every other email still gets a mailed code and needs one.
func TestReviewerSignsInWithTheFixedCode(t *testing.T) {
	_, intl := twoNodes(t)
	intl.auth.Invites = true
	intl.auth.ReviewEmail, intl.auth.ReviewCode = "review@example.com", "837281845219"

	p := newDevice(t, "Reviewer iPhone")
	if st, out := p.codeLogin(intl, "Review@Example.com", "000000"); st == 200 {
		t.Fatalf("a wrong code signed in: %v", out)
	}
	if st, out := p.codeLogin(intl, "review@example.com", "837281845219"); st != 200 {
		t.Fatalf("reviewer: %d %v", st, out)
	}
	if got := intl.mail.last("review@example.com"); got != "" {
		t.Fatalf("mailed the reviewer %q", got)
	}
	// Asking codes for the address over and over does not lock the reviewer out.
	for i := 0; i < 12; i++ {
		call(t, "POST", intl.srv.URL+"/v1/auth/code/start", map[string]any{"kind": "email", "to": "review@example.com"}, nil)
	}
	intl.auth.mu.Lock()
	intl.auth.ipHits, intl.auth.verifyHits = map[string][]time.Time{}, map[string][]time.Time{}
	intl.auth.mu.Unlock()
	q := newDevice(t, "Reviewer again")
	if st, out := q.codeLogin(intl, "review@example.com", "837281845219"); st != 200 || q.acc != p.acc {
		t.Fatalf("second sign-in: %d %v, account %s want %s", st, out, q.acc, p.acc)
	}

	// Too many wrong tries on the node: the fixed code stops working for the day.
	for i := 0; i < reviewFailsPerDay; i++ {
		intl.auth.mu.Lock()
		intl.auth.ipHits, intl.auth.verifyHits = map[string][]time.Time{}, map[string][]time.Time{}
		intl.auth.mu.Unlock()
		call(t, "POST", intl.srv.URL+"/v1/auth/code/start", map[string]any{"kind": "email", "to": "review@example.com"}, nil)
		intl.auth.mu.Lock()
		var flow string
		for id, f := range intl.auth.flows {
			if f.reviewer && f.tries == 0 {
				flow = id
			}
		}
		intl.auth.mu.Unlock()
		if _, err := intl.auth.takeCode(flow, "000000000000", "login"); err == nil {
			t.Fatal("a wrong code was taken")
		}
	}
	intl.auth.mu.Lock()
	intl.auth.ipHits, intl.auth.verifyHits = map[string][]time.Time{}, map[string][]time.Time{}
	intl.auth.mu.Unlock()
	r := newDevice(t, "Reviewer shut")
	if st, _ := r.codeLogin(intl, "review@example.com", "837281845219"); st == 200 {
		t.Fatal("the fixed code still worked after the day's wrong tries")
	}
	intl.auth.mu.Lock()
	for i := range intl.auth.reviewFails { // a day on
		intl.auth.reviewFails[i] = intl.auth.reviewFails[i].Add(-25 * time.Hour)
	}
	intl.auth.ipHits, intl.auth.verifyHits = map[string][]time.Time{}, map[string][]time.Time{}
	intl.auth.mu.Unlock()
	if st, out := r.codeLogin(intl, "review@example.com", "837281845219"); st != 200 {
		t.Fatalf("back a day later: %d %v", st, out)
	}

	// Anyone else: the fixed code is nothing, and the invite is still asked for.
	o := newDevice(t, "Other")
	if st, _ := o.codeLogin(intl, "other@example.com", "837281845219"); st == 200 {
		t.Fatal("the fixed code signed in another email")
	}
	resetSends(intl)
	if st, out := o.emailLogin(intl, "other@example.com"); st == 200 || out["error"] != "invite-required" {
		t.Fatalf("other email without invite: %d %v", st, out)
	}
}

// A code shorter than ReviewCodeLen never turns it on.
func TestReviewerOffWithoutACode(t *testing.T) {
	_, intl := twoNodes(t)
	intl.auth.ReviewEmail, intl.auth.ReviewCode = "review@example.com", "66654169"
	p := newDevice(t, "Reviewer iPhone")
	if st, _ := p.codeLogin(intl, "review@example.com", "66654169"); st == 200 {
		t.Fatal("signed in with a short fixed code")
	}
	if intl.mail.last("review@example.com") == "" {
		t.Fatal("with no fixed code the reviewer's email should get a mailed code like anyone's")
	}
}
