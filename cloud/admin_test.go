package cloud

import (
	"testing"
	"time"
)

// inviteLogin is emailLogin with an invite code in the device.
func (p *phone) inviteLogin(n *node, email, invite string) (int, map[string]any) {
	p.t.Helper()
	st, out := call(p.t, "POST", n.srv.URL+"/v1/auth/code/start", map[string]any{"kind": "email", "to": email}, nil)
	if st != 200 {
		return st, out
	}
	flow := out["flow"].(string)
	norm, _, _ := Normalize("email", email)
	st, out = call(p.t, "POST", n.srv.URL+"/v1/auth/code/finish", map[string]any{"flow": flow, "code": n.mail.last(norm),
		"device": NewDevice{Kind: KindClient, Name: p.name, Key: p.pub, Invite: invite}, "sig": p.sign(JoinMessage(flow, p.pub))}, nil)
	if st == 200 {
		p.id, p.acc = DeviceID(out["device"].(string)), AccountID(out["account"].(string))
	}
	return st, out
}

func resetSends(n *node) {
	n.auth.mu.Lock()
	n.auth.sentAt = map[string][]time.Time{}
	n.auth.mu.Unlock()
}

// The owner (signed up before invites were required) makes an invite on one node; a
// friend signs up with it on the other node; it does not let a second account in; the
// owner switches the friend off, every device of the friend is refused on both nodes
// and the friend cannot sign in again, not even with a new key; switched back on, the
// friend signs in again as a new device.
func TestInvitesAndDisable(t *testing.T) {
	cn, intl := twoNodes(t)
	owner := newDevice(t, "owner mac")
	if st, out := owner.emailLogin(cn, "boss@example.com"); st != 200 {
		t.Fatalf("owner login %d %v", st, out)
	}
	for _, n := range []*node{cn, intl} {
		n.auth.Invites = true
		n.api.Admins = map[AccountID]bool{owner.acc: true}
	}
	eventually(t, "owner on intl", func() bool { return len(intl.store.Devices(owner.acc)) == 1 })

	// an existing account still signs in without a code
	resetSends(cn)
	again := newDevice(t, "owner phone")
	if st, out := again.emailLogin(cn, "boss@example.com"); st != 200 || again.acc != owner.acc {
		t.Fatalf("existing account %d %v", st, out)
	}
	// a new one needs a code
	friend := newDevice(t, "friend mac")
	if st, out := friend.emailLogin(intl, "friend@example.com"); st != 403 || out["error"] != "invite-required" {
		t.Fatalf("no invite %d %v", st, out)
	}
	resetSends(intl)
	if st, out := friend.inviteLogin(intl, "friend@example.com", "WRONG-CODES"); st != 403 || out["error"] != "invite-required" {
		t.Fatalf("bad invite %d %v", st, out)
	}
	// only an admin makes invites
	if st, _ := friend.signed(intl, "POST", "/v1/admin/invites", map[string]any{}); st != 401 {
		t.Fatalf("stranger made an invite: %d", st)
	}
	st, out := owner.signed(cn, "POST", "/v1/admin/invites", map[string]any{"note": "小王", "days": 7})
	if st != 200 {
		t.Fatalf("invite %d %v", st, out)
	}
	code := out["code"].(string)
	eventually(t, "invite on intl", func() bool { return len(intl.store.Invites()) == 1 })
	resetSends(intl)
	if st, out := friend.inviteLogin(intl, "friend@example.com", " "+code[:5]+code[6:]+" "); st != 200 || out["new"] != true {
		t.Fatalf("invited sign-up %d %v", st, out)
	}
	eventually(t, "use on cn", func() bool { inv := cn.store.Invites(); return len(inv) == 1 && inv[0].UsedBy == friend.acc })
	// used up: a second person cannot use it
	other := newDevice(t, "other")
	if st, out := other.inviteLogin(cn, "other@example.com", code); st != 403 || out["error"] != "invite-required" {
		t.Fatalf("reused invite %d %v", st, out)
	}
	// a non-admin cannot switch accounts off, an admin cannot switch off itself
	if st, _ := friend.signed(cn, "POST", "/v1/admin/accounts/"+string(owner.acc)+"/status", map[string]any{"disabled": true}); st != 403 {
		t.Fatalf("friend switched owner off: %d", st)
	}
	if st, _ := owner.signed(cn, "POST", "/v1/admin/accounts/"+string(owner.acc)+"/status", map[string]any{"disabled": true}); st != 403 {
		t.Fatalf("owner switched self off: %d", st)
	}
	// switch the friend off on cn: refused on intl too, devices revoked
	if st, out := owner.signed(cn, "POST", "/v1/admin/accounts/"+string(friend.acc)+"/status", map[string]any{"disabled": true}); st != 204 {
		t.Fatalf("disable %d %v", st, out)
	}
	eventually(t, "disable reaches intl", func() bool {
		st, _ := friend.signed(intl, "GET", "/v1/devices", nil)
		return st == 403
	})
	for _, d := range intl.store.Devices(friend.acc) {
		if d.Revoked == nil {
			t.Fatalf("device %s not revoked on intl", d.ID)
		}
	}
	resetSends(cn)
	fresh := newDevice(t, "friend new key")
	if st, out := fresh.inviteLogin(cn, "friend@example.com", ""); st != 403 || out["error"] != "account-disabled" {
		t.Fatalf("disabled sign-in %d %v", st, out)
	}
	// back on: signs in again, as a new device
	if st, _ := owner.signed(intl, "POST", "/v1/admin/accounts/"+string(friend.acc)+"/status", map[string]any{"disabled": false}); st != 204 {
		t.Fatalf("enable %d", st)
	}
	eventually(t, "enable reaches cn", func() bool { return !cn.store.Disabled(friend.acc) })
	resetSends(cn)
	if st, out := fresh.inviteLogin(cn, "friend@example.com", ""); st != 200 || fresh.acc != friend.acc {
		t.Fatalf("enabled sign-in %d %v", st, out)
	}
}

// Expired invites let no one in.
func TestInviteExpires(t *testing.T) {
	s := openStore(t, "cn")
	if err := s.AddInvite("ABCDE-FGHJK", "", time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SignInInvited(testCluster, "h1", "x", "cn", "ABCDE-FGHJK", true); err != ErrInviteRequired {
		t.Fatalf("expired invite: %v", err)
	}
	if err := s.AddInvite("KLMNP-QRSTU", "", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, created, err := s.SignInInvited(testCluster, "h1", "x", "cn", "klmnp qrstu", true); err != nil || !created {
		t.Fatalf("valid invite: %v %v", created, err)
	}
}

// The new ops fold to the same state in any order (the store's rule for every op).
func TestAdminOpsCommute(t *testing.T) {
	a, b := openStore(t, "cn"), openStore(t, "intl")
	if err := a.AddInvite("ABCDE-FGHJK", "n", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	acc, _, err := a.SignInInvited(testCluster, "h1", "x", "cn", "ABCDE-FGHJK", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.AddDevice(acc, KindClient, "m", key(t), nil); err != nil {
		t.Fatal(err)
	}
	if err := a.SetDisabled(acc, true); err != nil {
		t.Fatal(err)
	}
	ops := a.AllOps()
	for i, j := 0, len(ops)-1; i < j; i, j = i+1, j-1 {
		ops[i], ops[j] = ops[j], ops[i]
	}
	for _, op := range ops { // reversed, one at a time
		b.mu.Lock()
		b.apply(op)
		b.mu.Unlock()
	}
	if snapshot(a) != snapshot(b) || !b.Disabled(acc) || len(b.Invites()) != 1 || b.Invites()[0].UsedBy != acc {
		t.Fatalf("state differs:\n%s\n%s", snapshot(a), snapshot(b))
	}
}

// Two nodes that have not heard each other's use both take one invite (codex-sol #1):
// once they have, only the earliest use's account stays; the other is refused like a
// switched-off one, until the owner switches it on.
func TestInviteRaceKeepsOneAccount(t *testing.T) {
	a, b := openStore(t, "cn"), openStore(t, "intl")
	expires := time.Now().Add(time.Hour)
	if err := a.AddInvite("ABCDE-FGHJK", "", expires); err != nil {
		t.Fatal(err)
	}
	if err := b.ApplyRemote(a.AllOps()); err != nil {
		t.Fatal(err)
	}
	accA, _, errA := a.SignInInvited(testCluster, "identity-a", "a", "cn", "ABCDE-FGHJK", true)
	accB, _, errB := b.SignInInvited(testCluster, "identity-b", "b", "intl", "ABCDE-FGHJK", true)
	if errA != nil || errB != nil {
		t.Fatalf("partitioned sign-ups: %v %v", errA, errB)
	}
	keyA, keyB := key(t), key(t)
	devA, _, errA := a.AddDeviceOn(accA, KindClient, "mac", "A 的 Mac", keyA, nil)
	devB, _, errB := b.AddDeviceOn(accB, KindClient, "mac", "B 的 Mac", keyB, nil)
	if errA != nil || errB != nil {
		t.Fatalf("devices: %v %v", errA, errB)
	}
	opsA, opsB := a.AllOps(), b.AllOps()
	if err := a.ApplyRemote(opsB); err != nil {
		t.Fatal(err)
	}
	if err := b.ApplyRemote(opsA); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*Store{a, b} {
		_, _, ea := s.SignInInvited(testCluster, "identity-a", "a", "cn", "", true)
		_, _, eb := s.SignInInvited(testCluster, "identity-b", "b", "cn", "", true)
		if (ea == nil) == (eb == nil) {
			t.Fatalf("%s: both or neither kept: a=%v b=%v", s.Node, ea, eb)
		}
	}
	loser := accA
	if a.Disabled(accA) == false {
		loser = accB
	}
	if !a.Disabled(loser) || !b.Disabled(loser) {
		t.Fatal("the loser is not refused on both nodes")
	}
	// the owner lets the loser in after all
	if err := a.SetDisabled(loser, false); err != nil {
		t.Fatal(err)
	}
	if a.Disabled(loser) {
		t.Fatal("switched on, still refused")
	}
	// its Mac comes back as a new device (pal keeps the revocation it was shown for good):
	// the old key is refused, so Heya makes a new one
	dev, k := devA, keyA
	if loser == accB {
		dev, k = devB, keyB
	}
	if d, ok := a.Device(dev.ID); !ok || d.Revoked == nil {
		t.Fatalf("the loser's device reads %+v after switching on", d)
	}
	if _, _, err := a.AddDeviceOn(loser, KindClient, "mac", "Mac", k, nil); err == nil {
		t.Fatal("the old key came back")
	}
}
