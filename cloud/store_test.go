package cloud

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"
)

var testCluster = []byte("test-cluster-key-0123456789abcdef")

func openStore(t *testing.T, node NodeID) *Store {
	t.Helper()
	s, err := Open(t.TempDir(), node)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func key(t *testing.T) []byte {
	b := make([]byte, 65)
	rand.Read(b)
	b[0] = 4
	return b
}

// snapshot is the comparable state of a store (HLC node fields and order of
// arrival must not matter).
func snapshot(s *Store) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	type dev struct {
		ID, Account, Kind, Name string
		Revoked                 bool
		RevokedAt               HLC
	}
	var accts, idents []string
	var devs []dev
	for _, a := range s.accounts {
		accts = append(accts, fmt.Sprint(a.ID, a.Region, a.Created, " canon=", s.canon(a.ID), " disabled=", s.disabled(a.ID)))
	}
	for _, i := range s.idents {
		idents = append(idents, fmt.Sprint(i.Hash, i.Account, i.Display, i.Linked))
	}
	for _, d := range s.devices {
		x := dev{ID: string(d.ID), Account: string(d.Account), Kind: string(d.Kind), Name: d.Name}
		if d.Revoked != nil {
			x.Revoked, x.RevokedAt = true, *d.Revoked
		}
		devs = append(devs, x)
	}
	sort.Strings(accts)
	sort.Strings(idents)
	sort.Slice(devs, func(i, j int) bool { return devs[i].ID < devs[j].ID })
	b, _ := json.Marshal([]any{accts, idents, devs})
	return string(b)
}

// sync pulls every op each store is missing from the other.
func sync2(t *testing.T, a, b *Store) {
	t.Helper()
	for _, pair := range [][2]*Store{{a, b}, {b, a}} {
		from, to := pair[0], pair[1]
		ops, _ := from.OpsAfter(from.Node, from.Epoch(), to.Seen(from.Node, from.Epoch()), 1<<20)
		if err := to.ApplyRemote(ops); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSameIdentityBothSidesIsOneAccount(t *testing.T) {
	cn, intl := openStore(t, "cn"), openStore(t, "intl")
	h := IdentityHash(testCluster, "email", "a@qq.com")
	a1, new1, _ := cn.SignIn(testCluster, h, "a***@qq.com", "cn")
	a2, new2, _ := intl.SignIn(testCluster, h, "a***@qq.com", "intl")
	if a1 != a2 || !new1 || !new2 {
		t.Fatalf("accounts %s %s", a1, a2)
	}
	k := key(t)
	d1, _, _ := cn.AddDevice(a1, KindClient, "phone (cn)", k, nil)
	d2, _, _ := intl.AddDevice(a2, KindClient, "phone (intl)", k, nil)
	if d1.ID != d2.ID {
		t.Fatalf("same key two ids: %s %s", d1.ID, d2.ID)
	}
	sync2(t, cn, intl)
	if snapshot(cn) != snapshot(intl) {
		t.Fatalf("diverged:\n%s\n%s", snapshot(cn), snapshot(intl))
	}
	if n := len(cn.Devices(a1)); n != 1 {
		t.Fatalf("devices %d", n)
	}
}

func TestRevokeWinsOverLateAddAndKeyStaysDead(t *testing.T) {
	cn, intl := openStore(t, "cn"), openStore(t, "intl")
	h := IdentityHash(testCluster, "phone", "+8613800001234")
	acc, _, _ := cn.SignIn(testCluster, h, "138****1234", "cn")
	sync2(t, cn, intl)
	k := key(t)
	d, _, _ := cn.AddDevice(acc, KindClient, "phone", k, nil)
	sync2(t, cn, intl)
	// partition: cn kicks it, intl sees the same key sign in again
	if err := cn.RevokeDevice(acc, d.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := intl.AddDevice(acc, KindClient, "phone again", k, nil); err != nil {
		t.Fatal(err) // intl does not know yet: returns the live device
	}
	sync2(t, cn, intl)
	for _, s := range []*Store{cn, intl} {
		got, _ := s.Device(d.ID)
		if got.Revoked == nil {
			t.Fatalf("%s: revoked device came back", s.Node)
		}
		if _, _, err := s.AddDevice(acc, KindClient, "phone", k, nil); err != ErrKeyRevoked {
			t.Fatalf("%s: re-add with a kicked key: %v", s.Node, err)
		}
	}
	if snapshot(cn) != snapshot(intl) {
		t.Fatal("diverged")
	}
}

func TestRevokeBeforeAddArrives(t *testing.T) {
	cn := openStore(t, "cn")
	h := IdentityHash(testCluster, "email", "b@x.com")
	acc, _, _ := cn.SignIn(testCluster, h, "b***@x.com", "cn")
	k := key(t)
	d, _, _ := cn.AddDevice(acc, KindClient, "mac", k, nil)
	cn.RevokeDevice(acc, d.ID)
	ops, _ := cn.OpsAfter("cn", 0, 0, 100)
	// deliver to a third store in an order where revoke precedes add: apply
	// directly (the transport keeps order, the fold must not care anyway)
	x := openStore(t, "intl")
	x.mu.Lock()
	for _, i := range []int{3, 0, 1, 2} {
		x.apply(ops[i])
	}
	x.mu.Unlock()
	got, ok := x.Device(d.ID)
	if !ok || got.Revoked == nil {
		t.Fatalf("revoke lost: %+v %v", got, ok)
	}
}

// Random partitions: whatever each side does, after exchanging ops in any
// chunking both sides hold the same state.
func TestRandomPartitionsConverge(t *testing.T) {
	for round := 0; round < 40; round++ {
		r := mrand.New(mrand.NewPCG(uint64(round), 7))
		cn, intl := openStore(t, "cn"), openStore(t, "intl")
		sides := []*Store{cn, intl}
		var hashes []string
		for i := 0; i < 4; i++ {
			hashes = append(hashes, IdentityHash(testCluster, "email", fmt.Sprintf("u%d@x.com", i)))
		}
		var keys [][]byte
		for i := 0; i < 6; i++ {
			keys = append(keys, key(t))
		}
		for step := 0; step < 60; step++ {
			s := sides[r.IntN(2)]
			h := hashes[r.IntN(len(hashes))]
			switch r.IntN(6) {
			case 0, 1:
				acc, _, _ := s.SignIn(testCluster, h, "x", string(s.Node))
				s.AddDevice(acc, KindClient, fmt.Sprintf("n%d", step), keys[r.IntN(len(keys))], nil)
			case 2:
				acc := AccountIDFor(testCluster, h)
				devs := s.Devices(acc)
				if len(devs) > 0 {
					s.RevokeDevice(acc, devs[r.IntN(len(devs))].ID)
				}
			case 3:
				acc := AccountIDFor(testCluster, h)
				devs := s.Devices(acc)
				if len(devs) > 0 {
					s.RenameDevice(acc, devs[r.IntN(len(devs))].ID, fmt.Sprintf("r%d", step))
				}
			case 4:
				if r.IntN(3) == 0 {
					sync2(t, cn, intl)
				}
			case 5: // merges commute with everything else too
				a, b := AccountIDFor(testCluster, h), AccountIDFor(testCluster, hashes[r.IntN(len(hashes))])
				s.MergeAccounts(a, b)
			}
		}
		sync2(t, cn, intl)
		if a, b := snapshot(cn), snapshot(intl); a != b {
			t.Fatalf("round %d diverged:\n%s\n%s", round, a, b)
		}
		// and a fresh store fed both logs in the other order agrees too
		x := openStore(t, "x")
		ops := append(intl.AllOps(), cn.AllOps()...)
		if err := x.ApplyRemote(ops); err != nil {
			t.Fatal(err)
		}
		if snapshot(x) != snapshot(cn) {
			t.Fatalf("round %d: order mattered", round)
		}
	}
}

func TestReopenReplaysAndCutsTornLine(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, "cn")
	if err != nil {
		t.Fatal(err)
	}
	acc, _, _ := s.SignIn(testCluster, IdentityHash(testCluster, "email", "c@x.com"), "c", "cn")
	d, _, _ := s.AddDevice(acc, KindHost, "mac", key(t), make([]byte, 32))
	before := snapshot(s)
	s.Close()
	f, _ := os.OpenFile(filepath.Join(dir, "ops.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"node":"cn","epoch":0,"seq":4,"kind":"device.re`) // crash mid-write
	f.Close()
	s, err = Open(dir, "cn")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if snapshot(s) != before {
		t.Fatal("state changed across reopen")
	}
	if err := s.RevokeDevice(acc, d.ID); err != nil {
		t.Fatal(err)
	}
	ops, _ := s.OpsAfter("cn", 0, 0, 100)
	if last := ops[len(ops)-1]; last.Seq != 4 || last.Kind != opDeviceRevoke {
		t.Fatalf("seq after torn line: %+v", last)
	}
}

func TestSecondProcessRefused(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, "cn")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := Open(dir, "cn"); err == nil {
		t.Fatal("two stores on one directory")
	}
}

func TestRebuildMovesToNewEpoch(t *testing.T) {
	cn, intl := openStore(t, "cn"), openStore(t, "intl")
	acc, _, _ := cn.SignIn(testCluster, IdentityHash(testCluster, "email", "d@x.com"), "d", "cn")
	k := key(t)
	d, _, _ := cn.AddDevice(acc, KindClient, "p", k, nil)
	sync2(t, cn, intl)
	// cn's disk dies; a new cn rebuilds from intl
	fresh := openStore(t, "cn")
	if err := fresh.Rebuild(intl.AllOps()); err != nil {
		t.Fatal(err)
	}
	if fresh.Epoch() != 1 {
		t.Fatalf("epoch %d", fresh.Epoch())
	}
	if _, ok := fresh.Device(d.ID); !ok {
		t.Fatal("device lost in rebuild")
	}
	fresh.RevokeDevice(acc, d.ID)
	ops, cur := fresh.OpsAfter("cn", 0, 0, 100)
	if cur != 1 || len(ops) != 3 {
		t.Fatalf("old epoch ops %d current %d", len(ops), cur)
	}
	newOps, _ := fresh.OpsAfter("cn", 1, 0, 100)
	if len(newOps) != 1 || newOps[0].Seq != 1 {
		t.Fatalf("new epoch ops %+v", newOps)
	}
	if err := intl.ApplyRemote(newOps); err != nil {
		t.Fatal(err)
	}
	if got, _ := intl.Device(d.ID); got.Revoked == nil {
		t.Fatal("revoke from the new epoch not applied")
	}
}

func TestGapIsReported(t *testing.T) {
	cn, intl := openStore(t, "cn"), openStore(t, "intl")
	acc, _, _ := cn.SignIn(testCluster, IdentityHash(testCluster, "email", "e@x.com"), "e", "cn")
	cn.AddDevice(acc, KindClient, "p", key(t), nil)
	ops, _ := cn.OpsAfter("cn", 0, 0, 100)
	err := intl.ApplyRemote(ops[1:])
	if g, ok := err.(*GapError); !ok || g.Seen != 0 {
		t.Fatalf("gap: %v", err)
	}
	if err := intl.ApplyRemote(ops); err != nil {
		t.Fatal(err)
	}
	if intl.Seen("cn", 0) != uint64(len(ops)) {
		t.Fatal("not caught up")
	}
}

func TestWatchFiresOnRemoteChange(t *testing.T) {
	cn, intl := openStore(t, "cn"), openStore(t, "intl")
	ch, drain := intl.Watch()
	acc, _, _ := cn.SignIn(testCluster, IdentityHash(testCluster, "email", "f@x.com"), "f", "cn")
	cn.AddDevice(acc, KindClient, "p", key(t), nil)
	sync2(t, cn, intl)
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("no signal")
	}
	if got := drain(); !reflect.DeepEqual(got, []AccountID{acc}) {
		t.Fatalf("changed %v", got)
	}
}
