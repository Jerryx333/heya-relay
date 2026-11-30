package cloud

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReportReadsLiveStoreWithoutTouchingIt(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, "cn")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	acc, _, _ := s.SignIn(testCluster, IdentityHash(testCluster, "email", "a@qq.com"), "a***@qq.com", "cn")
	if err := s.LinkIdentity(acc, IdentityHash(testCluster, "github", "ann"), "github: ann"); err != nil {
		t.Fatal(err)
	}
	mac, _, _ := s.AddDeviceOn(acc, KindClient, "mac", "Ann 的 Mac", key(t), nil)
	ios, _, _ := s.AddDeviceOn(acc, KindClient, "ios", "Ann 的 iPhone", key(t), nil)
	if err := s.RevokeDevice(acc, ios.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.RenameDevice(acc, mac.ID, "办公室 Mac"); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "ops.jsonl")
	before, _ := os.ReadFile(log)
	// a torn last line (server mid-write) must be skipped, not fail the report
	f, _ := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"node":"cn","epo`)
	f.Close()
	torn, _ := os.ReadFile(log)

	rep, err := ReadReport(dir) // the store still holds the lock
	if err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(log); !bytes.Equal(after, torn) || !bytes.HasPrefix(torn, before) {
		t.Fatal("report changed ops.jsonl")
	}
	if rep.Ops != 7 || len(rep.Accounts) != 1 {
		t.Fatalf("ops %d accounts %d", rep.Ops, len(rep.Accounts))
	}
	a := rep.Accounts[0]
	if a.ID != acc || a.Region != "cn" || len(a.Identities) != 2 || a.Identities[0] != "a***@qq.com" || a.Identities[1] != "github: ann" {
		t.Fatalf("account %+v", a)
	}
	if len(a.Devices) != 2 || a.Devices[0].Name != "办公室 Mac" || a.Devices[0].Platform != "mac" || a.Devices[0].Revoked != nil ||
		a.Devices[1].Platform != "ios" || a.Devices[1].Revoked == nil {
		t.Fatalf("devices %+v", a.Devices)
	}
}

func TestReportMissingLogIsAnError(t *testing.T) {
	if _, err := ReadReport(t.TempDir()); err == nil {
		t.Fatal("want an error for a directory without ops.jsonl")
	}
}

func TestReportOnlyTornLineIsEmpty(t *testing.T) { // as Open would cut it off
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "ops.jsonl"), []byte(`{"node":"cn","epo`), 0o600)
	rep, err := ReadReport(dir)
	if err != nil || rep.Ops != 0 || len(rep.Accounts) != 0 {
		t.Fatalf("%v %+v", err, rep)
	}
}

func TestLastSeenPersistsAndReportMergesNodes(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, "cn")
	defer s.Close()
	acc, _, _ := s.SignIn(testCluster, IdentityHash(testCluster, "email", "b@x.com"), "b***@x.com", "cn")
	d1, _, _ := s.AddDeviceOn(acc, KindClient, "mac", "Mac", key(t), nil)
	d2, _, _ := s.AddDeviceOn(acc, KindClient, "ios", "iPhone", key(t), nil)
	d3, _, _ := s.AddDeviceOn(acc, KindClient, "ios", "旧手机", key(t), nil)
	now := time.UnixMilli(1_700_000_000_000)
	l := LoadLastSeen(filepath.Join(dir, "lastseen.json"))
	l.Now = func() time.Time { return now }
	l.Live = func() []DeviceID { return []DeviceID{d2.ID} }
	var nilSeen *LastSeen
	nilSeen.Touch(d1.ID) // must not panic
	l.Touch(d1.ID)
	if err := l.Flush(); err != nil {
		t.Fatal(err)
	}
	// reloads from disk; an older touch never moves it back
	l2 := LoadLastSeen(filepath.Join(dir, "lastseen.json"))
	l2.Now = func() time.Time { return now.Add(-time.Hour) }
	l2.Touch(d1.ID)
	if l2.dirty || l2.m[d1.ID] != now.UnixMilli() {
		t.Fatalf("reload %v %v", l2.dirty, l2.m)
	}
	// the other node saw d1 later
	os.WriteFile(filepath.Join(dir, "lastseen-intl.json"), []byte(`{"`+string(d1.ID)+`":`+fmt.Sprint(now.Add(time.Minute).UnixMilli())+`}`), 0o600)
	rep, err := ReadReport(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := map[DeviceID]*time.Time{}
	for _, d := range rep.Accounts[0].Devices {
		got[d.ID] = d.LastSeen
	}
	if got[d1.ID] == nil || !got[d1.ID].Equal(now.Add(time.Minute)) || got[d2.ID] == nil || !got[d2.ID].Equal(now) || got[d3.ID] != nil {
		t.Fatalf("lastSeen %v %v %v", got[d1.ID], got[d2.ID], got[d3.ID])
	}
}

func TestLastSeenBadFileStartsEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lastseen.json")
	os.WriteFile(path, []byte(`{"d_a":1,"d_b":"x"}`), 0o600)
	if l := LoadLastSeen(path); len(l.m) != 0 {
		t.Fatalf("%v", l.m)
	}
}
