package cloud

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A companion's row says when they last had the page open, and a
// restart does not forget it.
func TestCircleHereSeenSurvivesRestart(t *testing.T) {
	s := openStore(t, "cn")
	path := filepath.Join(t.TempDir(), "circle-here.json")
	c := NewCircle(s, nil, testCluster)
	c.LoadHere(path)
	now := time.Date(2026, 11, 15, 9, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	me := circleAccount(t, s, "reader")
	d := circleAccount(t, s, "writer")
	circleName(t, c, d, "朋友")
	if v := circleGet(t, c, me, false); v.Peers[0].Seen != 0 {
		t.Fatal("never here has a time", v.Peers[0])
	}
	circleGet(t, c, d, true)
	at := now.UnixMilli()
	now = now.Add(3 * time.Hour)
	if p := circleGet(t, c, me, false).Peers[0]; p.Online || p.Seen != at {
		t.Fatal("seen", p, at)
	}
	if err := c.FlushHere(); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal("file", fi, err)
	}

	again := NewCircle(s, nil, testCluster)
	again.LoadHere(path)
	again.now = c.now
	if p := circleGet(t, again, me, false).Peers[0]; p.Seen != at {
		t.Fatal("not kept over restart", p)
	}

	// Hiding forgets the time, on disk too.
	if w := circlePost(t, again, d, true, `{"hidden":true}`); w.Code != 204 {
		t.Fatal(w.Code)
	}
	if err := again.FlushHere(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), string(d.Account)) {
		t.Fatalf("hidden account kept on disk: %s", b)
	}
}

func TestCircleHereLoadIgnoresJunk(t *testing.T) {
	s := openStore(t, "cn")
	path := filepath.Join(t.TempDir(), "circle-here.json")
	os.WriteFile(path, []byte(`{"a":{"BAD APP":5,"english":-1}}`), 0o600)
	c := NewCircle(s, nil, testCluster)
	c.LoadHere(path)
	if len(c.here) != 0 {
		t.Fatal(c.here)
	}
	os.WriteFile(path, []byte(`not json`), 0o600)
	c.LoadHere(path)
	if len(c.here) != 0 {
		t.Fatal(c.here)
	}
}

// Hidden after the last write and before a crash, or disabled: never read
// back, and gone from the file at the next write.
func TestCircleHereDropsHiddenAndDisabled(t *testing.T) {
	s := openStore(t, "cn")
	path := filepath.Join(t.TempDir(), "circle-here.json")
	c := NewCircle(s, nil, testCluster)
	c.LoadHere(path)
	hid, off, ok := circleAccount(t, s, "hid"), circleAccount(t, s, "off"), circleAccount(t, s, "ok")
	for _, d := range []Device{hid, off, ok} {
		circleName(t, c, d, "x")
		circleGet(t, c, d, true)
	}
	if err := c.FlushHere(); err != nil {
		t.Fatal(err)
	}
	// What the crash left: hidden and disabled after the write.
	if w := circlePost(t, c, hid, true, `{"hidden":true}`); w.Code != 204 {
		t.Fatal(w.Code)
	}
	if err := s.SetDisabled(off.Account, true); err != nil {
		t.Fatal(err)
	}
	again := NewCircle(s, nil, testCluster)
	again.LoadHere(path)
	if _, h := again.here[hid.Account]; h {
		t.Fatal("hidden read back")
	}
	if _, h := again.here[off.Account]; h {
		t.Fatal("disabled read back")
	}
	if _, h := again.here[ok.Account]; !h {
		t.Fatal("visible lost")
	}
	// Disabled while running: the next write leaves it out.
	if err := s.SetDisabled(off.Account, false); err != nil {
		t.Fatal(err)
	}
	circleGet(t, again, off, true)
	if err := s.SetDisabled(off.Account, true); err != nil {
		t.Fatal(err)
	}
	again.mu.Lock()
	again.hereDirty = true
	again.mu.Unlock()
	if err := again.FlushHere(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), string(off.Account)) || strings.Contains(string(b), string(hid.Account)) || !strings.Contains(string(b), string(ok.Account)) {
		t.Fatalf("file: %s", b)
	}
}

// Away is kept in the same file as here, survives a restart, and is
// dropped for a hidden account; an old flat file is still read as here.
func TestCircleHereAwaySurvivesRestart(t *testing.T) {
	s := openStore(t, "cn")
	path := filepath.Join(t.TempDir(), "circle-here.json")
	c := NewCircle(s, nil, testCluster)
	c.LoadHere(path)
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	me, writer := circleAccount(t, s, "reader"), circleAccount(t, s, "writer")
	circleName(t, c, writer, "朋友")
	circleGetHere(t, c, writer, "1")
	seenAt := now.UnixMilli()
	now = now.Add(5 * time.Minute)
	circleGetHere(t, c, writer, "2&idle=300") // input (Seen) is kept on disk too
	if err := c.FlushHere(); err != nil {
		t.Fatal(err)
	}

	again := NewCircle(s, nil, testCluster)
	again.LoadHere(path)
	again.now = func() time.Time { return now }
	p := circleGet(t, again, me, false).Peers[0]
	if !p.Away || p.Seen != seenAt {
		t.Fatal("away and seen not kept over restart", p, seenAt)
	}

	// Hiding forgets away from the file too.
	if w := circlePost(t, again, writer, true, `{"hidden":true}`); w.Code != 204 {
		t.Fatal(w.Code)
	}
	if err := again.FlushHere(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), string(writer.Account)) {
		t.Fatalf("hidden account kept on disk: %s", b)
	}
}

func TestCircleHereOldFlatFileStillRead(t *testing.T) {
	s := openStore(t, "cn")
	path := filepath.Join(t.TempDir(), "circle-here.json")
	d := circleAccount(t, s, "writer")
	b, _ := json.Marshal(map[AccountID]map[string]int64{d.Account: {"english": 1794000000000}})
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	c := NewCircle(s, nil, testCluster)
	circleName(t, c, d, "writer")
	c.LoadHere(path)
	me := circleAccount(t, s, "reader")
	if p := circleGet(t, c, me, false).Peers[0]; p.Seen != 1794000000000 {
		t.Fatal("old flat file lost seen", p)
	}
}
