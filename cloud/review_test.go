package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestReviewInterruptedRebuild(t *testing.T) {
	src := openStore(t, "intl")
	acc, _, _ := src.SignIn(testCluster, "review", "r", "intl")
	src.AddDevice(acc, KindClient, "phone", key(t), nil)
	ops := src.AllOps()

	dir := filepath.Join(t.TempDir(), "rebuilt")
	s, err := Open(dir, "cn")
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a crash in Rebuild after it marked meta and wrote a prefix.
	if err := s.writeMeta(1, true); err != nil {
		t.Fatal(err)
	}
	s.epoch, s.rebuild = 1, true
	if err := s.ApplyRemote(ops[:1]); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s, err = Open(dir, "cn")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !s.Rebuilding() {
		t.Fatal("interrupted rebuild not flagged: an incomplete store would be served")
	}
	if err := s.Rebuild(ops); err != nil {
		t.Fatalf("cannot resume interrupted rebuild: %v", err)
	}
	if s.Rebuilding() || snapshot(s) != snapshot(src) {
		t.Fatal("resumed rebuild incomplete")
	}
}

func TestReviewFetchAllLimit(t *testing.T) {
	src := openStore(t, "intl")
	acc, _, _ := src.SignIn(testCluster, "review", "r", "intl")
	d, _, _ := src.AddDevice(acc, KindClient, "phone", key(t), nil)
	for i := 0; i < 2500; i++ {
		src.RenameDevice(acc, d.ID, fmt.Sprintf("name %d", i))
	}
	p := &Peer{Self: "intl", Other: "cn", Secret: []byte("s"), Store: src}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/peer/ops", p.ServePull)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := &Peer{Self: "cn", Other: "intl", URL: srv.URL, Secret: []byte("s")}
	ops, err := c.FetchAll(context.Background())
	if err != nil || len(ops) != len(src.AllOps()) {
		t.Fatalf("full recovery: %d of %d ops, %v", len(ops), len(src.AllOps()), err)
	}
	_ = bytes.Repeat
	_ = json.Marshal
}

// A log write that fails after the bytes reached the file must not leave
// two ops with one number (codex-sol 评审 #5).
func TestReviewFailedWriteNoReusedSeq(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, "cn")
	if err != nil {
		t.Fatal(err)
	}
	acc, _, _ := s.SignIn(testCluster, "w", "w", "cn")
	fail := true
	s.sync = func(f *os.File) error {
		if fail {
			fail = false
			return errors.New("disk said no")
		}
		return f.Sync()
	}
	k := key(t)
	if _, _, err := s.AddDevice(acc, KindClient, "lost", k, nil); err == nil {
		t.Fatal("failed write reported success")
	}
	d, _, err := s.AddDevice(acc, KindClient, "kept", key(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	before := snapshot(s)
	s.Close()
	s, err = Open(dir, "cn")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if snapshot(s) != before {
		t.Fatalf("disk and memory differ after a failed write:\n%s\n%s", before, snapshot(s))
	}
	if _, ok := s.Device(d.ID); !ok {
		t.Fatal("op after the failed write lost")
	}
	if _, ok := s.Device(DeviceIDFor(acc, k)); ok {
		t.Fatal("failed op came back on reopen")
	}
}

func TestReviewEnrollSurvivesRevocation(t *testing.T) {
	s := openStore(t, "cn")
	acc, _, _ := s.SignIn(testCluster, "review", "r", "cn")
	client := newDevice(t, "client")
	by, _, _ := s.AddDevice(acc, KindClient, client.name, client.pub, nil)
	a := &Auth{Store: s, Node: "cn"}
	code, _ := a.HostEnroll(by)
	if err := s.RevokeDevice(acc, by.ID); err != nil {
		t.Fatal(err)
	}

	host, hk := hostDevice(t, "new-host")
	d := NewDevice{Kind: KindHost, Name: host.name, Key: host.pub, HostKey: hk}
	_, err := a.HostClaim(code, d,
		host.sign(HostMessage("claim", code, host.pub, hk)))
	if err == nil {
		t.Fatal("revoked issuer's enrollment still adds a host")
	}
}

func TestReviewRenameBeforeAdd(t *testing.T) {
	acc := AccountID("u_review")
	k := key(t)
	id := DeviceIDFor(acc, k)
	addBody, _ := json.Marshal(deviceAddBody{
		ID: id, Account: acc, Kind: KindClient, Name: "old", Key: k,
	})
	renameBody, _ := json.Marshal(deviceIDBody{ID: id, Name: "new"})
	add := Op{Node: "cn", Seq: 1, At: HLC{Wall: 1, Node: "cn"},
		Kind: opDeviceAdd, Body: addBody}
	rename := Op{Node: "intl", Seq: 1, At: HLC{Wall: 2, Node: "intl"},
		Kind: opDeviceRename, Body: renameBody}
	a, b := openStore(t, "a"), openStore(t, "b")
	if err := a.ApplyRemote([]Op{add, rename}); err != nil {
		t.Fatal(err)
	}
	if err := b.ApplyRemote([]Op{rename, add}); err != nil {
		t.Fatal(err)
	}
	da, _ := a.Device(id)
	db, _ := b.Device(id)
	if da.Name != db.Name {
		t.Fatalf("noncommutative: %q versus %q", da.Name, db.Name)
	}
}

func TestReviewEnrollUnbounded(t *testing.T) {
	a := &Auth{}
	by := Device{ID: "d_review", Account: "u_review", Kind: KindClient}
	for i := 0; i < 10000; i++ {
		if _, err := a.HostEnroll(by); err != nil {
			return
		}
	}
	t.Fatalf("one device retained %d live enrollment codes without quota",
		len(a.enrolls))
}
