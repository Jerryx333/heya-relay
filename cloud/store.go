package cloud

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"
)

var (
	ErrKeyRevoked    = errors.New("key-revoked") // this key was kicked from this account; sign in with a new key
	ErrNotFound      = errors.New("not-found")
	ErrIdentityTaken = errors.New("identity-taken") // the identity already belongs to another account
)

// GapError: a peer sent ops that do not follow on from what we have from
// that origin; Seen is where to resume.
type GapError struct {
	Node  NodeID
	Epoch uint32
	Seen  uint64
}

func (e *GapError) Error() string {
	return fmt.Sprintf("gap from %s/%d after %d", e.Node, e.Epoch, e.Seen)
}

type origin struct {
	Node  NodeID
	Epoch uint32
}

// Store keeps the op log (ops.jsonl, append only, fsynced) and the state
// folded from it. Every op is written to the log before it is applied, so a
// crash leaves either both or neither; Open replays the log.
type Store struct {
	Node NodeID

	mu       sync.Mutex
	dir      string
	lock     *os.File
	log      *os.File
	epoch    uint32
	seq      uint64
	clock    HLC
	now      func() time.Time
	seen     map[origin]uint64
	ops      []Op // the whole log in memory; small (tens of bytes per op)
	accounts map[AccountID]*Account
	idents   map[string]*Identity
	devices  map[DeviceID]*Device
	tombs    map[DeviceID]HLC
	byAcct   map[AccountID]map[DeviceID]struct{}
	watchers []*watcher
	bcast    chan struct{}        // closed and replaced on every change (long polls wait on it)
	names    map[DeviceID]nameReg // renames that arrived before their device.add
	invites  map[string]*Invite   // admin.go; made on first use
	profiles map[AccountID]profileReg
	circles  []*Circle
	statuses map[AccountID]statusReg
	accInv   map[AccountID]string // the invite each account signed up with (admin.go)
	groups   map[AccountID]*group // merged accounts (merge.go); made on first merge
	broken   error                // a log write failed and could not be undone: no more writes
	rebuild  bool                 // meta says a rebuild began and did not finish
	sync     func(*os.File) error // fsync; tests inject failures
}

type nameReg struct {
	name string
	at   HLC
}

type meta struct {
	Node       NodeID `json:"node"`
	Epoch      uint32 `json:"epoch"`
	Rebuilding bool   `json:"rebuilding,omitempty"`
}

// Open loads dir (created if missing). One process per directory: a second
// Open on the same directory fails.
func Open(dir string, node NodeID) (*Store, error) {
	if node == "" {
		return nil, errors.New("cloud: node id required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, fmt.Errorf("cloud: %s is in use by another process", dir)
	}
	s := &Store{Node: node, dir: dir, lock: lock, now: time.Now, seen: map[origin]uint64{},
		accounts: map[AccountID]*Account{}, idents: map[string]*Identity{}, devices: map[DeviceID]*Device{},
		tombs: map[DeviceID]HLC{}, byAcct: map[AccountID]map[DeviceID]struct{}{}, bcast: make(chan struct{}),
		names: map[DeviceID]nameReg{}, sync: (*os.File).Sync}
	var m meta
	if b, err := os.ReadFile(filepath.Join(dir, "meta.json")); err == nil {
		if err := json.Unmarshal(b, &m); err != nil {
			s.Close()
			return nil, fmt.Errorf("cloud: meta.json: %w", err)
		}
		if m.Node != node {
			s.Close()
			return nil, fmt.Errorf("cloud: %s belongs to node %q, not %q", dir, m.Node, node)
		}
	} else if !os.IsNotExist(err) {
		s.Close()
		return nil, err
	} else if err := s.writeMeta(0, false); err != nil {
		s.Close()
		return nil, err
	}
	s.epoch, s.rebuild = m.Epoch, m.Rebuilding
	if err := s.replay(); err != nil {
		s.Close()
		return nil, err
	}
	s.seq = s.seen[origin{node, s.epoch}]
	return s, nil
}

func (s *Store) Close() error {
	if s.log != nil {
		s.log.Close()
	}
	return s.lock.Close()
}

func (s *Store) writeMeta(epoch uint32, rebuilding bool) error {
	b, _ := json.Marshal(meta{Node: s.Node, Epoch: epoch, Rebuilding: rebuilding})
	tmp := filepath.Join(s.dir, "meta.json.tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	f.Close()
	return os.Rename(tmp, filepath.Join(s.dir, "meta.json"))
}

// Rebuilding: a rebuild from the peer began and did not finish; the state
// is incomplete and must not be served (run the rebuild again).
func (s *Store) Rebuilding() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rebuild
}

// replay reads ops.jsonl; a torn last line (crash mid-write) is cut off.
func (s *Store) replay() error {
	path := filepath.Join(s.dir, "ops.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	r := bufio.NewReaderSize(f, 1<<16)
	var good int64
	for {
		line, err := r.ReadBytes('\n')
		if err != nil { // no newline: torn or empty
			break
		}
		var op Op
		if json.Unmarshal(bytes.TrimSpace(line), &op) != nil {
			break
		}
		good += int64(len(line))
		k := origin{op.Node, op.Epoch}
		if op.Seq <= s.seen[k] {
			continue
		}
		s.seen[k] = op.Seq
		s.observe(op.At)
		s.ops = append(s.ops, op)
		s.apply(op)
	}
	if err := f.Truncate(good); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Seek(good, 0); err != nil {
		f.Close()
		return err
	}
	s.log = f
	return nil
}

func (s *Store) tick() HLC {
	wall := s.now().UnixMilli()
	if wall > s.clock.Wall {
		s.clock = HLC{Wall: wall, Node: s.Node}
	} else {
		s.clock = HLC{Wall: s.clock.Wall, N: s.clock.N + 1, Node: s.Node}
	}
	return s.clock
}

func (s *Store) observe(at HLC) {
	if s.clock.Less(at) {
		s.clock = HLC{Wall: at.Wall, N: at.N, Node: s.Node}
	}
}

// append writes and fsyncs ops. On failure it cuts the log back to where it
// was; if even that fails the store refuses every later write, so an op
// number is never handed out twice (codex-sol 评审 #5).
func (s *Store) append(ops []Op) error {
	if s.broken != nil {
		return fmt.Errorf("cloud: log unusable: %w", s.broken)
	}
	at, err := s.log.Seek(0, 1)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	for _, op := range ops {
		b, err := json.Marshal(op)
		if err != nil {
			return err
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	_, err = s.log.Write(buf.Bytes())
	if err == nil {
		err = s.sync(s.log)
	}
	if err != nil {
		if terr := s.log.Truncate(at); terr != nil {
			s.broken = terr
		} else if _, serr := s.log.Seek(at, 0); serr != nil {
			s.broken = serr
		} else if serr := s.sync(s.log); serr != nil {
			s.broken = serr
		}
		return err
	}
	return nil
}

// commit writes one local op and applies it. Caller holds mu.
func (s *Store) commit(kind string, body any) (Op, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return Op{}, err
	}
	op := Op{Node: s.Node, Epoch: s.epoch, Seq: s.seq + 1, At: s.tick(), Kind: kind, Body: raw}
	if err := s.append([]Op{op}); err != nil {
		return Op{}, err
	}
	s.seq = op.Seq
	s.seen[origin{op.Node, op.Epoch}] = op.Seq
	s.ops = append(s.ops, op)
	s.apply(op)
	s.notify()
	return op, nil
}

// apply folds one op into the state. Every rule commutes with every other.
// A malformed body is
// ignored, so a bad op never blocks the log behind it.
func (s *Store) apply(op Op) {
	switch op.Kind {
	case "profile.set":
		s.applyProfile(op)
	case opAccountCreate:
		var b accountCreateBody
		if json.Unmarshal(op.Body, &b) != nil || b.Account == "" {
			return
		}
		a := s.accounts[b.Account]
		if a == nil {
			s.accounts[b.Account] = &Account{ID: b.Account, Region: b.Region, Created: op.At}
			s.mark(b.Account)
		} else if op.At.Less(a.Created) {
			a.Region, a.Created = b.Region, op.At
			for _, m := range s.members(b.Account) { // which member is canonical may change
				s.mark(m)
			}
		}
	case opIdentityLink:
		var b identityLinkBody
		if json.Unmarshal(op.Body, &b) != nil || b.Hash == "" || b.Account == "" {
			return
		}
		if i := s.idents[b.Hash]; i == nil || op.At.Less(i.Linked) {
			s.idents[b.Hash] = &Identity{Hash: b.Hash, Account: b.Account, Display: b.Display, Linked: op.At}
		}
	case opDeviceAdd:
		var b deviceAddBody
		if json.Unmarshal(op.Body, &b) != nil || b.ID == "" || b.Account == "" || DeviceIDFor(b.Account, b.Key) != b.ID {
			return
		}
		d := s.devices[b.ID]
		if d == nil {
			d = &Device{ID: b.ID, Account: b.Account, Kind: b.Kind, Platform: b.Platform, Name: b.Name, NameAt: op.At, Key: b.Key, HostKey: b.HostKey, Added: op.At}
			if t, ok := s.tombs[b.ID]; ok {
				d.Revoked = &t
			}
			if n, ok := s.names[b.ID]; ok {
				if d.NameAt.Less(n.at) {
					d.Name, d.NameAt = n.name, n.at
				}
				delete(s.names, b.ID)
			}
			s.devices[b.ID] = d
			if s.byAcct[b.Account] == nil {
				s.byAcct[b.Account] = map[DeviceID]struct{}{}
			}
			s.byAcct[b.Account][b.ID] = struct{}{}
		} else {
			if op.At.Less(d.Added) { // the earliest add owns kind and host key
				d.Added, d.Kind, d.HostKey = op.At, b.Kind, b.HostKey
			}
			if d.NameAt.Less(op.At) {
				d.Name, d.NameAt = b.Name, op.At
			}
		}
		s.mark(b.Account)
	case opDeviceRevoke:
		var b deviceIDBody
		if json.Unmarshal(op.Body, &b) != nil || b.ID == "" {
			return
		}
		t, ok := s.tombs[b.ID]
		if !ok || op.At.Less(t) {
			t = op.At
			s.tombs[b.ID] = t
		}
		if d := s.devices[b.ID]; d != nil {
			d.Revoked = &t
			s.mark(d.Account)
		}
	case opAccountMerge:
		s.applyMerge(op)
	case opDeviceRename:
		var b deviceIDBody
		if json.Unmarshal(op.Body, &b) != nil || b.ID == "" {
			return
		}
		d := s.devices[b.ID]
		if d == nil { // before its add (another origin): keep the newest name for it
			if n, ok := s.names[b.ID]; !ok || n.at.Less(op.At) {
				s.names[b.ID] = nameReg{name: b.Name, at: op.At}
			}
		} else if d.NameAt.Less(op.At) {
			d.Name, d.NameAt = b.Name, op.At
			s.mark(d.Account)
		}
	default:
		s.applyAdmin(op)
	}
}

// ApplyRemote applies a peer's ops, in order per origin. Ops already seen
// are skipped; a gap returns *GapError and nothing after it is applied.
func (s *Store) ApplyRemote(ops []Op) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var fresh []Op
	next := map[origin]uint64{}
	for _, op := range ops {
		k := origin{op.Node, op.Epoch}
		have, ok := next[k]
		if !ok {
			have = s.seen[k]
		}
		if op.Node == s.Node && op.Epoch == s.epoch {
			continue // our own current epoch: we are the authority for it
		}
		if op.Seq <= have {
			continue
		}
		if op.Seq != have+1 {
			if err := s.applyFresh(fresh); err != nil {
				return err
			}
			return &GapError{Node: op.Node, Epoch: op.Epoch, Seen: have}
		}
		next[k] = op.Seq
		fresh = append(fresh, op)
	}
	return s.applyFresh(fresh)
}

func (s *Store) applyFresh(fresh []Op) error {
	if len(fresh) == 0 {
		return nil
	}
	if err := s.append(fresh); err != nil {
		return err
	}
	for _, op := range fresh {
		s.seen[origin{op.Node, op.Epoch}] = op.Seq
		s.observe(op.At)
		s.ops = append(s.ops, op)
		s.apply(op)
	}
	s.notify()
	return nil
}

// Rebuild loads a full copy of the peer's log into an empty store and moves
// this node to a new epoch, so op numbers it handed out before the loss are
// never reused (design §4).
func (s *Store) Rebuild(ops []Op) error {
	s.mu.Lock()
	if len(s.ops) > 0 && !s.rebuild {
		s.mu.Unlock()
		return errors.New("cloud: rebuild needs an empty store")
	}
	if len(s.ops) > 0 { // an interrupted rebuild: start it over
		if err := s.log.Truncate(0); err != nil {
			s.mu.Unlock()
			return err
		}
		s.log.Seek(0, 0)
		s.ops, s.seen = nil, map[origin]uint64{}
		s.accounts, s.idents, s.devices = map[AccountID]*Account{}, map[string]*Identity{}, map[DeviceID]*Device{}
		s.tombs, s.byAcct, s.names = map[DeviceID]HLC{}, map[AccountID]map[DeviceID]struct{}{}, map[DeviceID]nameReg{}
		s.invites, s.statuses, s.accInv, s.groups = nil, nil, nil, nil
		s.profiles = nil
		for _, c := range s.circles {
			c.clearAll()
		}
	}
	sort.SliceStable(ops, func(i, j int) bool { // per origin in seq order
		if ops[i].Node != ops[j].Node {
			return ops[i].Node < ops[j].Node
		}
		if ops[i].Epoch != ops[j].Epoch {
			return ops[i].Epoch < ops[j].Epoch
		}
		return ops[i].Seq < ops[j].Seq
	})
	epoch := s.epoch
	for _, op := range ops {
		if op.Node == s.Node && op.Epoch >= epoch {
			epoch = op.Epoch + 1
		}
	}
	if epoch == s.epoch {
		epoch++
	}
	if err := s.writeMeta(epoch, true); err != nil {
		s.mu.Unlock()
		return err
	}
	s.epoch, s.seq, s.rebuild = epoch, 0, true
	s.mu.Unlock()
	if err := s.ApplyRemote(ops); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writeMeta(epoch, false); err != nil {
		return err
	}
	s.rebuild = false
	return nil
}

// OpsAfter returns ops from origin (node, epoch) after seq, and node's
// newest epoch this store knows, so a peer can notice a rebuild (design §2.1).
func (s *Store) OpsAfter(node NodeID, epoch uint32, seq uint64, limit int) ([]Op, uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := epoch
	for k := range s.seen {
		if k.Node == node && k.Epoch > current {
			current = k.Epoch
		}
	}
	if node == s.Node {
		current = s.epoch
	}
	var out []Op
	for _, op := range s.ops {
		if op.Node == node && op.Epoch == epoch && op.Seq > seq {
			out = append(out, op)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, current
}

// AllOps is the whole log (for a peer that rebuilds).
func (s *Store) AllOps() []Op {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Op(nil), s.ops...)
}

// Seen is the highest seq applied from (node, epoch).
func (s *Store) Seen(node NodeID, epoch uint32) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen[origin{node, epoch}]
}

// Epoch is this node's current epoch.
func (s *Store) Epoch() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.epoch
}

// ---- reads ----

func copyDevice(d *Device) Device {
	c := *d
	if d.Revoked != nil {
		t := *d.Revoked
		c.Revoked = &t
	}
	return c
}

func (s *Store) Device(id DeviceID) (Device, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[id]
	if d == nil {
		return Device{}, false
	}
	return s.shown(d), true
}

// Devices lists an account's devices, revoked ones included (tombstones are
// part of the roster pal receives); a merged account's are its whole group's.
func (s *Store) Devices(acc AccountID) []Device {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Device
	for _, m := range s.members(acc) {
		for id := range s.byAcct[m] {
			out = append(out, s.shown(s.devices[id]))
		}
	}
	if out == nil {
		out = []Device{}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Added.Less(out[j].Added) })
	return out
}

func (s *Store) AccountByIdentity(hash string) (AccountID, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := s.idents[hash]; i != nil {
		return s.canon(i.Account), true
	}
	return "", false
}

func (s *Store) Identities(acc AccountID) []Identity {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Identity
	for _, i := range s.idents {
		if s.sameAccount(i.Account, acc) {
			c := *i
			c.Account = s.canon(i.Account)
			out = append(out, c)
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Linked.Less(out[b].Linked) })
	return out
}

func (s *Store) Account(id AccountID) (Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a := s.accounts[id]; a != nil {
		return *a, true
	}
	return Account{}, false
}

// ---- writes (check and commit under one lock) ----

// SignIn finds or creates the account of an identity: the first identity
// derives the account ID, so both nodes agree without talking.
func (s *Store) SignIn(clusterKey []byte, hash, display, region string) (AccountID, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := s.idents[hash]; i != nil {
		return s.canon(i.Account), false, nil
	}
	acc := AccountIDFor(clusterKey, hash)
	created := s.accounts[acc] == nil
	if created {
		if _, err := s.commit(opAccountCreate, accountCreateBody{Account: acc, Region: region}); err != nil {
			return "", false, err
		}
	}
	if _, err := s.commit(opIdentityLink, identityLinkBody{Hash: hash, Account: acc, Display: display}); err != nil {
		return "", false, err
	}
	return s.canon(acc), created, nil
}

// LinkIdentity adds a second sign-in identity to an account.
func (s *Store) LinkIdentity(acc AccountID, hash, display string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := s.idents[hash]; i != nil {
		if s.sameAccount(i.Account, acc) {
			return nil
		}
		return ErrIdentityTaken
	}
	if s.accounts[acc] == nil {
		return ErrNotFound
	}
	_, err := s.commit(opIdentityLink, identityLinkBody{Hash: hash, Account: acc, Display: display})
	return err
}

// AddDevice registers key on acc. The same key again returns the same
// device; a key that was revoked on this account is refused for good.
func (s *Store) AddDevice(acc AccountID, kind DeviceKind, name string, key, hostKey []byte) (Device, bool, error) {
	return s.addDevice("", acc, kind, "", name, key, hostKey)
}

// AddDeviceOn is AddDevice for a client that says what it runs on (NewDevice.Platform).
func (s *Store) AddDeviceOn(acc AccountID, kind DeviceKind, platform, name string, key, hostKey []byte) (Device, bool, error) {
	return s.addDevice("", acc, kind, platform, name, key, hostKey)
}

// AddDeviceFor is AddDevice on behalf of an issuing device (enrollment,
// device-code approval): the issuer must still be a live device of acc at
// the moment of adding, under the same lock (codex-sol 评审 #3).
func (s *Store) AddDeviceFor(issuer DeviceID, acc AccountID, kind DeviceKind, name string, key, hostKey []byte) (Device, bool, error) {
	return s.addDevice(issuer, acc, kind, "", name, key, hostKey)
}

func (s *Store) addDevice(issuer DeviceID, acc AccountID, kind DeviceKind, platform, name string, key, hostKey []byte) (Device, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accounts[acc] == nil {
		return Device{}, false, ErrNotFound
	}
	if s.disabled(acc) {
		return Device{}, false, ErrAccountDisabled
	}
	if issuer != "" {
		if by := s.devices[issuer]; by == nil || !s.sameAccount(by.Account, acc) || by.Revoked != nil {
			return Device{}, false, ErrRevoked
		}
	}
	// The key may already be a device of a member merged in: that device it stays.
	for _, m := range s.members(acc) {
		id := DeviceIDFor(m, key)
		if _, dead := s.tombs[id]; dead {
			return Device{}, false, ErrKeyRevoked
		}
		if d := s.devices[id]; d != nil {
			if d.Revoked != nil {
				return Device{}, false, ErrKeyRevoked
			}
			if d.Kind != kind {
				return Device{}, false, fmt.Errorf("cloud: key already used by a %s device", d.Kind)
			}
			return s.shown(d), false, nil
		}
	}
	acc = s.canon(acc)
	id := DeviceIDFor(acc, key)
	if _, err := s.commit(opDeviceAdd, deviceAddBody{ID: id, Account: acc, Kind: kind, Platform: platform, Name: name, Key: key, HostKey: hostKey}); err != nil {
		return Device{}, false, err
	}
	return s.shown(s.devices[id]), true, nil
}

// RevokeDevice kicks a device of acc; revoking twice is fine.
func (s *Store) RevokeDevice(acc AccountID, id DeviceID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[id]
	if d == nil || !s.sameAccount(d.Account, acc) {
		return ErrNotFound
	}
	if d.Revoked != nil {
		return nil
	}
	_, err := s.commit(opDeviceRevoke, deviceIDBody{ID: id})
	return err
}

func (s *Store) RenameDevice(acc AccountID, id DeviceID, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[id]
	if d == nil || !s.sameAccount(d.Account, acc) {
		return ErrNotFound
	}
	if d.Name == name {
		return nil
	}
	_, err := s.commit(opDeviceRename, deviceIDBody{ID: id, Name: name})
	return err
}

// ---- change notification ----

// watcher collects the accounts that changed since it last drained.
type watcher struct {
	set map[AccountID]struct{}
	ch  chan struct{}
}

// Watch returns a signal channel and a drain function. The channel fires
// (coalesced) after any change; drain returns the accounts that changed.
// Local commits signal too, so the peer pusher and the relay share it.
func (s *Store) Watch() (<-chan struct{}, func() []AccountID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w := &watcher{set: map[AccountID]struct{}{}, ch: make(chan struct{}, 1)}
	s.watchers = append(s.watchers, w)
	return w.ch, func() []AccountID {
		s.mu.Lock()
		defer s.mu.Unlock()
		out := make([]AccountID, 0, len(w.set))
		for a := range w.set {
			out = append(out, a)
		}
		w.set = map[AccountID]struct{}{}
		return out
	}
}

// mark records that acc's roster changed, for every watcher.
func (s *Store) mark(acc AccountID) {
	for _, w := range s.watchers {
		w.set[acc] = struct{}{}
	}
}

// Changed returns a channel that is closed at the next change.
func (s *Store) Changed() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bcast
}

// MaxEpoch is the newest epoch this store holds ops from for node.
func (s *Store) MaxEpoch(node NodeID) uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if node == s.Node {
		return s.epoch
	}
	var e uint32
	for k := range s.seen {
		if k.Node == node && k.Epoch > e {
			e = k.Epoch
		}
	}
	return e
}

func (s *Store) notify() {
	close(s.bcast)
	s.bcast = make(chan struct{})
	for _, w := range s.watchers {
		select {
		case w.ch <- struct{}{}:
		default:
		}
	}
}
