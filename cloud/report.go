package cloud

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Report is a read-only view of every account in a node's data directory,
// for the operator (`heya-relay accounts`). It reads ops.jsonl without the
// lock, never writes, and folds the same way Open does, so it can run next to
// the live server. Identities are already masked in the log; keys are left out.
type Report struct {
	Ops      int             `json:"ops"`
	Accounts []AccountReport `json:"accounts"`
}

type AccountReport struct {
	ID         AccountID      `json:"id"`
	Region     string         `json:"region"`
	Created    time.Time      `json:"created"`
	Identities []string       `json:"identities"`
	Devices    []DeviceReport `json:"devices"`
	// Merged: the other accounts merged into this one; their identities and
	// devices are listed here, and they are not listed on their own.
	Merged []AccountID `json:"merged,omitempty"`
}

type DeviceReport struct {
	ID       DeviceID   `json:"id"`
	Kind     DeviceKind `json:"kind"`
	Platform string     `json:"platform,omitempty"`
	Name     string     `json:"name"`
	Added    time.Time  `json:"added"`
	Revoked  *time.Time `json:"revoked,omitempty"`
	LastSeen *time.Time `json:"lastSeen,omitempty"` // this node, or the newest of the nodes copied in
}

func hlcTime(h HLC) time.Time { return time.UnixMilli(h.Wall).UTC() }

// ReadReport folds dir/ops.jsonl. A torn last line is ignored, as Open would
// cut it off; a missing log is an error (wrong directory, most likely).
func ReadReport(dir string) (*Report, error) {
	f, err := os.Open(filepath.Join(dir, "ops.jsonl"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s := &Store{seen: map[origin]uint64{}, accounts: map[AccountID]*Account{}, idents: map[string]*Identity{},
		devices: map[DeviceID]*Device{}, tombs: map[DeviceID]HLC{}, byAcct: map[AccountID]map[DeviceID]struct{}{},
		names: map[DeviceID]nameReg{}}
	r := bufio.NewReaderSize(f, 1<<16)
	ops := 0
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			break
		}
		var op Op
		if json.Unmarshal(bytes.TrimSpace(line), &op) != nil {
			break
		}
		k := origin{op.Node, op.Epoch}
		if op.Seq <= s.seen[k] {
			continue
		}
		s.seen[k] = op.Seq
		s.apply(op)
		ops++
	}
	seen := readLastSeen(dir)
	rep := &Report{Ops: ops, Accounts: []AccountReport{}}
	for _, a := range s.accounts {
		if s.canon(a.ID) != a.ID {
			continue
		}
		ar := AccountReport{ID: a.ID, Region: a.Region, Created: hlcTime(a.Created), Identities: []string{}, Devices: []DeviceReport{}}
		for _, m := range s.members(a.ID) {
			if m != a.ID {
				ar.Merged = append(ar.Merged, m)
			}
		}
		for _, i := range s.Identities(a.ID) {
			ar.Identities = append(ar.Identities, i.Display)
		}
		for _, d := range s.Devices(a.ID) {
			dr := DeviceReport{ID: d.ID, Kind: d.Kind, Platform: d.Platform, Name: d.Name, Added: hlcTime(d.Added)}
			if d.Revoked != nil {
				t := hlcTime(*d.Revoked)
				dr.Revoked = &t
			}
			if t, ok := seen[d.ID]; ok {
				dr.LastSeen = &t
			}
			ar.Devices = append(ar.Devices, dr)
		}
		rep.Accounts = append(rep.Accounts, ar)
	}
	sort.Slice(rep.Accounts, func(i, j int) bool { return rep.Accounts[i].Created.Before(rep.Accounts[j].Created) })
	return rep, nil
}
