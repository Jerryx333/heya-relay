package cloud

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// LastSeen remembers when each device last showed up on this node (a
// device-signed request, or a relay connection opened, still open or
// closed), for `heya-relay accounts`. Node-local and best effort:
// not in the op log, written to Path at most once a minute and at shutdown.
type LastSeen struct {
	Path string
	Live func() []DeviceID // devices connected right now; touched at each flush
	Now  func() time.Time

	wmu   sync.Mutex // one Flush at a time: they share the .tmp file, and the last one out must not return while another is still writing
	mu    sync.Mutex
	m     map[DeviceID]int64 // unix ms
	dirty bool
}

// LoadLastSeen starts from what path holds (missing or unreadable: empty).
func LoadLastSeen(path string) *LastSeen {
	l := &LastSeen{Path: path, m: map[DeviceID]int64{}}
	if b, err := os.ReadFile(path); err == nil && json.Unmarshal(b, &l.m) != nil || l.m == nil {
		l.m = map[DeviceID]int64{}
	}
	return l
}

func (l *LastSeen) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

// Touch marks id as seen now. Safe on a nil *LastSeen.
func (l *LastSeen) Touch(id DeviceID) {
	if l == nil || id == "" {
		return
	}
	t := l.now().UnixMilli()
	l.mu.Lock()
	if l.m[id] < t {
		l.m[id], l.dirty = t, true
	}
	l.mu.Unlock()
}

// Flush touches the live devices and writes the file if anything changed.
func (l *LastSeen) Flush() error {
	if l == nil {
		return nil
	}
	l.wmu.Lock()
	defer l.wmu.Unlock()
	if l.Live != nil {
		for _, id := range l.Live() {
			l.Touch(id)
		}
	}
	l.mu.Lock()
	if !l.dirty {
		l.mu.Unlock()
		return nil
	}
	b, err := json.Marshal(l.m)
	l.dirty = false
	l.mu.Unlock()
	if err == nil {
		err = writeFileAtomic(l.Path, b)
	}
	if err != nil {
		l.mu.Lock()
		l.dirty = true
		l.mu.Unlock()
	}
	return err
}

// Run flushes every interval until ctx ends; the caller flushes once more
// on the way out.
func (l *LastSeen) Run(ctx context.Context, every time.Duration, logf func(string, ...any)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := l.Flush(); err != nil && logf != nil {
				logf("lastseen: %v", err)
			}
		}
	}
}

func writeFileAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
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
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readLastSeen merges every lastseen*.json in dir (the local tool copies
// one per node next to ops.jsonl), newest wins.
func readLastSeen(dir string) map[DeviceID]time.Time {
	out := map[DeviceID]time.Time{}
	files, _ := filepath.Glob(filepath.Join(dir, "lastseen*.json"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var m map[DeviceID]int64
		if json.Unmarshal(b, &m) != nil {
			continue
		}
		for id, ms := range m {
			if t := time.UnixMilli(ms).UTC(); t.After(out[id]) {
				out[id] = t
			}
		}
	}
	return out
}
