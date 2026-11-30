package cloud

import (
	"context"
	"encoding/json"
	"os"
	"time"
)

// HerePath persists when each account last had a circle page open. Like
// LastSeen, it is written locally at most once a minute and at shutdown,
// on a best-effort basis.

// circleHereFile is the on-disk shape. Older versions used a flat
// here map ({"acc":{"app":ms}}); that shape is still read as Here so an
// upgrade keeps everyone's last-seen time.
type circleHereFile struct {
	Here  map[AccountID]map[string]int64 `json:"here"`
	Away  map[AccountID]map[string]int64 `json:"away"`
	Input map[AccountID]map[string]int64 `json:"input"`
}

// LoadHere starts from what path holds (missing or unreadable: nothing) and
// keeps writing there. Call it once, before serving.
func (c *Circle) LoadHere(path string) {
	hereM, awayM, inputM := map[AccountID]map[string]int64{}, map[AccountID]map[string]int64{}, map[AccountID]map[string]int64{}
	if b, err := os.ReadFile(path); err == nil {
		// A file we wrote has "here" at the top; an older one has account keys.
		var probe map[string]json.RawMessage
		if json.Unmarshal(b, &probe) == nil {
			if _, ok := probe["here"]; ok {
				var f circleHereFile
				if json.Unmarshal(b, &f) == nil {
					if f.Here != nil {
						hereM = f.Here
					}
					if f.Away != nil {
						awayM = f.Away
					}
					if f.Input != nil {
						inputM = f.Input
					}
				}
			} else if json.Unmarshal(b, &hereM) != nil {
				hereM = map[AccountID]map[string]int64{}
			}
		}
	}
	c.Store.mu.Lock()
	defer c.Store.mu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.herePath = path
	load := func(dst, src map[AccountID]map[string]int64) {
		for acc, apps := range src {
			if !c.seenable(acc) {
				continue // hidden or disabled after the last write (a crash before it)
			}
			for app, t := range apps {
				if !circleApp.MatchString(app) || t <= 0 {
					continue
				}
				if dst[acc] == nil {
					dst[acc] = map[string]int64{}
				}
				if t > dst[acc][app] {
					dst[acc][app] = t
				}
			}
		}
	}
	load(c.here, hereM)
	load(c.away, awayM)
	load(c.input, inputM)
}

// seenable is an account whose time may be kept: there, not disabled, not
// hidden. Holds Store.mu.
func (c *Circle) seenable(acc AccountID) bool {
	return c.Store.accounts[acc] != nil && !c.Store.disabled(acc) && !c.Store.circleProfile(acc).Hidden
}

// FlushHere writes the times if anything changed since the last write.
func (c *Circle) FlushHere() error {
	c.hereWrite.Lock()
	defer c.hereWrite.Unlock()
	c.Store.mu.Lock()
	c.mu.Lock()
	if c.herePath == "" || !c.hereDirty {
		c.mu.Unlock()
		c.Store.mu.Unlock()
		return nil
	}
	path := c.herePath
	// Disabling has no clear of its own, so leave such accounts out here.
	keep := func(m map[AccountID]map[string]int64) map[AccountID]map[string]int64 {
		out := map[AccountID]map[string]int64{}
		for acc, apps := range m {
			if c.seenable(acc) {
				out[acc] = apps
			}
		}
		return out
	}
	b, err := json.Marshal(circleHereFile{Here: keep(c.here), Away: keep(c.away), Input: keep(c.input)})
	c.hereDirty = false
	c.mu.Unlock()
	c.Store.mu.Unlock()
	if err == nil {
		err = writeFileAtomic(path, b)
	}
	if err != nil {
		c.mu.Lock()
		c.hereDirty = true
		c.mu.Unlock()
	}
	return err
}

// RunHere flushes every interval until ctx ends; the caller flushes once
// more on the way out.
func (c *Circle) RunHere(ctx context.Context, every time.Duration, logf func(string, ...any)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := c.FlushHere(); err != nil && logf != nil {
				logf("circle here: %v", err)
			}
		}
	}
}
