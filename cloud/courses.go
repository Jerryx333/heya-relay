package cloud

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

// Courses keeps a node-local rolling hour quota and a private daily audit log.
// os.Root also rejects symlinks that escape the configured course tree.
type Courses struct {
	Dir    string
	LogDir string
	mu     sync.Mutex
	hits   map[AccountID][]time.Time
}

var coursePath = regexp.MustCompile(`^[a-z][a-z0-9-]{1,39}/[a-z][a-z0-9-]{1,39}\.json$`)

func (c *Courses) take(account AccountID, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hits == nil {
		c.hits = map[AccountID][]time.Time{}
	}
	for id, hits := range c.hits {
		hits = prune(hits, now.Add(-time.Hour))
		if len(hits) == 0 {
			delete(c.hits, id)
		} else {
			c.hits[id] = hits
		}
	}
	if len(c.hits[account]) >= 300 {
		return false
	}
	c.hits[account] = append(c.hits[account], now)
	return true
}

// ErrCoursesUnavailable is this node's own trouble (no course directory, a broken
// index or file, a download log it cannot write): 503, so Heya tries the other node.
var ErrCoursesUnavailable = errors.New("courses-unavailable")

func (api *API) course(w http.ResponseWriter, r *http.Request, by Device, _ []byte) {
	c := api.Courses
	if c == nil || c.Dir == "" {
		api.fail(w, ErrCoursesUnavailable)
		return
	}
	name := r.PathValue("course") + "/" + r.PathValue("file")
	if r.URL.Path == "/v1/courses/index.json" {
		name = "index.json"
	}
	// Reject encoded paths too, including encoded separators and double encoding.
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || (name != "index.json" && !coursePath.MatchString(name)) {
		api.fail(w, ErrInvalid)
		return
	}
	if !c.take(by.Account, time.Now()) {
		api.fail(w, ErrRateLimited)
		return
	}
	root, err := os.OpenRoot(c.Dir)
	if err != nil {
		api.fail(w, ErrCoursesUnavailable)
		return
	}
	defer root.Close()
	index, err := root.ReadFile("index.json")
	if err != nil || !json.Valid(index) {
		api.fail(w, ErrCoursesUnavailable)
		return
	}
	raw := index
	if name != "index.json" {
		var manifest struct {
			Version int `json:"version"`
			Courses []struct {
				ID    string `json:"id"`
				Files []struct {
					Name string `json:"name"`
				} `json:"files"`
			} `json:"courses"`
		}
		if json.Unmarshal(index, &manifest) != nil || manifest.Version != 1 {
			api.fail(w, ErrCoursesUnavailable)
			return
		}
		allowed := false
		for _, course := range manifest.Courses {
			for _, f := range course.Files {
				if f.Name == name && course.ID == r.PathValue("course") {
					allowed = true
				}
			}
		}
		if !allowed {
			api.fail(w, ErrNotFound)
			return
		}
		raw, err = root.ReadFile(name)
		if err != nil || !json.Valid(raw) {
			api.fail(w, ErrCoursesUnavailable)
			return
		}
	}
	now := time.Now().UTC()
	c.mu.Lock()
	err = os.MkdirAll(c.LogDir, 0700)
	if err == nil {
		var f *os.File
		f, err = os.OpenFile(filepath.Join(c.LogDir, now.Format("2006-01-02")+".jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err == nil {
			err = json.NewEncoder(f).Encode(struct {
				Time    string    `json:"time"`
				Account AccountID `json:"account"`
				File    string    `json:"file"`
			}{now.Format(time.RFC3339Nano), by.Account, name})
			closeErr := f.Close()
			if err == nil {
				err = closeErr
			}
		}
	}
	c.mu.Unlock()
	if err != nil {
		api.logf("courses: download log: %v", err)
		api.fail(w, ErrCoursesUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(200)
	w.Write(raw)
}
