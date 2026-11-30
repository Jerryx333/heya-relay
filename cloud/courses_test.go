package cloud

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCoursesSigned(t *testing.T) {
	store := openStore(t, "cn")
	p := newDevice(t, "private-device-name")
	acc, _, err := store.SignIn(testCluster, IdentityHash(testCluster, "email", "private@example.invalid"), "private@example.invalid", "cn")
	if err != nil {
		t.Fatal(err)
	}
	dev, _, err := store.AddDevice(acc, KindClient, p.name, p.pub, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.id = dev.ID
	dir, logs := t.TempDir(), t.TempDir()
	os.Mkdir(filepath.Join(dir, "ab"), 0700)
	index := `{"version":1,"courses":[{"id":"ab","files":[{"name":"ab/cd.json"}]}]}`
	os.WriteFile(filepath.Join(dir, "index.json"), []byte(index), 0600)
	os.WriteFile(filepath.Join(dir, "ab/cd.json"), []byte(`{"private":"lesson-content"}`), 0600)
	c := &Courses{Dir: dir, LogDir: logs}
	api := &API{Auth: &Auth{Store: store, Node: "cn", ClusterKey: testCluster}, Courses: c}
	mux := http.NewServeMux()
	api.Register(mux)
	run := func(path string, signed bool, bad bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		if signed {
			ts, nonce := strconv.FormatInt(time.Now().UnixMilli(), 10), randToken(18)
			sig := p.sign(SignedString("cn", "GET", path, ts, nonce, nil))
			if bad {
				sig = []byte("wrong")
			}
			r.Header.Set("X-Heya-Device", string(p.id))
			r.Header.Set("X-Heya-Timestamp", ts)
			r.Header.Set("X-Heya-Nonce", nonce)
			r.Header.Set("X-Heya-Signature", base64.StdEncoding.EncodeToString(sig))
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	for _, path := range []string{"/v1/courses/index.json", "/v1/courses/ab/cd.json"} {
		for _, bad := range []bool{false, true} {
			w := run(path, bad, bad)
			if w.Code != 401 || strings.Contains(w.Body.String(), "cd.json") || strings.Contains(w.Body.String(), "lesson-content") {
				t.Fatalf("unauth %d %s", w.Code, w.Body.String())
			}
		}
		if w := run(path, true, false); w.Code != 200 {
			t.Fatalf("download %d %s", w.Code, w.Body.String())
		}
	}
	files, _ := os.ReadDir(logs)
	if len(files) != 1 {
		t.Fatal(files)
	}
	raw, _ := os.ReadFile(filepath.Join(logs, files[0].Name()))
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatal(string(raw))
	}
	for _, line := range lines {
		var row map[string]string
		if json.Unmarshal([]byte(line), &row) != nil || len(row) != 3 || row["account"] != string(acc) {
			t.Fatal(line)
		}
		if _, err := time.Parse(time.RFC3339Nano, row["time"]); err != nil || !strings.HasSuffix(row["time"], "Z") {
			t.Fatal(line)
		}
		if row["file"] != "index.json" && row["file"] != "ab/cd.json" {
			t.Fatal(line)
		}
	}
	for _, path := range []string{"/v1/courses/ab/../index.json", "/v1/courses/%2e%2e/index.json", "/v1/courses/ab/%2e%2e.json", "/v1/courses/ab%2fcd/cd.json", "/v1/courses/ab/%252e%252e.json", "/v1/courses/ab/no.json"} {
		w := run(path, true, false)
		if w.Code == 200 || strings.Contains(w.Body.String(), "lesson-content") {
			t.Fatal(path, w.Code)
		}
	}
	// Root confinement, even if an allowed manifest entry points to a symlink.
	outside := filepath.Join(t.TempDir(), "outside.json")
	os.WriteFile(outside, []byte(`{"secret":true}`), 0600)
	os.Symlink(outside, filepath.Join(dir, "ab/cd.json.link"))
	os.Rename(filepath.Join(dir, "ab/cd.json.link"), filepath.Join(dir, "ab/cd.json"))
	if w := run("/v1/courses/ab/cd.json", true, false); w.Code == 200 {
		t.Fatal("symlink escaped")
	}
	c.Dir = ""
	if w := run("/v1/courses/index.json", true, false); w.Code != 503 {
		t.Fatal(w.Code)
	}
	c.Dir = dir
	// A node that cannot write its download log says 503 so Heya tries the other one.
	logDir := c.LogDir
	blocked := filepath.Join(t.TempDir(), "not-a-dir")
	os.WriteFile(blocked, nil, 0600)
	c.LogDir = blocked
	if w := run("/v1/courses/index.json", true, false); w.Code != 503 || strings.Contains(w.Body.String(), "lesson-content") {
		t.Fatal(w.Code, w.Body.String())
	}
	c.LogDir = logDir
	c.mu.Lock()
	c.hits[acc] = make([]time.Time, 300)
	for i := range c.hits[acc] {
		c.hits[acc][i] = time.Now()
	}
	c.mu.Unlock()
	if w := run("/v1/courses/index.json", true, false); w.Code != 429 {
		t.Fatal(w.Code)
	}
	c.mu.Lock()
	c.hits = nil
	c.mu.Unlock()
	if err := store.RevokeDevice(acc, p.id); err != nil {
		t.Fatal(err)
	}
	if w := run("/v1/courses/ab/cd.json", true, false); w.Code != 403 || strings.Contains(w.Body.String(), "cd.json") {
		t.Fatal(w.Code, w.Body.String())
	}
	p2 := newDevice(t, "second")
	d2, _, err := store.AddDevice(acc, KindClient, p2.name, p2.pub, nil)
	if err != nil {
		t.Fatal(err)
	}
	p = p2
	p.id = d2.ID
	if err := store.SetDisabled(acc, true); err != nil {
		t.Fatal(err)
	}
	if w := run("/v1/courses/index.json", true, false); w.Code != 403 || strings.Contains(w.Body.String(), "courses") {
		t.Fatal(w.Code, w.Body.String())
	}
}
