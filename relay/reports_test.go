package relay_test

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"heya-relay/relay"
)

func reportServer(t *testing.T, rs *relay.Reports) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer((&relay.Server{Accounts: &relay.Accounts{Path: filepath.Join(t.TempDir(), "accounts.json")}, Reports: rs}).Handler())
	t.Cleanup(srv.Close)
	return srv
}

func post(t *testing.T, srv *httptest.Server, ip string, body []byte) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", srv.URL+"/v1/reports", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if ip != "" {
		req.Header.Set("X-Real-IP", ip) // as a reverse proxy sets it; the test server is on loopback
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b bytes.Buffer
	b.ReadFrom(resp.Body)
	return resp.StatusCode, b.String()
}

func crashReport() relay.Report {
	return relay.Report{Kind: "crash", App: "Heya 0.3.0 (abc1234) darwin/arm64 go1.27.3", OS: "macOS 26.4 (25E246)", Model: "Mac16,8",
		Files: []relay.ReportFile{{Name: "20261106-101010-crash.log", Text: "panic: boom\n\ngoroutine 1 [running]:\n"}}, Log: "time=… level=INFO msg=start\n"}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func kept(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// TestAReportIsKeptWithoutWhoSentIt: a crash report and feedback are each a
// file of the owner's alone, as sent less what Report does not name, and
// nothing in them or in the log says where they came from.
func TestAReportIsKeptWithoutWhoSentIt(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "reports")
	var logs bytes.Buffer
	srv := reportServer(t, &relay.Reports{Dir: dir, Log: log.New(&logs, "", 0)})
	body := mustJSON(t, crashReport())
	body = append(body[:len(body)-1], []byte(`,"computer":"Jane's MacBook"}`)...)
	code, answer := post(t, srv, "203.0.113.7", body)
	if code != http.StatusOK || !strings.Contains(answer, `"id"`) {
		t.Fatalf("crash report: %d %s", code, answer)
	}
	feedback := relay.Report{Kind: "feedback", App: "Heya 0.3.0 (abc1234) darwin/arm64 go1.27.3", Message: "配对页一直转圈。微信 jane"}
	if code, answer := post(t, srv, "203.0.113.7", mustJSON(t, feedback)); code != http.StatusOK {
		t.Fatalf("feedback: %d %s", code, answer)
	}
	names := kept(t, dir)
	if len(names) != 2 {
		t.Fatalf("kept %q", names)
	}
	pattern := regexp.MustCompile(`^\d{8}-\d{6}-(crash|feedback)-[0-9a-f]{8}\.json$`)
	for _, name := range names {
		if !pattern.MatchString(name) {
			t.Fatalf("named %q", name)
		}
		info, _ := os.Stat(filepath.Join(dir, name))
		if info.Mode().Perm() != 0o640 {
			t.Fatalf("%s is %v", name, info.Mode().Perm())
		}
		data, _ := os.ReadFile(filepath.Join(dir, name))
		if bytes.Contains(data, []byte("203.0.113")) || bytes.Contains(data, []byte("Jane's MacBook")) {
			t.Fatalf("%s holds where it came from: %s", name, data)
		}
		var got relay.Report
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatal(err)
		}
		want := crashReport()
		if strings.Contains(name, "feedback") {
			want = feedback
		}
		if !jsonEqual(got, want) {
			t.Fatalf("%s holds %+v", name, got)
		}
	}
	if info, _ := os.Stat(dir); info.Mode().Perm() != 0o700 {
		t.Fatalf("the directory is %v", info.Mode().Perm())
	}
	if strings.Contains(logs.String(), "203.0.113") {
		t.Fatalf("the log names the address: %s", logs.String())
	}
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

// TestWhatIsNotAReportIsRefused: each is a 400 or a 413, and nothing is
// kept.
func TestWhatIsNotAReportIsRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "reports")
	srv := reportServer(t, &relay.Reports{Dir: dir, PerIP: 100})
	with := func(change func(r *relay.Report)) []byte {
		r := crashReport()
		change(&r)
		return mustJSON(t, r)
	}
	many := make([]relay.ReportFile, 7)
	for i := range many {
		many[i] = relay.ReportFile{Name: "f" + string(rune('a'+i)), Text: "x"}
	}
	for name, c := range map[string]struct {
		body []byte
		code int
	}{
		"not json":                 {[]byte("panic: boom"), 400},
		"two values":               {append(mustJSON(t, crashReport()), []byte(" {}")...), 400},
		"no kind":                  {with(func(r *relay.Report) { r.Kind = "" }), 400},
		"another kind":             {with(func(r *relay.Report) { r.Kind = "usage" }), 400},
		"no app":                   {with(func(r *relay.Report) { r.App = " " }), 400},
		"app of two lines":         {with(func(r *relay.Report) { r.App = "Heya\nfake: line" }), 400},
		"a long model":             {with(func(r *relay.Report) { r.Model = strings.Repeat("M", 201) }), 400},
		"a crash without logs":     {with(func(r *relay.Report) { r.Files = nil }), 400},
		"feedback without words":   {with(func(r *relay.Report) { r.Kind, r.Message = "feedback", "  \n" }), 400},
		"too many files":           {with(func(r *relay.Report) { r.Files = many }), 400},
		"a path for a name":        {with(func(r *relay.Report) { r.Files[0].Name = "../../.ssh/authorized_keys" }), 400},
		"dots for a name":          {with(func(r *relay.Report) { r.Files[0].Name = ".." }), 400},
		"one name twice":           {with(func(r *relay.Report) { r.Files = append(r.Files, r.Files[0]) }), 400},
		"a long file":              {with(func(r *relay.Report) { r.Files[0].Text = strings.Repeat("x", 512<<10+1) }), 400},
		"a long log":               {with(func(r *relay.Report) { r.Log = strings.Repeat("x", 256<<10+1) }), 400},
		"a long message":           {with(func(r *relay.Report) { r.Message = strings.Repeat("x", 32<<10+1) }), 400},
		"more than the body takes": {with(func(r *relay.Report) { r.Files[0].Text = strings.Repeat("x", 2<<20) }), 413},
	} {
		if code, answer := post(t, srv, "203.0.113.7", c.body); code != c.code {
			t.Errorf("%s: %d %s, want %d", name, code, answer, c.code)
		}
	}
	if names := kept(t, dir); len(names) != 0 {
		t.Fatalf("kept %q", names)
	}
	resp, err := http.Get(srv.URL + "/v1/reports")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %d", resp.StatusCode)
	}
}

// TestReportsAreLimited: an address makes PerIP requests an hour, kept or
// not, all of them keep PerDay a UTC day, counted from the names kept after
// a restart too, and Dir holds MaxBytes, counted again once reports are
// deleted; the hour and the day pass.
func TestReportsAreLimited(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "reports")
	now := time.Date(2026, 11, 6, 10, 0, 0, 0, time.UTC)
	rs := &relay.Reports{Dir: dir, PerIP: 2, PerDay: 3, Now: func() time.Time { return now }}
	srv := reportServer(t, rs)
	body := mustJSON(t, crashReport())
	for i, want := range []int{200, 200, 429} {
		if code, _ := post(t, srv, "203.0.113.7", body); code != want {
			t.Fatalf("report %d from one address: %d, want %d", i+1, code, want)
		}
	}
	if code, _ := post(t, srv, "198.51.100.9", body); code != 200 {
		t.Fatalf("another address: %d", code)
	}
	if code, _ := post(t, srv, "192.0.2.1", body); code != 429 {
		t.Fatalf("over the day: %d", code)
	}
	now = now.Add(14 * time.Hour) // the next UTC day, and the hour past
	if code, _ := post(t, srv, "203.0.113.7", body); code != 200 {
		t.Fatalf("the next day: %d", code)
	}
	if n := len(kept(t, dir)); n != 4 {
		t.Fatalf("kept %d", n)
	}

	// What is refused counts against the address as well.
	srv = reportServer(t, &relay.Reports{Dir: t.TempDir(), PerIP: 2})
	if code, _ := post(t, srv, "203.0.113.8", []byte("not json")); code != 400 {
		t.Fatalf("not json: %d", code)
	}
	for i, want := range []int{200, 429} {
		if code, _ := post(t, srv, "203.0.113.8", body); code != want {
			t.Fatalf("after a refusal, report %d: %d, want %d", i+1, code, want)
		}
	}

	// A restart keeps the day's count.
	again := reportServer(t, &relay.Reports{Dir: dir, PerDay: 1, Now: func() time.Time { return now }})
	if code, _ := post(t, again, "192.0.2.2", body); code != 429 {
		t.Fatalf("after a restart the day starts again: %d", code)
	}

	full := filepath.Join(t.TempDir(), "reports")
	os.MkdirAll(full, 0o700)
	os.WriteFile(filepath.Join(full, "old.json"), bytes.Repeat([]byte("x"), 900), 0o600)
	srv = reportServer(t, &relay.Reports{Dir: full, MaxBytes: 1000})
	if code, answer := post(t, srv, "203.0.113.7", body); code != http.StatusServiceUnavailable {
		t.Fatalf("a full directory: %d %s", code, answer)
	}
	os.Remove(filepath.Join(full, "old.json"))
	if code, answer := post(t, srv, "203.0.113.7", body); code != http.StatusOK {
		t.Fatalf("emptied: %d %s", code, answer)
	}
}

// TestManyFilesAreRefusedAsTheyAreRead: a body of very many files is refused
// at the seventh, whatever they are.
func TestManyFilesAreRefusedAsTheyAreRead(t *testing.T) {
	srv := reportServer(t, &relay.Reports{Dir: t.TempDir()})
	var b bytes.Buffer
	b.WriteString(`{"kind":"crash","app":"Heya","files":[`)
	for i := 0; b.Len() < 2<<20-100; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString("{}")
	}
	b.WriteString(`]}`)
	if code, answer := post(t, srv, "203.0.113.7", b.Bytes()); code != 400 || !strings.Contains(answer, "too many files") {
		t.Fatalf("%d %s", code, answer)
	}
	for _, body := range []string{`{"kind":"crash","app":"Heya","files":{}}`, `{"kind":"crash","app":"Heya","files":[1]}`, `{"kind":"crash","app":"Heya","files":"x"}`} {
		if code, _ := post(t, srv, "203.0.113.9", []byte(body)); code != 400 {
			t.Fatalf("%s: %d", body, code)
		}
	}
}

// TestNoReportsWithoutADirectory: a relay not given HEYA_RELAY_REPORTS takes
// none.
func TestNoReportsWithoutADirectory(t *testing.T) {
	srv := reportServer(t, nil)
	if code, _ := post(t, srv, "", mustJSON(t, crashReport())); code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
		t.Fatalf("reports taken: %d", code)
	}
}
