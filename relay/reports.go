package relay

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// What a report may hold. A crash report carries at most three crash logs of
// 384 KiB and 64 KiB of the App's log, which JSON grows by a quarter at most.
const (
	MaxReport        = 2 << 20 // maximum request body size
	maxReportFiles   = 6
	maxReportFile    = 512 << 10
	maxReportLog     = 256 << 10
	maxReportMessage = 32 << 10
	maxReportLine    = 200 // app, os and model
	reportReadWithin = time.Minute
)

// What Reports takes before it refuses, unless set.
const (
	defaultReportsPerIP    = 10 // requests an hour, kept or not
	defaultReportsPerDay   = 300
	defaultReportsMaxBytes = 200 << 20
	reportsAtOnce          = 4
)

var reportFileName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,120}$`)

// Report is a crash report or feedback from Heya. It includes the app, system,
// message or crash files, and the end of the log. The sender may identify
// themselves in the report text.
type Report struct {
	Kind    string       `json:"kind"` // crash or feedback
	App     string       `json:"app"`
	OS      string       `json:"os"`
	Model   string       `json:"model"`
	Message string       `json:"message,omitempty"`
	Files   []ReportFile `json:"files,omitempty"`
	Log     string       `json:"log,omitempty"`
}

// ReportFile is a crash log, by the name Heya kept it under.
type ReportFile struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

// Reports keeps the reports POSTed to /v1/reports in Dir, one JSON file each,
// named for when it came, its kind and a random tag. They are anonymous:
// neither the file nor the application log line records the source address.
// The address only counts against PerIP, in memory, for the hour.
type Reports struct {
	Dir      string
	Log      *log.Logger
	PerIP    int   // requests an address may make in an hour, kept or not
	PerDay   int   // reports kept in a UTC day
	MaxBytes int64 // what Dir may hold
	Now      func() time.Time

	once    sync.Once
	slots   chan struct{}
	mu      sync.Mutex
	byIP    map[string][]time.Time
	day     string
	today   int
	bytes   int64
	counted bool
}

func (rs *Reports) now() time.Time {
	if rs.Now != nil {
		return rs.Now()
	}
	return time.Now()
}

func (rs *Reports) logf(format string, args ...any) {
	if rs.Log != nil {
		rs.Log.Printf(format, args...)
	}
}

func refuseReport(w http.ResponseWriter, code int, why string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	io.WriteString(w, why+"\n")
}

func (rs *Reports) serve(w http.ResponseWriter, r *http.Request) {
	rs.once.Do(func() { rs.slots = make(chan struct{}, reportsAtOnce) })
	select {
	case rs.slots <- struct{}{}:
		defer func() { <-rs.slots }()
	default:
		refuseReport(w, http.StatusServiceUnavailable, "busy")
		return
	}
	if !rs.take(remoteIP(r)) {
		refuseReport(w, http.StatusTooManyRequests, "too many reports")
		return
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(reportReadWithin))
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxReport))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			refuseReport(w, http.StatusRequestEntityTooLarge, "too large")
			return
		}
		refuseReport(w, http.StatusBadRequest, "unreadable")
		return
	}
	report, why := decodeReport(body)
	if why != "" {
		refuseReport(w, http.StatusBadRequest, why)
		return
	}
	if why := report.problem(); why != "" {
		refuseReport(w, http.StatusBadRequest, why)
		return
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		refuseReport(w, http.StatusBadRequest, "not a report")
		return
	}
	data = append(data, '\n')
	id, code, why := rs.keep(report.Kind, data)
	if code != http.StatusOK {
		refuseReport(w, code, why)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"id": id})
}

// decodeReport reads exactly one JSON object; what Report does not name is
// left out. Files is read one by one and refused past maxReportFiles, so a
// body of a million {} makes no million of them.
func decodeReport(body []byte) (Report, string) {
	var head struct {
		Report
		Files json.RawMessage `json:"files"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&head); err != nil {
		return Report{}, "not a report"
	}
	if _, err := dec.Token(); err != io.EOF {
		return Report{}, "not a report"
	}
	report := head.Report
	report.Files = nil
	if len(head.Files) == 0 || string(head.Files) == "null" {
		return report, ""
	}
	files := json.NewDecoder(bytes.NewReader(head.Files))
	if t, err := files.Token(); err != nil || t != json.Delim('[') {
		return Report{}, "not a report"
	}
	for files.More() {
		if len(report.Files) == maxReportFiles {
			return Report{}, "too many files"
		}
		var f ReportFile
		if err := files.Decode(&f); err != nil {
			return Report{}, "not a report"
		}
		report.Files = append(report.Files, f)
	}
	return report, ""
}

// problem says what makes the report one Reports does not keep, "" if
// nothing.
func (r *Report) problem() string {
	switch r.Kind {
	case "crash":
		if len(r.Files) == 0 {
			return "a crash report needs its crash logs"
		}
	case "feedback":
		if strings.TrimSpace(r.Message) == "" {
			return "feedback needs its words"
		}
	default:
		return "kind is crash or feedback"
	}
	for _, line := range []string{r.App, r.OS, r.Model} {
		if len(line) > maxReportLine || strings.ContainsAny(line, "\r\n") || !utf8.ValidString(line) {
			return "app, os and model are a short line each"
		}
	}
	if strings.TrimSpace(r.App) == "" {
		return "app names the Heya that sent it"
	}
	if len(r.Message) > maxReportMessage || len(r.Log) > maxReportLog {
		return "too long"
	}
	if len(r.Files) > maxReportFiles {
		return "too many files"
	}
	seen := map[string]bool{}
	for _, f := range r.Files {
		if !reportFileName.MatchString(f.Name) || strings.Trim(f.Name, ".") == "" || seen[f.Name] {
			return "bad file name"
		}
		seen[f.Name] = true
		if len(f.Text) > maxReportFile {
			return "too long"
		}
	}
	return ""
}

// take counts a request from ip against its hour, before its body is
// read, and says whether it may go on; what is older than the hour is
// forgotten.
func (rs *Reports) take(ip string) bool {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.byIP == nil {
		rs.byIP = map[string][]time.Time{}
	}
	cut := rs.now().Add(-time.Hour)
	for addr, times := range rs.byIP {
		kept := times[:0]
		for _, t := range times {
			if t.After(cut) {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 {
			delete(rs.byIP, addr)
		} else {
			rs.byIP[addr] = kept
		}
	}
	limit := rs.PerIP
	if limit <= 0 {
		limit = defaultReportsPerIP
	}
	if len(rs.byIP[ip]) >= limit {
		return false
	}
	rs.byIP[ip] = append(rs.byIP[ip], rs.now())
	return true
}

// keep writes the report under a new name when the day's count and Dir's
// size allow, and counts it. The day's count starts from the reports named
// for the day, so a restart does not reset it; the size is counted again
// before it refuses, as reports looked at are deleted.
func (rs *Reports) keep(kind string, data []byte) (id string, code int, why string) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	now := rs.now().UTC()
	if day := now.Format("2006-01-02"); day != rs.day {
		rs.day, rs.today = day, dayCount(rs.Dir, now.Format("20060102")+"-")
	}
	perDay := rs.PerDay
	if perDay <= 0 {
		perDay = defaultReportsPerDay
	}
	if rs.today >= perDay {
		return "", http.StatusTooManyRequests, "too many reports today"
	}
	if err := os.MkdirAll(rs.Dir, 0o700); err != nil {
		rs.logf("reports: %v", err)
		return "", http.StatusServiceUnavailable, "cannot keep reports"
	}
	if !rs.counted {
		rs.bytes, rs.counted = dirBytes(rs.Dir), true
	}
	maxBytes := rs.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultReportsMaxBytes
	}
	if rs.bytes+int64(len(data)) > maxBytes {
		rs.bytes = dirBytes(rs.Dir)
	}
	if rs.bytes+int64(len(data)) > maxBytes {
		rs.logf("reports: full, %d bytes kept", rs.bytes)
		return "", http.StatusServiceUnavailable, "full"
	}
	tag := make([]byte, 4)
	rand.Read(tag)
	id = fmt.Sprintf("%s-%s-%s", now.Format("20060102-150405"), kind, hex.EncodeToString(tag))
	if err := writeNew(filepath.Join(rs.Dir, id+".json"), data); err != nil {
		rs.logf("reports: %v", err)
		return "", http.StatusServiceUnavailable, "cannot keep reports"
	}
	rs.today++
	rs.bytes += int64(len(data))
	rs.logf("report %s %d bytes", id, len(data))
	return id, http.StatusOK, ""
}

// writeNew writes data to path, 0640, whole or not at all. The group may read
// it so the owner's fetch can, without sudo, where the directory is set up for
// that. The group is the
// directory's, and where nobody set that up it is heya-relay's own.
func writeNew(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".report-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// dayCount is how many reports in dir are named for the day prefix names.
func dayCount(dir, prefix string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), prefix) && strings.HasSuffix(e.Name(), ".json") {
			n++
		}
	}
	return n
}

// dirBytes is what the files in dir hold.
func dirBytes(dir string) int64 {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	var n int64
	for _, e := range entries {
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() {
			n += info.Size()
		}
	}
	return n
}
