package cloud

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestResendSends(t *testing.T) {
	var got map[string]any
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &got)
		w.Write([]byte(`{"id":"x"}`))
	}))
	defer srv.Close()
	m := &Resend{Key: "re_test", From: "Heya <no-reply@email.example>", URL: srv.URL}
	if err := m.Send(context.Background(), "a@example.com", "123456"); err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer re_test" || got["from"] != "Heya <no-reply@email.example>" || !strings.Contains(got["text"].(string), "123456") {
		t.Fatalf("request: %q %v", auth, got)
	}
	if to := got["to"].([]any); len(to) != 1 || to[0] != "a@example.com" {
		t.Fatalf("to: %v", got["to"])
	}
	if m.Send(context.Background(), "a@example.com\r\nBcc: b@x", "1") != ErrInvalid {
		t.Fatal("header injection not refused")
	}
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, `{"name":"rate_limit_exceeded"}`, 429) }))
	defer srv2.Close()
	m.URL = srv2.URL
	if err := m.Send(context.Background(), "a@example.com", "1"); err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("failure not reported: %v", err)
	}
}

// 合并码的信不是登录码那封：写明哪个 GitHub 在请求，不是本人就忽略、别把码告诉别人。
func TestMergeCodeLetter(t *testing.T) {
	var _ MergeCodeSender = (*SMTP)(nil)
	var _ MergeCodeSender = (*Resend)(nil)
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &got)
		w.Write([]byte(`{"id":"x"}`))
	}))
	defer srv.Close()
	m := &Resend{Key: "k", From: "Heya <no-reply@email.example>", URL: srv.URL}
	if err := m.SendMerge(context.Background(), "a@example.com", "654321", "octocat"); err != nil {
		t.Fatal(err)
	}
	text, subject := got["text"].(string), got["subject"].(string)
	for _, want := range []string{"GitHub 账号 octocat", "并入你的 Heya 账号", "654321", "不是你本人请忽略", "不要把验证码告诉任何人"} {
		if !strings.Contains(text, want) {
			t.Fatalf("merge letter lacks %q:\n%s", want, text)
		}
	}
	if !strings.Contains(subject, "合并") || strings.Contains(subject, "登录") {
		t.Fatalf("subject %q", subject)
	}
	if s, text := letter("123456", ""); !strings.Contains(s, "登录") || strings.Contains(text, "GitHub") {
		t.Fatalf("sign-in letter changed: %q %q", s, text)
	}
}
