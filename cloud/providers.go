package cloud

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var providerHTTP = &http.Client{Timeout: 15 * time.Second}

func readJSON(resp *http.Response, v any) error {
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("status %d", resp.StatusCode) // the body may echo secrets; not logged
	}
	return json.Unmarshal(b, v)
}

// GitHub: OAuth App with PKCE. Subject is the numeric user ID (logins can
// be renamed and reused). The address it vouches for is the primary one, and
// only when GitHub says it is verified (GET /user/emails, scope user:email).
// The public /user email is self-reported profile data.
type GitHub struct {
	ClientID, ClientSecret string
	AuthBase, APIBase      string // https://github.com, https://api.github.com; tests override
}

func (g *GitHub) Kind() string { return "github" }

func (g *GitHub) base() (string, string) {
	a, b := g.AuthBase, g.APIBase
	if a == "" {
		a = "https://github.com"
	}
	if b == "" {
		b = "https://api.github.com"
	}
	return a, b
}

func (g *GitHub) AuthURL(state, challenge, redirect string) string {
	a, _ := g.base()
	q := url.Values{"client_id": {g.ClientID}, "redirect_uri": {redirect}, "state": {state}, "scope": {"read:user user:email"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "allow_signup": {"true"}}
	return a + "/login/oauth/authorize?" + q.Encode()
}

func (g *GitHub) Exchange(ctx context.Context, code, verifier, redirect string) (ProviderUser, error) {
	a, api := g.base()
	form := url.Values{"client_id": {g.ClientID}, "client_secret": {g.ClientSecret}, "code": {code}, "redirect_uri": {redirect}, "code_verifier": {verifier}}
	req, _ := http.NewRequestWithContext(ctx, "POST", a+"/login/oauth/access_token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := providerHTTP.Do(req)
	if err != nil {
		return ProviderUser{}, err
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if err := readJSON(resp, &tok); err != nil {
		return ProviderUser{}, err
	}
	if tok.AccessToken == "" {
		return ProviderUser{}, errors.New("no token: " + tok.Error)
	}
	req, _ = http.NewRequestWithContext(ctx, "GET", api+"/user", nil)
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err = providerHTTP.Do(req)
	if err != nil {
		return ProviderUser{}, err
	}
	var u struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
	}
	if err := readJSON(resp, &u); err != nil {
		return ProviderUser{}, err
	}
	if u.ID == 0 {
		return ProviderUser{}, errors.New("no user id")
	}
	out := ProviderUser{Subject: strconv.FormatInt(u.ID, 10), Display: u.Login}
	out.Email = g.primaryEmail(ctx, api, tok.AccessToken)
	return out, nil
}

// primaryEmail is the user's primary address when GitHub has verified it, else "". A
// failure here (no user:email grant, GitHub down) only means no address: the sign-in
// goes on as a GitHub-only one.
func (g *GitHub) primaryEmail(ctx context.Context, api, token string) string {
	req, _ := http.NewRequestWithContext(ctx, "GET", api+"/user/emails", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := providerHTTP.Do(req)
	if err != nil {
		return ""
	}
	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if readJSON(resp, &emails) != nil {
		return ""
	}
	for _, e := range emails {
		if !e.Primary {
			continue
		}
		if !e.Verified {
			return ""
		}
		// GitHub's private relay address (…@users.noreply.github.com) is no mailbox anyone signs in with.
		if email, _, err := Normalize("email", e.Email); err == nil && !strings.HasSuffix(email, "@users.noreply.github.com") {
			return email
		}
		return ""
	}
	return ""
}

// Google: OpenID Connect code flow with PKCE; the user comes from the
// userinfo endpoint over TLS, so the ID token need not be verified here.
type Google struct {
	ClientID, ClientSecret      string
	AuthURLBase, TokenURL, Info string // tests override
}

func (g *Google) Kind() string { return "google" }

func (g *Google) AuthURL(state, challenge, redirect string) string {
	base := g.AuthURLBase
	if base == "" {
		base = "https://accounts.google.com/o/oauth2/v2/auth"
	}
	q := url.Values{"client_id": {g.ClientID}, "redirect_uri": {redirect}, "state": {state}, "response_type": {"code"},
		"scope": {"openid email"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}, "prompt": {"select_account"}}
	return base + "?" + q.Encode()
}

func (g *Google) Exchange(ctx context.Context, code, verifier, redirect string) (ProviderUser, error) {
	tokenURL, info := g.TokenURL, g.Info
	if tokenURL == "" {
		tokenURL = "https://oauth2.googleapis.com/token"
	}
	if info == "" {
		info = "https://openidconnect.googleapis.com/v1/userinfo"
	}
	form := url.Values{"client_id": {g.ClientID}, "client_secret": {g.ClientSecret}, "code": {code}, "redirect_uri": {redirect},
		"grant_type": {"authorization_code"}, "code_verifier": {verifier}}
	req, _ := http.NewRequestWithContext(ctx, "POST", tokenURL, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := providerHTTP.Do(req)
	if err != nil {
		return ProviderUser{}, err
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := readJSON(resp, &tok); err != nil {
		return ProviderUser{}, err
	}
	if tok.AccessToken == "" {
		return ProviderUser{}, errors.New("no token")
	}
	req, _ = http.NewRequestWithContext(ctx, "GET", info, nil)
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	resp, err = providerHTTP.Do(req)
	if err != nil {
		return ProviderUser{}, err
	}
	var u struct {
		Sub      string `json:"sub"`
		Email    string `json:"email"`
		Verified any    `json:"email_verified"` // true, or "true" from some Google endpoints
		HD       string `json:"hd"`             // the Google Workspace domain, when there is one
	}
	if err := readJSON(resp, &u); err != nil {
		return ProviderUser{}, err
	}
	if u.Sub == "" {
		return ProviderUser{}, errors.New("no subject")
	}
	display := u.Email
	if at := strings.IndexByte(display, '@'); at > 0 {
		display = display[:1] + "***" + display[at:]
	}
	out := ProviderUser{Subject: u.Sub, Display: display}
	// Google's own rule for when the address is this person's and not only one they once typed
	// (developers.google.com/identity, "email is authoritative"): a gmail.com address, or a
	// Workspace account (hd) of that domain, and email_verified. Anyone else keeps a Google-only account.
	if email, _, err := Normalize("email", u.Email); err == nil && (u.Verified == true || u.Verified == "true") {
		domain := email[strings.LastIndexByte(email, '@')+1:]
		if domain == "gmail.com" || u.HD != "" && domain == strings.ToLower(u.HD) {
			out.Email = email
		}
	}
	return out, nil
}

// SMTP sends email codes through an ordinary mailbox (port 465 TLS or 587
// STARTTLS). Enough for tens of friends; swap for a mail service later.
type SMTP struct {
	Host     string // smtp.qq.com
	Port     int    // 465 or 587
	User     string
	Password string
	From     string // display address; defaults to User
}

func (m *SMTP) Kind() string { return "email" }

// letter is a code mail's subject and plain text (lines end "\n"). github "" is a sign-in
// code; otherwise the code confirming that GitHub account's merge into the address's
// Heya account.
func letter(code, github string) (subject, text string) {
	if github == "" {
		return "Heya 登录验证码 " + code, "你的 Heya 登录验证码是 " + code + "，5 分钟内有效。\n\n不是你本人操作的话，忽略这封邮件即可。\n"
	}
	return "Heya 合并账号验证码 " + code,
		"有人请求把 GitHub 账号 " + github + " 并入你的 Heya 账号（用这个邮箱登录的那个）。\n\n" +
			"如果是你本人，在 Heya 里输入验证码 " + code + " 完成合并，5 分钟内有效。\n\n" +
			"不是你本人请忽略这封邮件，不要把验证码告诉任何人：有了它，别人就能进你的账号、用你的设备。\n"
}

func (m *SMTP) Send(ctx context.Context, to, code string) error { return m.send(ctx, to, code, "") }

// SendMerge mails the code confirming that github's account joins to's (MergeCodeSender).
func (m *SMTP) SendMerge(ctx context.Context, to, code, github string) error {
	return m.send(ctx, to, code, github)
}

func (m *SMTP) send(ctx context.Context, to, code, github string) error {
	if strings.ContainsAny(to, "\r\n") {
		return ErrInvalid
	}
	from := m.From
	if from == "" {
		from = m.User
	}
	subj, text := letter(code, github)
	subject := mime.BEncoding.Encode("utf-8", subj)
	body := strings.ReplaceAll(text, "\n", "\r\n")
	msg := "From: " + from + "\r\nTo: " + to + "\r\nSubject: " + subject +
		"\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + body
	addr := net.JoinHostPort(m.Host, strconv.Itoa(m.Port))
	d := net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	var err error
	if m.Port == 465 {
		conn, err = tls.DialWithDialer(&d, "tcp", addr, &tls.Config{ServerName: m.Host})
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	c, err := smtp.NewClient(conn, m.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if m.Port != 465 {
		if err := c.StartTLS(&tls.Config{ServerName: m.Host}); err != nil {
			return err
		}
	}
	if err := c.Auth(smtp.PlainAuth("", m.User, m.Password, m.Host)); err != nil {
		return err
	}
	if err := c.Mail(m.User); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := io.WriteString(w, msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// Resend sends email codes through its HTTP API using a verified sender
// domain. Configure DailyCodes within the provider quota shared by the nodes.
type Resend struct {
	Key  string
	From string // "Heya <no-reply@example.com>"
	URL  string // default https://api.resend.com/emails
	HTTP *http.Client
}

func (m *Resend) Kind() string { return "email" }

func (m *Resend) Send(ctx context.Context, to, code string) error { return m.send(ctx, to, code, "") }

// SendMerge mails the code confirming that github's account joins to's (MergeCodeSender).
func (m *Resend) SendMerge(ctx context.Context, to, code, github string) error {
	return m.send(ctx, to, code, github)
}

func (m *Resend) send(ctx context.Context, to, code, github string) error {
	if strings.ContainsAny(to, "\r\n") {
		return ErrInvalid
	}
	subject, text := letter(code, github)
	body, _ := json.Marshal(map[string]any{"from": m.From, "to": []string{to}, "subject": subject, "text": text})
	u := m.URL
	if u == "" {
		u = "https://api.resend.com/emails"
	}
	req, err := http.NewRequestWithContext(ctx, "POST", u, strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+m.Key)
	req.Header.Set("Content-Type", "application/json")
	client := m.HTTP
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("resend: %s %s", resp.Status, strings.TrimSpace(string(b)))
	}
	return nil
}
