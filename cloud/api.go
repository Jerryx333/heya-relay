package cloud

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"unicode/utf8"
)

// API is the cloud HTTP surface (design §1–§2). Signed endpoints use the
// device's key; sign-in endpoints prove key possession with a signature in
// the body.
type API struct {
	Courses *Courses
	Circle  *Circle
	Auth    *Auth
	Online  func(AccountID, DeviceID) bool // relay: is this host connected here
	Nodes   []byte                         // the signed node list, served as is
	Peer    *Peer                          // nil: no peer endpoints
	Log     func(format string, args ...any)
	Admins  map[AccountID]bool // accounts that may make invites and switch accounts off (admin.go)
	// CircleHere is where the circle keeps when each account last had its page open; empty: memory only.
	CircleHere string
}

const maxBody = 64 << 10

func (api *API) logf(format string, args ...any) {
	if api.Log != nil {
		api.Log(format, args...)
	}
}

// Register mounts the routes on mux.
func (api *API) Register(mux *http.ServeMux) {
	if api.Circle == nil {
		key := api.Auth.ClusterKey
		if api.Peer != nil {
			key = api.Peer.Secret
		}
		api.Circle = NewCircle(api.Auth.Store, api.Peer, key)
		if api.CircleHere != "" {
			api.Circle.LoadHere(api.CircleHere)
		}
	}
	mux.HandleFunc("GET /v1/courses/index.json", api.signed(api.course))
	mux.HandleFunc("GET /v1/courses/{course}/{file}", api.signed(api.course))
	c := api.Circle
	mux.HandleFunc("POST /v1/circle/activity", api.signed(c.report))
	mux.HandleFunc("GET /v1/circle", api.signed(c.view))
	mux.HandleFunc("POST /v1/circle/profile", api.signed(c.profile))
	mux.HandleFunc("POST /v1/circle/throw", api.signed(c.throw))
	mux.HandleFunc("POST /v1/circle/seen", api.signed(c.seen))
	mux.HandleFunc("GET /v1/circle/inbox", api.signed(c.inboxView))
	if api.Peer != nil {
		mux.HandleFunc("POST /v1/peer/circle", c.servePeer)
		mux.HandleFunc("GET /v1/peer/circle", c.servePeerState)
	}

	mux.HandleFunc("GET /v1/auth/methods", api.methods)
	mux.HandleFunc("POST /v1/auth/code/start", api.codeStart)
	mux.HandleFunc("POST /v1/auth/code/finish", api.codeFinish)
	mux.HandleFunc("POST /v1/auth/oauth/{kind}/start", api.oauthStart)
	mux.HandleFunc("GET /v1/auth/oauth/{kind}/callback", api.oauthCallback)
	mux.HandleFunc("POST /v1/auth/oauth/finish", api.oauthFinish)
	mux.HandleFunc("POST /v1/auth/device/start", api.deviceStart)
	mux.HandleFunc("POST /v1/auth/device/poll", api.devicePoll)
	mux.HandleFunc("POST /v1/auth/device/show", api.signed(api.deviceShow))
	mux.HandleFunc("POST /v1/auth/device/approve", api.signed(api.deviceApprove))
	mux.HandleFunc("POST /v1/hosts/enroll", api.signed(api.hostEnroll))
	mux.HandleFunc("POST /v1/hosts/claim", api.hostClaim)
	mux.HandleFunc("GET /v1/hosts", api.signed(api.hosts))
	mux.HandleFunc("GET /v1/account", api.signed(api.account))
	mux.HandleFunc("GET /v1/devices", api.signed(api.devices))
	mux.HandleFunc("DELETE /v1/devices/{id}", api.signed(api.revoke))
	mux.HandleFunc("POST /v1/devices/{id}/name", api.signed(api.rename))
	mux.HandleFunc("POST /v1/identities/code/start", api.signed(api.linkStart))
	mux.HandleFunc("POST /v1/identities/code/finish", api.signed(api.linkFinish))
	mux.HandleFunc("POST /v1/identities/oauth/{kind}/start", api.signed(api.oauthLinkStart))
	mux.HandleFunc("POST /v1/identities/oauth/finish", api.signed(api.oauthLinkFinish))
	mux.HandleFunc("POST /v1/account/merge", api.signed(api.merge))
	mux.HandleFunc("GET /v1/nodes", api.nodes)
	mux.HandleFunc("POST /v1/admin/invites", api.signed(api.admin(api.inviteAdd)))
	mux.HandleFunc("GET /v1/admin/invites", api.signed(api.admin(api.inviteList)))
	mux.HandleFunc("POST /v1/admin/accounts/{id}/status", api.signed(api.admin(api.accountStatus)))
	if api.Peer != nil {
		mux.HandleFunc("GET /v1/peer/ops", api.Peer.ServePull)
		mux.HandleFunc("POST /v1/peer/ops", api.Peer.ServePush)
	}
}

func clientIP(r *http.Request) string {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if real := r.Header.Get("X-Real-IP"); real != "" && (ip == "127.0.0.1" || ip == "::1") {
		return real
	}
	return ip
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if v != nil {
		json.NewEncoder(w).Encode(v)
	}
}

func (api *API) fail(w http.ResponseWriter, err error) {
	status, code := http.StatusInternalServerError, "internal"
	var extra map[string]any
	switch {
	case errors.Is(err, ErrInvalid), errors.Is(err, ErrBadSig):
		status, code = 400, err.Error()
	case errors.Is(err, ErrBadCode):
		status, code = 400, "bad-code"
	case errors.Is(err, ErrUnauth):
		status, code = 401, "unauthorized"
	case errors.Is(err, ErrRevoked):
		status, code = 403, "revoked"
	case errors.Is(err, ErrInviteRequired), errors.Is(err, ErrAccountDisabled), errors.Is(err, ErrUseEmail):
		status, code = 403, err.Error()
	case errors.Is(err, ErrForbidden):
		status, code = 403, "forbidden"
	case errors.Is(err, ErrMethod), errors.Is(err, ErrNotFound):
		status, code = 404, err.Error()
	case errors.Is(err, ErrKeyRevoked), errors.Is(err, ErrIdentityTaken):
		status, code = 409, err.Error()
	case errors.Is(err, ErrFlowGone):
		status, code = 410, "flow-gone"
	case errors.Is(err, ErrUseNode):
		status, code, extra = 421, "use-node", map[string]any{"node": "intl"}
	case errors.Is(err, ErrPending):
		status, code = 428, "pending"
	case errors.Is(err, ErrRateLimited):
		status, code = 429, "rate-limited"
	case errors.Is(err, ErrCoursesUnavailable):
		status, code = 503, "courses-unavailable"
	case errors.Is(err, ErrStarting):
		w.Header().Set("Retry-After", "60")
		status, code = 503, "starting"
	default:
		api.logf("cloud: %v", err)
	}
	body := map[string]any{"error": code}
	for k, v := range extra {
		body[k] = v
	}
	reply(w, status, body)
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		reply(w, 413, map[string]any{"error": "too-large"})
		return nil, false
	}
	return b, true
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	b, ok := readBody(w, r)
	if !ok {
		return false
	}
	if json.Unmarshal(b, v) != nil {
		reply(w, 400, map[string]any{"error": "invalid"})
		return false
	}
	return true
}

type signedHandler func(w http.ResponseWriter, r *http.Request, by Device, body []byte)

func (api *API) signed(h signedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, ok := readBody(w, r)
		if !ok {
			return
		}
		by, err := api.Auth.Verify(r, body)
		if err != nil {
			api.fail(w, err)
			return
		}
		h(w, r, by, body)
	}
}

func (api *API) methods(w http.ResponseWriter, r *http.Request) {
	reply(w, 200, map[string]any{"node": api.Auth.Node, "methods": api.Auth.Methods(), "via": api.Auth.Elsewhere()})
}

func (api *API) nodes(w http.ResponseWriter, r *http.Request) {
	if len(api.Nodes) == 0 {
		api.fail(w, ErrNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(api.Nodes)
}

func (api *API) codeStart(w http.ResponseWriter, r *http.Request) {
	var in struct{ Kind, To string }
	if !decode(w, r, &in) {
		return
	}
	flow, err := api.Auth.StartCode(r.Context(), in.Kind, in.To, clientIP(r), nil)
	if err != nil {
		api.fail(w, err)
		return
	}
	reply(w, 200, map[string]any{"flow": flow, "resend": 60})
}

type finishIn struct {
	Flow   string    `json:"flow"`
	Code   string    `json:"code"`
	Result string    `json:"result"`
	Device NewDevice `json:"device"`
	Sig    []byte    `json:"sig"`
}

func (api *API) codeFinish(w http.ResponseWriter, r *http.Request) {
	var in finishIn
	if !decode(w, r, &in) {
		return
	}
	if !api.Auth.VerifyAllowed(clientIP(r)) {
		api.fail(w, ErrRateLimited)
		return
	}
	l, err := api.Auth.FinishCode(in.Flow, in.Code, in.Device, in.Sig)
	if err != nil {
		api.fail(w, err)
		return
	}
	reply(w, 200, l)
}

func (api *API) oauthStart(w http.ResponseWriter, r *http.Request) {
	flow, url, err := api.Auth.OAuthStart(r.PathValue("kind"), clientIP(r))
	if err != nil {
		api.fail(w, err)
		return
	}
	reply(w, 200, map[string]any{"flow": flow, "url": url})
}

func (api *API) oauthCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	to, err := api.Auth.OAuthCallback(r.Context(), r.PathValue("kind"), q.Get("state"), q.Get("code"))
	if err != nil && !errors.Is(err, ErrFlowGone) {
		api.logf("cloud: %v", err)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, to, http.StatusFound)
}

func (api *API) oauthFinish(w http.ResponseWriter, r *http.Request) {
	var in finishIn
	if !decode(w, r, &in) {
		return
	}
	if !api.Auth.VerifyAllowed(clientIP(r)) {
		api.fail(w, ErrRateLimited)
		return
	}
	l, err := api.Auth.OAuthFinish(in.Flow, in.Result, in.Device, in.Sig)
	if err != nil {
		api.fail(w, err)
		return
	}
	reply(w, 200, l)
}

func (api *API) deviceStart(w http.ResponseWriter, r *http.Request) {
	var in finishIn
	if !decode(w, r, &in) {
		return
	}
	code, user, err := api.Auth.DeviceCodeStart(in.Device, in.Sig, clientIP(r))
	if err != nil {
		api.fail(w, err)
		return
	}
	reply(w, 200, map[string]any{"deviceCode": code, "userCode": user, "expiresIn": int(deviceCodeTTL.Seconds()), "interval": 3})
}

func (api *API) devicePoll(w http.ResponseWriter, r *http.Request) {
	var in struct {
		DeviceCode string `json:"deviceCode"`
	}
	if !decode(w, r, &in) {
		return
	}
	l, err := api.Auth.DeviceCodePoll(in.DeviceCode)
	if err != nil {
		api.fail(w, err)
		return
	}
	reply(w, 200, l)
}

func (api *API) deviceApprove(w http.ResponseWriter, r *http.Request, by Device, body []byte) {
	var in struct {
		UserCode string `json:"userCode"`
	}
	if json.Unmarshal(body, &in) != nil {
		api.fail(w, ErrInvalid)
		return
	}
	id, err := api.Auth.DeviceCodeApprove(by, in.UserCode)
	if err != nil {
		api.fail(w, err)
		return
	}
	reply(w, 200, map[string]any{"device": id})
}

func (api *API) deviceShow(w http.ResponseWriter, r *http.Request, by Device, body []byte) {
	var in struct {
		UserCode string `json:"userCode"`
	}
	if json.Unmarshal(body, &in) != nil {
		api.fail(w, ErrInvalid)
		return
	}
	asking, err := api.Auth.DeviceCodeShow(by, in.UserCode)
	if err != nil {
		api.fail(w, err)
		return
	}
	reply(w, 200, asking)
}

func (api *API) hostEnroll(w http.ResponseWriter, r *http.Request, by Device, _ []byte) {
	code, err := api.Auth.HostEnroll(by)
	if err != nil {
		api.fail(w, err)
		return
	}
	reply(w, 200, map[string]any{"code": code, "expiresIn": int(enrollTTL.Seconds())})
}

func (api *API) hostClaim(w http.ResponseWriter, r *http.Request) {
	var in finishIn
	if !decode(w, r, &in) {
		return
	}
	if !api.Auth.VerifyAllowed(clientIP(r)) {
		api.fail(w, ErrRateLimited)
		return
	}
	l, err := api.Auth.HostClaim(in.Code, in.Device, in.Sig)
	if err != nil {
		api.fail(w, err)
		return
	}
	reply(w, 200, l)
}

// DeviceView is a device on the account page.
type DeviceView struct {
	ID       DeviceID   `json:"id"`
	Kind     DeviceKind `json:"kind"`
	Platform string     `json:"platform,omitempty"` // clients: ios | mac | android | windows
	Name     string     `json:"name"`
	Added    int64      `json:"added"` // ms
	Self     bool       `json:"self,omitempty"`
	Online   bool       `json:"online,omitempty"` // hosts: connected to this node
	HostKey  []byte     `json:"hostKey,omitempty"`
}

func (api *API) view(d Device, by Device) DeviceView {
	v := DeviceView{ID: d.ID, Kind: d.Kind, Platform: d.Platform, Name: d.Name, Added: d.Added.Wall, Self: d.ID == by.ID}
	if d.Kind == KindHost {
		v.HostKey = d.HostKey
		if api.Online != nil {
			v.Online = api.Online(d.Account, d.ID)
		}
	}
	return v
}

func (api *API) devices(w http.ResponseWriter, r *http.Request, by Device, _ []byte) {
	out := []DeviceView{}
	for _, d := range api.Auth.Store.Devices(by.Account) {
		if d.Revoked == nil {
			out = append(out, api.view(d, by))
		}
	}
	reply(w, 200, map[string]any{"devices": out})
}

func (api *API) hosts(w http.ResponseWriter, r *http.Request, by Device, _ []byte) {
	out := []DeviceView{}
	for _, d := range api.Auth.Store.Devices(by.Account) {
		if d.Revoked == nil && d.Kind == KindHost {
			out = append(out, api.view(d, by))
		}
	}
	reply(w, 200, map[string]any{"hosts": out})
}

func (api *API) account(w http.ResponseWriter, r *http.Request, by Device, _ []byte) {
	acc, _ := api.Auth.Store.Account(by.Account)
	ids, logins := []string{}, []LoginMethod{}
	for _, i := range api.Auth.Store.Identities(by.Account) {
		ids = append(ids, i.Display)
		logins = append(logins, methodOf(i.Display))
	}
	reply(w, 200, map[string]any{"account": by.Account, "region": acc.Region, "identities": ids, "logins": logins, "device": by.ID})
}

func (api *API) revoke(w http.ResponseWriter, r *http.Request, by Device, _ []byte) {
	if err := api.Auth.Store.RevokeDevice(by.Account, DeviceID(r.PathValue("id"))); err != nil {
		api.fail(w, err)
		return
	}
	reply(w, 204, nil)
}

func (api *API) rename(w http.ResponseWriter, r *http.Request, by Device, body []byte) {
	var in struct{ Name string }
	if json.Unmarshal(body, &in) != nil {
		api.fail(w, ErrInvalid)
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if n := utf8.RuneCountInString(in.Name); n < 1 || n > 40 {
		api.fail(w, ErrInvalid)
		return
	}
	if !api.Auth.RenameAllowed(by.ID) {
		api.fail(w, ErrRateLimited)
		return
	}
	if err := api.Auth.Store.RenameDevice(by.Account, DeviceID(r.PathValue("id")), in.Name); err != nil {
		api.fail(w, err)
		return
	}
	reply(w, 204, nil)
}

func (api *API) linkStart(w http.ResponseWriter, r *http.Request, by Device, body []byte) {
	var in struct{ Kind, To string }
	if json.Unmarshal(body, &in) != nil {
		api.fail(w, ErrInvalid)
		return
	}
	flow, err := api.Auth.StartCode(r.Context(), in.Kind, in.To, clientIP(r), &by)
	if err != nil {
		api.fail(w, err)
		return
	}
	reply(w, 200, map[string]any{"flow": flow, "resend": 60})
}

func (api *API) linkFinish(w http.ResponseWriter, r *http.Request, by Device, body []byte) {
	var in struct{ Flow, Code string }
	if json.Unmarshal(body, &in) != nil {
		api.fail(w, ErrInvalid)
		return
	}
	l, err := api.Auth.LinkFinish(by, in.Flow, in.Code)
	if err != nil {
		api.fail(w, err)
		return
	}
	reply(w, 200, l)
}

// oauthLinkStart: a signed-in Heya adds GitHub or Google to its account.
func (api *API) oauthLinkStart(w http.ResponseWriter, r *http.Request, by Device, _ []byte) {
	flow, url, err := api.Auth.OAuthLinkStart(by, r.PathValue("kind"), clientIP(r))
	if err != nil {
		api.fail(w, err)
		return
	}
	reply(w, 200, map[string]any{"flow": flow, "url": url})
}

func (api *API) oauthLinkFinish(w http.ResponseWriter, r *http.Request, by Device, body []byte) {
	var in struct{ Flow, Result string }
	if json.Unmarshal(body, &in) != nil {
		api.fail(w, ErrInvalid)
		return
	}
	l, err := api.Auth.OAuthLinkFinish(by, in.Flow, in.Result)
	if err != nil {
		api.fail(w, err)
		return
	}
	reply(w, 200, l)
}

// merge confirms a merge offer: by's account and the one it proved become one. An offer
// with codeTo (GitHub's address) answers 202 {codeTo} and mails a code; then {token, code}.
func (api *API) merge(w http.ResponseWriter, r *http.Request, by Device, body []byte) {
	var in struct{ Token, Code string }
	if json.Unmarshal(body, &in) != nil || in.Token == "" {
		api.fail(w, ErrInvalid)
		return
	}
	m, err := api.Auth.MergeConfirm(r.Context(), by, in.Token, in.Code, clientIP(r))
	if err != nil {
		api.fail(w, err)
		return
	}
	if m.CodeTo != "" { // a code was mailed: confirm again with it
		reply(w, 202, map[string]any{"codeTo": m.CodeTo})
		return
	}
	api.logf("cloud: accounts merged into %s by %s", m.Account, by.ID)
	reply(w, 200, map[string]any{"account": m.Account})
}
