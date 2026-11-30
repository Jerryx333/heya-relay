package cloud

import (
	"encoding/json"
	"net/http"
	"time"
	"unicode/utf8"
)

// isAdmin: acc, or an account merged with it, is a configured admin account.
func (api *API) isAdmin(acc AccountID) bool {
	for _, m := range api.Auth.Store.Members(acc) {
		if api.Admins[m] {
			return true
		}
	}
	return false
}

// admin lets only the configured admin accounts through.
func (api *API) admin(h signedHandler) signedHandler {
	return func(w http.ResponseWriter, r *http.Request, by Device, body []byte) {
		if !api.isAdmin(by.Account) {
			api.fail(w, ErrForbidden)
			return
		}
		h(w, r, by, body)
	}
}

// inviteAdd makes an invite code; the code is in this reply only, the log keeps its hash.
func (api *API) inviteAdd(w http.ResponseWriter, r *http.Request, by Device, body []byte) {
	var in struct {
		Note string `json:"note"`
		Days int    `json:"days"`
	}
	if len(body) > 0 && json.Unmarshal(body, &in) != nil || in.Days < 0 || in.Days > 90 || utf8.RuneCountInString(in.Note) > 60 {
		api.fail(w, ErrInvalid)
		return
	}
	if in.Days == 0 {
		in.Days = 14
	}
	code, expires := NewInviteCode(), api.Auth.Now().Add(time.Duration(in.Days)*24*time.Hour)
	if err := api.Auth.Store.AddInvite(code, in.Note, expires); err != nil {
		api.fail(w, err)
		return
	}
	api.logf("cloud: invite made by %s, expires %s", by.Account, expires.UTC().Format(time.DateOnly))
	reply(w, 200, map[string]any{"code": code, "expires": expires.Unix()})
}

func (api *API) inviteList(w http.ResponseWriter, r *http.Request, _ Device, _ []byte) {
	out := []map[string]any{}
	for _, inv := range api.Auth.Store.Invites() {
		item := map[string]any{"note": inv.Note, "expires": inv.Expires, "added": inv.Added.Wall}
		if !inv.UsedAt.IsZero() {
			item["usedBy"], item["usedAt"] = inv.UsedBy, inv.UsedAt.Wall
		}
		out = append(out, item)
	}
	reply(w, 200, map[string]any{"invites": out})
}

// accountStatus switches an account off ({"disabled":true}) or back on. An admin cannot
// switch off their own account.
func (api *API) accountStatus(w http.ResponseWriter, r *http.Request, by Device, body []byte) {
	var in struct {
		Disabled *bool `json:"disabled"`
	}
	acc := AccountID(r.PathValue("id"))
	if json.Unmarshal(body, &in) != nil || in.Disabled == nil || acc == "" {
		api.fail(w, ErrInvalid)
		return
	}
	if api.Auth.Store.SameAccount(acc, by.Account) || api.isAdmin(acc) {
		api.fail(w, ErrForbidden)
		return
	}
	if err := api.Auth.Store.SetDisabled(acc, *in.Disabled); err != nil {
		api.fail(w, err)
		return
	}
	api.logf("cloud: account %s disabled=%v by %s", acc, *in.Disabled, by.Account)
	reply(w, 204, nil)
}
