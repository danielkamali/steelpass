package app

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"steelpass/internal/approvals"
	"steelpass/internal/devices"
	"steelpass/internal/invites"
	"steelpass/internal/lockdown"
	"steelpass/internal/policy"
	"steelpass/internal/sessions"
	"steelpass/internal/users"
)

// apiError is what clients see: a status and a short code. Messages are
// generic on purpose; the UI maps codes to the copy deck.
type apiError struct {
	Status int
	Code   string
	Extra  map[string]string
}

func (e *apiError) Error() string { return e.Code }

func fail(status int, code string) error { return &apiError{Status: status, Code: code} }

var (
	errUnauthorized    = fail(http.StatusUnauthorized, "unauthorized")
	errForbidden       = fail(http.StatusForbidden, "forbidden")
	errNotFound        = fail(http.StatusNotFound, "not_found")
	errBadRequest      = fail(http.StatusBadRequest, "bad_request")
	errConflict        = fail(http.StatusConflict, "conflict")
	errRateLimited     = fail(http.StatusTooManyRequests, "rate_limited")
	errPasskey         = fail(http.StatusUnauthorized, "passkey_not_accepted")
	errStepUp          = fail(http.StatusForbidden, "stepup_required")
	errLockdown        = fail(http.StatusForbidden, "lockdown")
	errAdminOnly       = fail(http.StatusForbidden, "admin_only")
	errNotReady        = fail(http.StatusServiceUnavailable, "org_setup_incomplete")
	errNotYet          = fail(http.StatusNotImplemented, "not_implemented_yet")
	errSetupIncomplete = fail(http.StatusForbidden, "setup_incomplete")
)

// domainErrors maps package errors to API errors. Anything else is a 500.
var domainErrors = map[error]error{
	sessions.ErrNoSession:     errUnauthorized,
	sessions.ErrCeremony:      errPasskey,
	users.ErrNotFound:         errNotFound,
	users.ErrPasskeyMinimum:   fail(http.StatusConflict, "passkey_minimum"),
	invites.ErrInvalid:        fail(http.StatusGone, "invite_invalid"),
	invites.ErrDuplicate:      fail(http.StatusConflict, "email_duplicate"),
	approvals.ErrNotPending:   fail(http.StatusConflict, "approval_not_pending"),
	approvals.ErrExpired:      fail(http.StatusConflict, "approval_expired"),
	approvals.ErrSelfApproval: fail(http.StatusForbidden, "approval_self"),
	approvals.ErrNotOwner:     errForbidden,
	approvals.ErrDuplicate:    fail(http.StatusConflict, "approval_duplicate"),
	approvals.ErrNoReason:     fail(http.StatusBadRequest, "reason_required"),
	approvals.ErrNotFound:     errNotFound,
	lockdown.ErrAlreadyOn:     fail(http.StatusConflict, "lockdown_on"),
	lockdown.ErrNotOn:         fail(http.StatusConflict, "lockdown_off"),
	lockdown.ErrBadReason:     fail(http.StatusBadRequest, "reason_required"),
	devices.ErrFingerprint:    errBadRequest,
	devices.ErrName:           errBadRequest,
	devices.ErrDuplicate:      fail(http.StatusConflict, "device_duplicate"),
	policy.ErrNotAllowed:      errBadRequest,
}

type handlerFunc func(w http.ResponseWriter, r *http.Request) error

// h turns a handler that returns an error into an http.HandlerFunc.
// Internal errors are logged without request bodies and shown as "internal".
func (a *App) h(fn handlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		err := fn(w, r)
		if err == nil {
			return
		}
		var ae *apiError
		if !errors.As(err, &ae) {
			for de, mapped := range domainErrors {
				if errors.Is(err, de) {
					ae = mapped.(*apiError)
					break
				}
			}
		}
		if ae == nil {
			a.Log.Error("request failed", "method", r.Method, "path", r.URL.Path, "err", err)
			ae = &apiError{Status: http.StatusInternalServerError, Code: "internal"}
		}
		body := map[string]any{"error": ae.Code}
		for k, v := range ae.Extra {
			body[k] = v
		}
		writeJSON(w, ae.Status, body)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func ok(w http.ResponseWriter, v any) error {
	if v == nil {
		v = map[string]bool{"ok": true}
	}
	writeJSON(w, http.StatusOK, v)
	return nil
}

// decode reads a JSON body of at most limit bytes and rejects unknown fields.
func decode(w http.ResponseWriter, r *http.Request, limit int64, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errBadRequest
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errBadRequest
	}
	return nil
}

func notFound(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
}
