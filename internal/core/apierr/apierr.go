// Package apierr is CORE-7: typed errors with stable codes, rendered as RFC 9457
// problem+json (API-5).
//
// Contract: handlers return *Error (or wrap one); Write renders it with the
// request ID and never leaks internal detail — an untyped error becomes a
// generic 500 INTERNAL and its message goes only to the log. Codes are
// DOMAIN_REASON and never change once shipped; the UI help registry maps each
// code to "how to fix it" text (HELP-3).
package apierr

import (
	"encoding/json"
	"errors"
	"net/http"
)

// Stable error codes. Add, never rename.
const (
	CodeValidation           = "VALIDATION_FAILED"
	CodeBadJSON              = "REQUEST_MALFORMED"
	CodeUnauthenticated      = "AUTH_REQUIRED"
	CodeForbidden            = "AUTH_FORBIDDEN"
	CodeCSRF                 = "AUTH_CSRF_FAILED"
	CodeNotFound             = "NOT_FOUND"
	CodePrecondition         = "PRECONDITION_FAILED"
	CodePreconditionReq      = "PRECONDITION_REQUIRED"
	CodeRateLimited          = "RATE_LIMITED"
	CodeInternal             = "INTERNAL"
	CodeUnavailable          = "SERVICE_UNAVAILABLE"
	CodeDeviceNotFound       = "DEVICE_NOT_FOUND"
	CodeDeviceOffline        = "DEVICE_OFFLINE"
	CodeDeviceDisabled       = "DEVICE_DISABLED"
	CodeLoginMoveRefused     = "LOGIN_MOVE_REFUSED"    // saved logins cannot move between these entries (ADR-0017)
	CodeReinstallUnsupported = "REINSTALL_UNSUPPORTED" // this device's client cannot be reinstalled in place (ADR-0019)
	CodeHealthMuteRefused    = "HEALTH_MUTE_REFUSED"   // the finding is not on the device now, or cannot be muted
	CodeDeviceAtRisk         = "DEVICE_AT_RISK"        // quarantined by a posture finding (ADR-0015)
	CodeNotAtRisk            = "DEVICE_NOT_AT_RISK"    // clearing a device that is not quarantined
	CodeServiceMissing       = "SERVICE_NOT_CONFIGURED"
	CodeServiceNotFwd        = "SERVICE_NOT_FORWARDED"
	CodeServiceNotApproved   = "SERVICE_NOT_APPROVED" // an extra service still waiting or refused (ADR-0020)
	CodeWebPagesOff          = "WEB_PAGES_OFF"        // an http/https service on a server without RH_SERVICE_DOMAIN (ADR-0020)
	CodeTerminalOff          = "TERMINAL_OFF"         // terminal access is off in Settings (ADR-0020 §4)
	CodeNoSSHKey             = "NO_SSH_KEY"           // opening terminal access without an SSH key
	CodePublicLinksOff       = "PUBLIC_LINKS_OFF"     // public links are off in Settings (ADR-0020 §5)
	CodeServiceNotPublic     = "SERVICE_NOT_PUBLIC"   // not a web page, or the device does not allow public links to it
	CodePublicLinkNotFound   = "PUBLIC_LINK_NOT_FOUND"
	CodePublicLinkLimit      = "PUBLIC_LINK_LIMIT" // 5 live links per service, 50 per server
	CodeGuacUnavailable      = "GUAC_UNAVAILABLE"
	CodeEnrollInvalid        = "ENROLL_CODE_INVALID"
	CodeEnrollUsed           = "ENROLL_CODE_USED"
	CodeEnrollExpired        = "ENROLL_CODE_EXPIRED"
	CodeEnrollWrongOS        = "ENROLL_WRONG_OS"
	CodeEnrollKeyInvalid     = "ENROLL_KEY_INVALID"
	// CodeEnrollWrongMethod: an attended code used with a script (ADR-0005); not consumed.
	CodeEnrollWrongMethod = "ENROLL_WRONG_METHOD"
	CodeGroupNotEmpty     = "GROUP_NOT_EMPTY"
	CodeGroupNotFound     = "GROUP_NOT_FOUND"
	CodeUserNotFound      = "USER_NOT_FOUND"
	CodeUserExists        = "USER_EXISTS"
	// CodeEmailInUse: a sign-in would create a user with an email another
	// user already has (emails identify people for linking and revoking).
	CodeEmailInUse       = "EMAIL_IN_USE"
	CodeLastAdmin        = "LAST_ADMIN"
	CodeSessionNotFound  = "SESSION_NOT_FOUND"
	CodeJobNotFound      = "JOB_NOT_FOUND"
	CodeRecordingMissing = "RECORDING_NOT_FOUND"
	CodeProxyIdentity    = "PROXY_IDENTITY_MISSING"
	CodeControlOff       = "CONTROL_UNAVAILABLE"
	CodeControlDenied    = "CONTROL_ACTION_NOT_ALLOWED"
	CodeControlTarget    = "CONTROL_TARGET_NOT_FOUND"
	CodeCredsRequired    = "CREDENTIALS_REQUIRED"
	// CodeRDPCertUnverifiable: certificate checking is on, but the RDP
	// security mode set for the device ("rdp") has no certificate to check.
	CodeRDPCertUnverifiable = "RDP_CERT_UNVERIFIABLE"
	// CodePasskeyLoginUnavailable: SSH sign-in with a passkey is not on, or not
	// confirmed by the device (ADR-0012).
	CodePasskeyLoginUnavailable = "PASSKEY_LOGIN_UNAVAILABLE"
	CodePublicURLInvalid        = "SETTINGS_PUBLIC_URL_INVALID"
	CodeFirewallOff             = "FIREWALL_UNAVAILABLE"
	CodeGeoBlocked              = "GEO_BLOCKED"    // the client's country is blocked (ADR-0014)
	CodeGeoNoData               = "GEO_NO_DATA"    // enforce needs a loaded country database
	CodeGeoSelfBlock            = "GEO_SELF_BLOCK" // the change would block the admin's own address
	CodeFirewallEntry           = "FIREWALL_ENTRY_NOT_FOUND"
	CodeNotifyOff               = "NOTIFICATIONS_UNAVAILABLE"
	// Passkey step-up (ADR-0009).
	CodeStepUpRequired    = "STEPUP_REQUIRED"          // confirm with a passkey; the body carries the challenge
	CodeStepUpNoPasskey   = "STEPUP_NO_PASSKEY"        // policy "required" and you have no passkey yet
	CodeStepUpFailed      = "STEPUP_FAILED"            // the passkey response did not verify
	CodeStepUpChallenge   = "STEPUP_CHALLENGE_INVALID" // unknown, expired, used, or someone else's challenge
	CodeStepUpRPLocked    = "STEPUP_PUBLIC_URL_LOCKED" // the public URL's host is the passkeys' RP ID
	CodePasskeyNotFound   = "PASSKEY_NOT_FOUND"
	CodePasskeyLimit      = "PASSKEY_LIMIT"
	CodePasskeyTooNew     = "PASSKEY_TOO_NEW" // added less than 24 hours ago: cannot open SSH sessions yet (ADR-0012)
	CodePasskeyExists     = "PASSKEY_EXISTS"
	CodeTaskNotFound      = "TASK_NOT_FOUND"      // schedule, run, script or saved set (ADR-0007)
	CodeTaskRunState      = "TASK_RUN_STATE"      // cancel / retry / delete not possible in this state
	CodeClientUpdateState = "CLIENT_UPDATE_STATE" // signed client updates: no key, a version that is already there, too many
	// CodeBadPageToken: a list's page_token names no item of that list (it
	// was removed, filtered out, or aged out): load the list from page 1.
	CodeBadPageToken = "BAD_PAGE_TOKEN"
	// CodeLastIdentity: unlinking the only sign-in method a user has.
	CodeLastIdentity = "LAST_IDENTITY"
)

// ForbiddenDetail is the 403 detail for a resource the actor can see but may
// not change (authz.Check).
const ForbiddenDetail = "You can see this, but your role cannot change it."

// FieldError points at one invalid input field (JSON Pointer).
type FieldError struct {
	Pointer string `json:"pointer"`
	Code    string `json:"code"`
	Detail  string `json:"detail"`
}

// Error is a client-safe error.
type Error struct {
	Status int
	Code   string
	Title  string
	Detail string
	Fields []FieldError
	Cause  error // logged, never sent
	// Ext holds RFC 9457 §3.2 extension members (e.g. "stepup" with a
	// WebAuthn challenge). Keys must not clash with the standard members.
	Ext map[string]any
}

// WithExt returns a copy of e carrying extension member name.
func (e *Error) WithExt(name string, v any) *Error {
	c := *e
	c.Ext = map[string]any{}
	for k, x := range e.Ext {
		c.Ext[k] = x
	}
	c.Ext[name] = v
	return &c
}

func (e *Error) Error() string {
	if e.Cause != nil {
		return e.Code + ": " + e.Detail + ": " + e.Cause.Error()
	}
	return e.Code + ": " + e.Detail
}

// ErrorCode lets logx record error.type without importing this package.
func (e *Error) ErrorCode() string { return e.Code }

// Unwrap exposes the cause to errors.Is/As.
func (e *Error) Unwrap() error { return e.Cause }

// New builds an error.
func New(status int, code, detail string) *Error {
	return &Error{Status: status, Code: code, Title: http.StatusText(status), Detail: detail}
}

// Wrap attaches an internal cause (logged only).
func (e *Error) Wrap(cause error) *Error { c := *e; c.Cause = cause; return &c }

// Convenience constructors.
func BadRequest(code, detail string) *Error { return New(http.StatusBadRequest, code, detail) }
func NotFound(code, detail string) *Error   { return New(http.StatusNotFound, code, detail) }
func Conflict(code, detail string) *Error   { return New(http.StatusConflict, code, detail) }
func Forbidden(detail string) *Error        { return New(http.StatusForbidden, CodeForbidden, detail) }
func Unauthenticated() *Error {
	return New(http.StatusUnauthorized, CodeUnauthenticated, "Sign in to continue.")
}
func Internal(cause error) *Error {
	return New(http.StatusInternalServerError, CodeInternal, "Something went wrong on our side. Quote the request ID if you report it.").Wrap(cause)
}
func Validation(fields []FieldError) *Error {
	e := New(http.StatusBadRequest, CodeValidation, "Some fields need attention.")
	e.Fields = fields
	return e
}

// BadPageToken: the page_token is unknown or expired (API-7).
func BadPageToken() *Error {
	return BadRequest(CodeBadPageToken, "This list changed since its last page was loaded. Load it again from the first page.")
}
func Precondition() *Error {
	return New(http.StatusPreconditionFailed, CodePrecondition, "Someone else changed this since you loaded it. Reload and try again.")
}

// As extracts *Error from err, mapping anything else to Internal.
func As(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	return Internal(err)
}

// problem is the RFC 9457 wire shape.
type problem struct {
	Type      string       `json:"type"`
	Title     string       `json:"title"`
	Status    int          `json:"status"`
	Detail    string       `json:"detail,omitempty"`
	Instance  string       `json:"instance,omitempty"`
	Code      string       `json:"code"`
	RequestID string       `json:"request_id"`
	Errors    []FieldError `json:"errors,omitempty"`
}

// Write renders err as problem+json. requestID comes from the request scope.
func Write(w http.ResponseWriter, r *http.Request, requestID string, err error) {
	e := As(err)
	p := problem{
		Type:      "https://github.com/jchirayath/remotehound/blob/main/docs/user/errors.md#" + e.Code,
		Title:     e.Title,
		Status:    e.Status,
		Detail:    e.Detail,
		Code:      e.Code,
		RequestID: requestID,
		Errors:    e.Fields,
	}
	if r != nil {
		p.Instance = r.URL.Path
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(e.Status)
	if len(e.Ext) == 0 {
		_ = json.NewEncoder(w).Encode(p) // client went away; nothing useful to do
		return
	}
	b, _ := json.Marshal(p) // plain struct: cannot fail
	out := map[string]any{}
	_ = json.Unmarshal(b, &out)
	for k, v := range e.Ext {
		if _, std := out[k]; !std {
			out[k] = v
		}
	}
	_ = json.NewEncoder(w).Encode(out)
}
