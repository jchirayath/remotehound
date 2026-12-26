package guac

import (
	"errors"
	"mime"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
)

// FormContentType is what a form body is forwarded as, so Guacamole decodes
// exactly the bytes the gate parsed.
const FormContentType = "application/x-www-form-urlencoded; charset=UTF-8"

// IsTokensLogin reports a login request (POST <ctx>/api/tokens, exactly).
func IsTokensLogin(r *http.Request) bool {
	return r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/api/tokens") && !strings.Contains(r.URL.Path, ";")
}

// AmbiguousTokensPath reports paths a servlet container may route to the
// login resource although they are not spelled exactly like it
// ("/api/tokens/", path parameters). They are refused, never forwarded.
func AmbiguousTokensPath(r *http.Request) bool {
	p := strings.ToLower(r.URL.Path)
	return strings.HasSuffix(p, "/api/tokens/") || (strings.Contains(p, "/api/tokens") && strings.Contains(p, ";")) ||
		(strings.HasSuffix(p, "/api/tokens") && !strings.HasSuffix(r.URL.Path, "/api/tokens"))
}

// IsStreamUpload reports Guacamole's file-upload request, spelled exactly:
// POST <base>/api/session/tunnels/<tunnel>/streams/<index>/<filename>, with
// no path parameter (";") anywhere. Guacamole 1.6.0's web app sends each
// 4 MiB chunk of a file there as a bare Blob slice, so with no Content-Type;
// the token rides in ?token=. Neither Tomcat nor Jersey reads form fields from
// an untyped body, so the chunk carries no token the gate could miss.
func IsStreamUpload(r *http.Request, base string) bool {
	t, ok := StreamTransfer(r, base)
	return ok && t.Direction == Upload
}

// Transfer directions, as the audit records them.
const (
	Upload   = "upload"   // browser → remote machine
	Download = "download" // remote machine → browser
)

// Transfer is one request of Guacamole's stream resource
// (<base>/api/session/tunnels/<tunnel>/streams/<index>/<filename>): every file
// the web app moves goes through it, whatever the protocol (RDP drive,
// SFTP, a file the remote side offers). Uploads POST the file, in chunks;
// a download is one GET of the whole stream.
type Transfer struct {
	Direction string
	Tunnel    string
	Index     int
	Name      string // the file name the web app put in the path (decoded)
}

// ErrStreamPath: a request that names Guacamole's stream resource in any
// spelling but the exact one StreamTransfer reads.
var ErrStreamPath = errors.New("file stream path is not in its exact form")

// AmbiguousStreamPath reports a request that Guacamole's container may route
// to the stream resource (the decoded, cleaned path is under
// <base>/api/session/tunnels/ and has a streams segment, in any case or with
// a path parameter) although StreamTransfer does not read it as a transfer:
// %33 for a digit, +3, %73treams, double slashes, a trailing slash, ";x"
// on any segment (/api;x/session/…).
// The gate refuses those, so a file is never served without its audit record.
func AmbiguousStreamPath(r *http.Request, base string) bool {
	if _, ok := StreamTransfer(r, base); ok {
		return false
	}
	// Path parameters are dropped from EVERY segment (the base, api, session
	// and tunnels ones too: the container ignores them when routing), then
	// the path is cleaned and matched.
	segs := strings.Split(strings.ToLower(r.URL.Path), "/")
	for i, seg := range segs {
		name, _, _ := strings.Cut(seg, ";")
		segs[i] = strings.TrimSpace(name)
	}
	clean := path.Clean("/" + strings.Join(segs, "/"))
	rest, ok := strings.CutPrefix(clean, strings.ToLower(base)+"/api/session/tunnels/")
	if !ok {
		return false
	}
	return slices.Contains(strings.Split(rest, "/"), "streams")
}

// StreamTransfer reports r as a Transfer when it is a stream request spelled
// exactly (POST or GET, no path parameter anywhere).
func StreamTransfer(r *http.Request, base string) (Transfer, bool) {
	dir := ""
	switch r.Method {
	case http.MethodPost:
		dir = Upload
	case http.MethodGet:
		dir = Download
	default:
		return Transfer{}, false
	}
	p := r.URL.EscapedPath()
	if strings.Contains(p, ";") || strings.Contains(strings.ToLower(p), "%3b") {
		return Transfer{}, false
	}
	rest, ok := strings.CutPrefix(p, base+"/api/session/tunnels/")
	if !ok {
		return Transfer{}, false
	}
	seg := strings.Split(rest, "/")
	if len(seg) != 4 || seg[0] == "" || seg[1] != "streams" || seg[3] == "" {
		return Transfer{}, false
	}
	idx, err := strconv.ParseUint(seg[2], 10, 31)
	if err != nil {
		return Transfer{}, false
	}
	tunnel, err1 := url.PathUnescape(seg[0])
	name, err2 := url.PathUnescape(seg[3])
	if err1 != nil || err2 != nil {
		return Transfer{}, false
	}
	return Transfer{Direction: dir, Tunnel: tunnel, Index: int(idx), Name: name}, true
}

// Body kinds of a request headed for Guacamole. The gate (which looks for
// token= and data=) and the proxy (which drops a stale token from a data=
// login) must agree on which bodies carry form fields, so both use BodyKind.
const (
	BodyNone    = iota // no body
	BodyForm           // application/x-www-form-urlencoded (any spelling, any parameters)
	BodyOpaque         // JSON (REST API) or octet-stream (tunnel writes, file streams): no form fields
	BodyRefused        // anything else (multipart, text, untyped, unparseable): never forwarded
)

// BodyKind classifies r's body by its media type, parsed the way a servlet
// container would (case-insensitive, parameters ignored).
func BodyKind(r *http.Request) int {
	if r.Body == nil || r.Body == http.NoBody || (r.ContentLength == 0 && len(r.TransferEncoding) == 0) {
		return BodyNone
	}
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			return BodyNone // a GET body is never read for parameters
		}
		return BodyRefused
	}
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil {
		return BodyRefused
	}
	switch mt {
	case "application/x-www-form-urlencoded":
		// Only a charset both sides decode identically (UTF-8 / ASCII); any
		// other charset or parameter could make Tomcat read other fields.
		for k, v := range params {
			if k != "charset" {
				return BodyRefused
			}
			switch strings.ToLower(v) {
			case "utf-8", "us-ascii":
			default:
				return BodyRefused
			}
		}
		return BodyForm
	case "application/json", "application/octet-stream":
		return BodyOpaque
	}
	return BodyRefused
}
