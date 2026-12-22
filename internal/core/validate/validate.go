// Package validate is CORE-9: the shared boundary validators.
//
// Contract: build a Collector, call the checks for each field (they record a
// FieldError with a JSON Pointer and stable code), then return c.Err() — nil
// when everything passed, else an apierr VALIDATION_FAILED listing every
// problem at once. Handlers never hand-roll field checks.
package validate

import (
	"net/mail"
	"net/netip"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/jchirayath/remotehound/internal/core/apierr"
)

// Collector accumulates field errors.
type Collector struct{ errs []apierr.FieldError }

// Add records an error for pointer (e.g. "/name").
func (c *Collector) Add(pointer, code, detail string) {
	c.errs = append(c.errs, apierr.FieldError{Pointer: pointer, Code: code, Detail: detail})
}

// Err returns nil or a VALIDATION_FAILED error.
func (c *Collector) Err() error {
	if len(c.errs) == 0 {
		return nil
	}
	return apierr.Validation(c.errs)
}

// Required fails on blank strings.
func (c *Collector) Required(p, v string) bool {
	if strings.TrimSpace(v) == "" {
		c.Add(p, "REQUIRED", "This field is required.")
		return false
	}
	return true
}

// MaxLen fails when v is longer than n characters.
func (c *Collector) MaxLen(p, v string, n int) bool {
	if utf8.RuneCountInString(v) > n {
		c.Add(p, "TOO_LONG", "Use at most "+itoa(n)+" characters.")
		return false
	}
	return true
}

// OneOf fails when v is not in allowed (empty v passes; combine with Required).
func (c *Collector) OneOf(p, v string, allowed ...string) bool {
	if v == "" {
		return true
	}
	for _, a := range allowed {
		if v == a {
			return true
		}
	}
	c.Add(p, "NOT_ALLOWED", "Must be one of: "+strings.Join(allowed, ", ")+".")
	return false
}

// Range fails when v is outside [lo, hi].
func (c *Collector) Range(p string, v, lo, hi int) bool {
	if v < lo || v > hi {
		c.Add(p, "OUT_OF_RANGE", "Must be between "+itoa(lo)+" and "+itoa(hi)+".")
		return false
	}
	return true
}

var nameRe = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._'()-]{0,63}$`)

// Name checks a human-facing object name (device, group).
func (c *Collector) Name(p, v string) bool {
	if !c.Required(p, v) {
		return false
	}
	if !nameRe.MatchString(v) {
		c.Add(p, "INVALID_NAME", "Use letters, numbers, spaces and . _ ' ( ) - (up to 64).")
		return false
	}
	return true
}

var hostnameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252}[A-Za-z0-9])?$`)

// HostnameOK reports whether v is a non-empty DNS-ish hostname (ASCII letters,
// digits, dots and hyphens only: safe inside a shell command).
func HostnameOK(v string) bool { return hostnameRe.MatchString(v) }

// serviceNameRe: a host name as CLIENT_PROTOCOL §14.1 allows it (labels of
// letters, digits and inner hyphens), at most 63 characters in all.
var serviceNameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

// privateV4 are the networks an extra service may forward to (ADR-0020):
// RFC 1918 and link-local. Loopback is written "localhost" by the client.
var privateV4 = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("169.254.0.0/16"),
}

// ServiceTarget reports whether host is a target an extra service may name
// (CLIENT_PROTOCOL §14.1): "localhost", a private or link-local IPv4 address,
// or a host name (which the device, not the server, resolves and checks).
// Anything that looks like an IPv4 address must be one of the private ones.
func ServiceTarget(host string) bool {
	if host == "localhost" {
		return true
	}
	if len(host) > 63 || !serviceNameRe.MatchString(host) {
		return false
	}
	for _, l := range strings.Split(host, ".") {
		if len(l) > 1 && l[0] == '0' && (l[1] == 'x' || l[1] == 'X') {
			return false // inet_aton reads 0x… as a number: 0x8.0x8.0x8.0x8 is 8.8.8.8
		}
	}
	last := host[strings.LastIndexByte(host, '.')+1:]
	if strings.Trim(last, "0123456789") != "" {
		return true // a name: its last label is not a number
	}
	a, err := netip.ParseAddr(host)
	if err != nil || !a.Is4() {
		return false
	}
	for _, p := range privateV4 {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// WebServiceTarget is ServiceTarget for the web kinds (http, https; ADR-0020
// §2): link-local addresses are refused as well, because 169.254.169.254 is
// the cloud metadata service on most clouds and its answers are credentials.
func WebServiceTarget(host string) bool {
	if !ServiceTarget(host) {
		return false
	}
	if a, err := netip.ParseAddr(host); err == nil && a.Is4() && linkLocalV4.Contains(a) {
		return false
	}
	return true
}

var linkLocalV4 = netip.MustParsePrefix("169.254.0.0/16")

// ServiceDomainSeparate reports whether domain (RH_SERVICE_DOMAIN) is a
// separate site from the console's host, so a device's web page never shares
// cookies, SameSite or HSTS with the console (ADR-0020 §2). Without a
// public-suffix list (ADR-0002) this approximates the registrable domain: it
// refuses the console's host itself, anything under it, its parent domain
// and anything under that, a parent of the console, and a domain with the
// same last two labels (three under a two-letter country code with a short
// second level such as co.uk). Both must be host names, not addresses.
func ServiceDomainSeparate(domain, console string) bool {
	d := strings.TrimSuffix(strings.ToLower(domain), ".")
	c := strings.TrimSuffix(strings.ToLower(console), ".")
	if !hostnameRe.MatchString(d) || strings.Count(d, ".") < 1 || strings.Contains(d, "..") {
		return false
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return false
	}
	if _, err := netip.ParseAddr(c); err == nil || c == "" || !strings.Contains(c, ".") {
		// A console on an address or a single label (development) shares no
		// registrable domain with a real one.
		return true
	}
	under := func(x, y string) bool { return x == y || strings.HasSuffix(x, "."+y) }
	if under(d, c) || under(c, d) {
		return false
	}
	if i := strings.IndexByte(c, '.'); i > 0 {
		if p := c[i+1:]; strings.Contains(p, ".") && under(d, p) {
			return false
		}
	}
	return site(d) != site(c)
}

// publicSecondLevel are second-level labels that are public suffixes under
// many two-letter country codes (co.uk, com.au, ac.jp…). Only these make the
// registrable domain three labels long; anything else fails closed to two, so
// svc.abc.de and rh.corp.abc.de count as one site.
var publicSecondLevel = map[string]bool{"co": true, "com": true, "net": true, "org": true, "gov": true, "edu": true, "ac": true,
	"or": true, "ne": true, "go": true, "gob": true, "nic": true, "mil": true, "ltd": true, "plc": true, "me": true, "sch": true}

// site approximates the registrable domain: the last two labels, or three
// when the top level is a two-letter country code and the second level is a
// known public one (example.co.uk, example.com.au).
func site(h string) string {
	l := strings.Split(h, ".")
	n := 2
	if len(l) >= 3 && len(l[len(l)-1]) == 2 && publicSecondLevel[l[len(l)-2]] {
		n = 3
	}
	if len(l) < n {
		return h
	}
	return strings.Join(l[len(l)-n:], ".")
}

// Hostname checks a DNS-ish hostname (empty passes).
func (c *Collector) Hostname(p, v string) bool {
	if v == "" || hostnameRe.MatchString(v) {
		return true
	}
	c.Add(p, "INVALID_HOSTNAME", "Use a hostname such as rh.example.com.")
	return false
}

// publicURLRe is the ONLY shape a public URL may have: it is substituted into
// the bootstrap scripts (inside PowerShell and sh string literals) and into
// the copy-paste one-liners, so it is a strict ASCII allow-list — no quotes
// of any kind (PowerShell also treats ‘ ’ ‚ ‛ “ ” „ as quotes), no spaces,
// no %, $, `, ?, #, @ or other non-ASCII.
var publicURLRe = regexp.MustCompile(`^(https?)://[A-Za-z0-9.-]+(:([0-9]{1,5}))?(/[A-Za-z0-9._~/-]*)?$`)

// PublicURL reports whether v is an acceptable public URL: https (http only
// when allowHTTP, i.e. development), a plain host[:port] and an optional
// path from the allow-list above.
func PublicURL(v string, allowHTTP bool) bool {
	m := publicURLRe.FindStringSubmatch(v)
	if m == nil || len(v) > 2048 || (m[1] == "http" && !allowHTTP) {
		return false
	}
	if m[3] != "" {
		n := 0
		for _, d := range m[3] {
			n = n*10 + int(d-'0')
		}
		if n < 1 || n > 65535 {
			return false
		}
	}
	return true
}

// PublicURL records INVALID_URL when v is not an acceptable public URL.
func (c *Collector) PublicURL(p, v string, allowHTTP bool) bool {
	if PublicURL(v, allowHTTP) {
		return true
	}
	c.Add(p, "INVALID_URL", "Use the https address people reach RemoteHound at, e.g. https://rh.example.com (letters, digits, . - / _ ~ only).")
	return false
}

// Email checks an address (empty passes).
func (c *Collector) Email(p, v string) bool {
	if v == "" {
		return true
	}
	a, err := mail.ParseAddress(v)
	if err != nil || a.Address != v || len(v) > 254 {
		c.Add(p, "INVALID_EMAIL", "Enter an email address such as ada@example.com.")
		return false
	}
	return true
}

var tagRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// Tags checks a tag list.
func (c *Collector) Tags(p string, tags []string) bool {
	if len(tags) > 20 {
		c.Add(p, "TOO_MANY", "Use at most 20 tags.")
		return false
	}
	for i, t := range tags {
		if !tagRe.MatchString(t) {
			c.Add(p+"/"+itoa(i), "INVALID_TAG", "Tags are lower-case letters, numbers and dashes (max 32).")
			return false
		}
	}
	return true
}

// CertFingerprint normalizes a SHA-256 certificate fingerprint: 64 hex
// digits, either run together or as 32 pairs joined by one consistent
// separator (':' as OpenSSL and FreeRDP print it, '-' as .NET's
// BitConverter does), any case, surrounding spaces ignored. It returns the
// lowercase ':'-joined form (what FreeRDP compares against) and false for
// anything else: no prefixes, no mixed separators, no other lengths.
func CertFingerprint(v string) (string, bool) {
	v = strings.TrimSpace(v)
	var hex string
	switch len(v) {
	case 64:
		hex = v
	case 95:
		sep := v[2]
		if sep != ':' && sep != '-' {
			return "", false
		}
		var b strings.Builder
		for i := 0; i < 32; i++ {
			if i > 0 && v[i*3-1] != sep {
				return "", false
			}
			b.WriteString(v[i*3 : i*3+2])
		}
		hex = b.String()
	default:
		return "", false
	}
	var out strings.Builder
	for i := 0; i < 64; i++ {
		c := hex[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
		case c >= 'A' && c <= 'F':
			c += 'a' - 'A'
		default:
			return "", false
		}
		if i > 0 && i%2 == 0 {
			out.WriteByte(':')
		}
		out.WriteByte(c)
	}
	return out.String(), true
}

// ID checks an opaque id with the given prefix (empty passes).
func (c *Collector) ID(p, v, prefix string) bool {
	if v == "" {
		return true
	}
	if !strings.HasPrefix(v, prefix+"_") || len(v) > 64 {
		c.Add(p, "INVALID_ID", "Pick an existing item.")
		return false
	}
	return true
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
