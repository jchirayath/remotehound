package notify

import (
	"fmt"
	"github.com/jchirayath/remotehound/internal/geo"
	"html"
	"regexp"
	"strings"
)

// Every notification is a message: a kind (which sets its color, icon and
// badge), a title, a lead sentence, label/value facts, optional list items, an
// optional callout and one action link. It renders three ways: the subject,
// plain text (chat channels and the text/plain part) and HTML (the email's
// text/html part), so a knock, a new device and a notice look different at a
// glance in the inbox and in the message.

// kind is how one family of notifications looks. Colors are the light/dark
// semantic design tokens (design/tokens; TestMailPaletteMatchesTokens keeps
// them in step): strong = the strip and button, sub/onSub = badge and callout.
type kind struct {
	label, icon        string
	strong, sub, onSub string // light
	darkSub, darkOnSub string // dark (clients that honor prefers-color-scheme)
	token              string // status token family, for the test
}

const (
	kindDevice       = "device"        // a new device joined or was created
	kindAddress      = "address"       // a device connected from a new address
	kindPasskeyLogin = "passkey_login" // a device turned on SSH sign-in with a passkey
	kindPasskey      = "passkey"       // a passkey was added to an account
	kindTerminal     = "terminal"      // an SSH key was added or terminal access opened (ADR-0020 §4)
	kindPublicLink   = "public_link"   // a device's web page was shared with a public link (ADR-0020 §5)
	kindWebCert      = "web_cert"      // a device's https page presented another certificate (ADR-0021 5b)
	kindKnock        = "knock"         // a knock command opened an address, or was created
	kindFirewall     = "firewall"      // allowlist changes
	kindSecurity     = "security"      // the security digest
	kindTask         = "task"          // a device task failed
	kindHealth       = "health"        // devices newly critical
	kindOnline       = "online"        // a watched device came online
	kindOffline      = "offline"       // a watched device went offline
	kindPosture      = "posture"       // a device was quarantined (ADR-0015)
	kindIntegrity    = "integrity"     // a sign that the server's secrets or files are misused (ADR-0018)
	kindNotice       = "notice"        // tests and anything else
	kindAccount      = "account"       // a role changed at sign-in; the daily sign-in digest
	kindCloned       = "cloned"        // a passkey's signature counter went backwards
	kindLinkMisuse   = "link_misuse"   // a web-page link used by a browser that is not its owner's
	kindRollout      = "rollout"       // an automatic client update rollout paused itself (ADR-0023)
)

var (
	success = kind{strong: "#15803D", sub: "#EFFDF4", onSub: "#166534", darkSub: "#052E16", darkOnSub: "#86EFAC", token: "status.success"}
	warning = kind{strong: "#B45309", sub: "#FFF8EB", onSub: "#92400E", darkSub: "#3D1A04", darkOnSub: "#FCD34D", token: "status.warning"}
	danger  = kind{strong: "#B91C1C", sub: "#FEF2F2", onSub: "#7F1D1D", darkSub: "#3B0A0D", darkOnSub: "#FCA5A5", token: "status.danger"}
	info    = kind{strong: "#1D4ED8", sub: "#EFF6FF", onSub: "#1E40AF", darkSub: "#13204A", darkOnSub: "#93C5FD", token: "status.info"}
)

func withLabel(k kind, label, icon string) kind { k.label, k.icon = label, icon; return k }

var kinds = map[string]kind{
	kindDevice:       withLabel(success, "New device", "🖥️"),
	kindAddress:      withLabel(info, "New address", "📍"),
	kindPasskeyLogin: withLabel(info, "Passkey sign-in", "🔑"),
	kindPasskey:      withLabel(warning, "Passkey added", "🔑"),
	kindTerminal:     withLabel(warning, "Terminal access", "🔑"),
	kindPublicLink:   withLabel(warning, "Public link", "🔗"),
	kindWebCert:      withLabel(warning, "Certificate changed", "🔏"),
	kindKnock:        withLabel(warning, "Knock", "🔓"),
	kindFirewall:     withLabel(warning, "Firewall", "🛡️"),
	kindSecurity:     withLabel(danger, "Security alert", "🚨"),
	kindTask:         withLabel(warning, "Task failed", "⚙️"),
	kindHealth:       withLabel(danger, "Device health", "🩺"),
	kindOnline:       withLabel(success, "Online", "🟢"),
	kindOffline:      withLabel(danger, "Offline", "🔴"),
	kindPosture:      withLabel(danger, "At risk", "⚠️"),
	kindIntegrity:    withLabel(danger, "Integrity", "🛑"),
	kindNotice:       withLabel(info, "Notice", "ℹ️"),
	kindAccount:      withLabel(warning, "Account", "👤"),
	kindCloned:       withLabel(danger, "Passkey warning", "🔑"),
	kindLinkMisuse:   withLabel(danger, "Link misuse", "🔗"),
	kindRollout:      withLabel(warning, "Updates paused", "⏸️"),
}

// Neutral tokens (light, dark): surface.raised, surface.base, text.primary,
// text.muted, text.link, border.default, brand.primary.
const (
	cPage, cPageDark     = "#F5F7FA", "#0A0F1A"
	cCard, cCardDark     = "#FFFFFF", "#101624"
	cText, cTextDark     = "#101624", "#F5F7FA"
	cMuted, cMutedDark   = "#48536A", "#8A96AB"
	cLink, cLinkDark     = "#24478A", "#8FAEDF"
	cBorder, cBorderDark = "#D9DFE9", "#1E2638"
	cBrand               = "#24478A"
	cOnStrong            = "#FFFFFF"
)

type fact struct{ label, value string }

// item is one list line (digests), with an optional link.
type item struct{ text, url string }

type message struct {
	kind   string
	title  string // subject without the prefix; may hold {{DEVICE}}
	lead   string
	facts  []fact
	items  []item
	note   string // callout: what to do if this is not expected
	action string // button label
	url    string // button target (may start with {{URL}})
	after  string // closing paragraph (digests)
	owner  string // also sent to this address, whatever its owner opted out of
	// ownerID: like owner, a user ID whose address is looked up at send time
	// (Notifier.UserEmail), for events whose actor is not the person affected.
	ownerID string
	geo     bool // a fact holds an IP location: credit DB-IP (its license asks for it)
}

func (m message) k() kind {
	if k, ok := kinds[m.kind]; ok {
		return k
	}
	return kinds[kindNotice]
}

// factOf drops empty values (the same rule the plain-text bodies always had).
func factOf(label string, v any) []fact {
	s := strings.TrimSpace(fmt.Sprint(v))
	if v == nil || s == "" || s == "<nil>" || s == "[]" {
		return nil
	}
	return []fact{{label, s}}
}

func facts(fs ...[]fact) []fact {
	var out []fact
	for _, f := range fs {
		out = append(out, f...)
	}
	return out
}

// fill replaces the send-time placeholders in every field. A fact whose value
// comes out empty (a resource that no longer resolves to anything) is dropped.
func (m message) fill(r func(string) string) message {
	m.title, m.lead, m.note, m.url, m.after = r(m.title), r(m.lead), r(m.note), r(m.url), r(m.after)
	fs := make([]fact, 0, len(m.facts))
	for _, f := range m.facts {
		if v := strings.TrimSpace(r(f.value)); v != "" {
			fs = append(fs, fact{f.label, v})
		}
	}
	m.facts = fs
	is := make([]item, len(m.items))
	for i, it := range m.items {
		is[i] = item{r(it.text), r(it.url)}
	}
	m.items = is
	return m
}

// resRefRE matches {{RES:<kind>:<id>}}: a resource described at send time
// (device, group, knock command, firewall entry), like {{DEVICE}} for the
// message's own resource.
var resRefRE = regexp.MustCompile(`\{\{RES:([a-z_]+:[A-Za-z0-9_.\-]+)\}\}`)

// resRef is a placeholder for resource kind:id, or "" (fact dropped) when id
// is empty or not a plain ID.
func resRef(kind string, id any) string {
	s, _ := id.(string)
	r := kind + ":" + s
	if s == "" || resRefRE.FindString("{{RES:"+r+"}}") != "{{RES:"+r+"}}" {
		return ""
	}
	return "{{RES:" + r + "}}"
}

// subject: the kind's icon first, so the inbox list shows what it is.
func (m message) subject() string { return m.k().icon + " [RemoteHound] " + m.title }

// text is the plain-text body (channels and the text/plain part).
func (m message) text() string {
	var b strings.Builder
	b.WriteString(m.lead + "\n")
	if len(m.facts) > 0 {
		b.WriteString("\n")
		for _, f := range m.facts {
			b.WriteString(f.label + ": " + f.value + "\n")
		}
	}
	if len(m.items) > 0 {
		b.WriteString("\n")
		for _, it := range m.items {
			b.WriteString("- " + it.text + "\n")
			if it.url != "" {
				b.WriteString("  " + it.url + "\n")
			}
		}
	}
	if m.note != "" {
		b.WriteString("\n" + m.note + "\n")
	}
	if m.url != "" {
		label := m.action
		if label == "" {
			label = "Open"
		}
		b.WriteString("\n" + label + ": " + m.url + "\n")
	}
	if m.after != "" {
		b.WriteString("\n" + m.after + "\n")
	}
	if m.geo {
		b.WriteString("\nLocations are approximate. " + geo.Credit + " (" + geo.CreditURL + ").\n")
	}
	return b.String()
}

// html renders the email. Table layout and inline styles (what mail clients
// honor); every value is escaped — device names and addresses come from
// devices and the network.
func (m message) html(footer, footerURL string) string {
	k := m.k()
	e := html.EscapeString
	var b strings.Builder
	b.WriteString(`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
		`<meta name="color-scheme" content="light dark"><meta name="supported-color-schemes" content="light dark"><title>` + e(m.title) + `</title><style>` +
		`@media (prefers-color-scheme: dark){.rh-page{background:` + cPageDark + `!important}.rh-card{background:` + cCardDark + `!important;border-color:` + cBorderDark + `!important}` +
		`.rh-text{color:` + cTextDark + `!important}.rh-muted{color:` + cMutedDark + `!important}.rh-link{color:` + cLinkDark + `!important}` +
		`.rh-sub{background:` + k.darkSub + `!important;color:` + k.darkOnSub + `!important}.rh-facts{background:` + cPageDark + `!important}.rh-rule{border-color:` + cBorderDark + `!important}}` +
		`</style></head>`)
	b.WriteString(`<body class="rh-page" style="margin:0;padding:0;background:` + cPage + `">`)
	// Preheader: the inbox preview line.
	b.WriteString(`<div style="display:none;max-height:0;overflow:hidden;opacity:0">` + e(m.lead) + `</div>`)
	b.WriteString(`<table role="presentation" width="100%" cellpadding="0" cellspacing="0" class="rh-page" style="background:` + cPage + `"><tr><td align="center" style="padding:24px 12px">`)
	b.WriteString(`<table role="presentation" width="600" cellpadding="0" cellspacing="0" class="rh-card" style="width:100%;max-width:600px;background:` + cCard +
		`;border:1px solid ` + cBorder + `;border-radius:12px;overflow:hidden;font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif">`)
	b.WriteString(`<tr><td style="background:` + k.strong + `;height:8px;line-height:8px;font-size:0">&nbsp;</td></tr>`)
	// Brand line and the kind's badge.
	b.WriteString(`<tr><td style="padding:20px 28px 0"><table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>` +
		`<td style="font-size:14px;font-weight:700;color:` + cBrand + `" class="rh-link">RemoteHound</td>` +
		`<td align="right"><span class="rh-sub" style="display:inline-block;padding:4px 12px;border-radius:999px;font-size:12px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;background:` +
		k.sub + `;color:` + k.onSub + `">` + k.icon + ` ` + e(k.label) + `</span></td></tr></table></td></tr>`)
	b.WriteString(`<tr><td style="padding:16px 28px 0"><h1 class="rh-text" style="margin:0;font-size:22px;line-height:1.3;color:` + cText + `">` + e(m.title) + `</h1>` +
		`<p class="rh-muted" style="margin:10px 0 0;font-size:15px;line-height:1.55;color:` + cMuted + `">` + e(m.lead) + `</p></td></tr>`)
	if len(m.facts) > 0 {
		b.WriteString(`<tr><td style="padding:20px 28px 0"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" class="rh-facts" style="background:` + cPage +
			`;border-left:4px solid ` + k.strong + `;border-radius:6px">`)
		for i, f := range m.facts {
			pad := "10px 16px 0"
			if i == len(m.facts)-1 {
				pad = "10px 16px 10px"
			}
			b.WriteString(`<tr><td class="rh-muted" valign="top" style="padding:` + pad + `;width:34%;font-size:13px;color:` + cMuted + `">` + e(f.label) + `</td>` +
				`<td class="rh-text" valign="top" style="padding:` + pad + `;font-size:14px;font-weight:600;color:` + cText + `;word-break:break-word">` + e(f.value) + `</td></tr>`)
		}
		b.WriteString(`</table></td></tr>`)
	}
	if len(m.items) > 0 {
		b.WriteString(`<tr><td style="padding:16px 28px 0"><ul class="rh-text" style="margin:0;padding-left:20px;font-size:14px;line-height:1.6;color:` + cText + `">`)
		for _, it := range m.items {
			b.WriteString(`<li style="margin:0 0 6px">` + e(it.text))
			if it.url != "" {
				b.WriteString(` — <a class="rh-link" href="` + e(it.url) + `" style="color:` + cLink + `">open</a>`)
			}
			b.WriteString(`</li>`)
		}
		b.WriteString(`</ul></td></tr>`)
	}
	if m.note != "" {
		b.WriteString(`<tr><td style="padding:16px 28px 0"><div class="rh-sub" style="padding:12px 16px;border-radius:8px;font-size:14px;line-height:1.5;background:` +
			k.sub + `;color:` + k.onSub + `">` + e(m.note) + `</div></td></tr>`)
	}
	if m.url != "" {
		label := m.action
		if label == "" {
			label = "Open RemoteHound"
		}
		b.WriteString(`<tr><td style="padding:24px 28px 0"><table role="presentation" cellpadding="0" cellspacing="0"><tr><td style="border-radius:8px;background:` + k.strong + `">` +
			`<a href="` + e(m.url) + `" style="display:inline-block;padding:12px 24px;min-height:20px;font-size:15px;font-weight:700;color:` + cOnStrong + `;text-decoration:none;border-radius:8px">` +
			e(label) + ` →</a></td></tr></table></td></tr>`)
	}
	if m.after != "" {
		b.WriteString(`<tr><td style="padding:16px 28px 0"><p class="rh-muted" style="margin:0;font-size:13px;line-height:1.5;color:` + cMuted + `">` + e(m.after) + `</p></td></tr>`)
	}
	b.WriteString(`<tr><td style="padding:24px 28px 24px"><div class="rh-rule" style="border-top:1px solid ` + cBorder + `;padding-top:14px"><p class="rh-muted" style="margin:0;font-size:12px;line-height:1.5;color:` + cMuted + `">` +
		e(footer))
	if footerURL != "" {
		b.WriteString(` <a class="rh-link" href="` + e(footerURL) + `" style="color:` + cLink + `">Notification settings</a>`)
	}
	if m.geo {
		b.WriteString(`<br>Locations are approximate. <a class="rh-link" href="` + e(geo.CreditURL) + `" style="color:` + cLink + `">` + e(geo.Credit) + `</a>`)
	}
	b.WriteString(`</p></div></td></tr></table></td></tr></table></body></html>`)
	return b.String()
}
