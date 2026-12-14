// Package notify sends e-mail notifications to admins (ADR-0008): one e-mail
// per event for new devices and firewall changes, and a rate-limited security
// digest (refused knocks, wrong enrollment codes, failed sign-ins, blocked
// traffic) so a flood or DDoS never becomes an e-mail flood.
//
// Events arrive through the audit log's subscriber (every state change is
// already audited), plus counters the firewall keeps for traffic that is
// deliberately not audited (junk knocks).
package notify

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"time"
)

// Mailer sends one e-mail to one recipient: a plain-text body and, when
// htmlBody is set, an HTML alternative.
type Mailer interface {
	Send(ctx context.Context, to, subject, body, htmlBody string) error
}

// SMTP is the real mailer: authenticated submission with TLS always
// required — STARTTLS on 587 (or any port but 465), implicit TLS on 465.
type SMTP struct {
	Host     string
	Port     int
	User     string
	Password string
	From     string         // "RemoteHound <remotehound@example.com>"
	RootCAs  *x509.CertPool // tests only
	Timeout  time.Duration
}

// ResolvePassword returns value, or the trimmed contents of file when value
// is empty. (The SMTP password is the one secret core/secrets does not hold
// yet; see ADR-0008.)
func ResolvePassword(value, file string) (string, error) {
	if value != "" || file == "" {
		return value, nil
	}
	b, err := os.ReadFile(file) // #nosec G304 -- operator-configured secret file
	if err != nil {
		return "", fmt.Errorf("RH_SMTP_PASSWORD_FILE: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// headerSafe refuses CR/LF (header injection) and over-long values.
func headerSafe(s string) bool { return !strings.ContainsAny(s, "\r\n") && len(s) <= 998 }

// Message builds the RFC 5322 message: plain text, or multipart/alternative
// (text + HTML) when htmlBody is set. Exported for tests.
func Message(from, to, subject, body, htmlBody string, now time.Time) ([]byte, error) {
	if !headerSafe(from) || !headerSafe(to) || !headerSafe(subject) {
		return nil, errors.New("header contains a line break")
	}
	fa, err := mail.ParseAddress(from)
	if err != nil {
		return nil, fmt.Errorf("from: %w", err)
	}
	if _, err := mail.ParseAddress(to); err != nil {
		return nil, fmt.Errorf("to: %w", err)
	}
	id := make([]byte, 12)
	_, _ = rand.Read(id)
	domain := fa.Address[strings.LastIndex(fa.Address, "@")+1:]
	var b strings.Builder
	b.WriteString("From: " + from + "\r\n")
	b.WriteString("To: " + to + "\r\n")
	b.WriteString("Subject: " + mimeHeader(subject) + "\r\n")
	b.WriteString("Date: " + now.Format(time.RFC1123Z) + "\r\n")
	b.WriteString("Message-ID: <" + hex.EncodeToString(id) + "@" + domain + ">\r\n")
	b.WriteString("Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\n")
	// Dot-stuffing is net/smtp's job (its DATA writer does it); lines here are
	// only normalized to CRLF.
	if htmlBody == "" {
		b.WriteString("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n")
		writeCRLF(&b, body)
		return []byte(b.String()), nil
	}
	// text/plain first, text/html last: clients show the last part they can.
	boundary := "rh-" + hex.EncodeToString(id)
	b.WriteString("Content-Type: multipart/alternative; boundary=\"" + boundary + "\"\r\n\r\n")
	b.WriteString("--" + boundary + "\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n")
	writeCRLF(&b, body)
	// HTML lines can pass SMTP's 998-octet limit: quoted-printable wraps them.
	b.WriteString("--" + boundary + "\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	var qp strings.Builder
	w := quotedprintable.NewWriter(&qp)
	_, _ = w.Write([]byte(htmlBody))
	_ = w.Close()
	writeCRLF(&b, qp.String())
	b.WriteString("--" + boundary + "--\r\n")
	return []byte(b.String()), nil
}

func writeCRLF(b *strings.Builder, s string) {
	for _, line := range strings.Split(strings.TrimSuffix(strings.ReplaceAll(s, "\r\n", "\n"), "\n"), "\n") {
		b.WriteString(line + "\r\n")
	}
}

// mimeHeader encodes a non-ASCII subject (RFC 2047).
func mimeHeader(s string) string { return mime.QEncoding.Encode("utf-8", s) }

// Send implements Mailer.
func (m *SMTP) Send(ctx context.Context, to, subject, body, htmlBody string) error {
	msg, err := Message(m.From, to, subject, body, htmlBody, time.Now())
	if err != nil {
		return err
	}
	timeout := m.Timeout
	if timeout == 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addr := net.JoinHostPort(m.Host, strconv.Itoa(m.Port))
	tlsCfg := &tls.Config{ServerName: m.Host, MinVersion: tls.VersionTLS12, RootCAs: m.RootCAs}
	d := net.Dialer{}
	var conn net.Conn
	if m.Port == 465 {
		conn, err = (&tls.Dialer{NetDialer: &d, Config: tlsCfg}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("smtp connect %s: %w", addr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	c, err := smtp.NewClient(conn, m.Host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("smtp greeting: %w", err)
	}
	defer c.Close()
	if m.Port != 465 {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("smtp: the server does not offer STARTTLS; refusing to send in clear text")
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("smtp starttls: %w", err)
		}
	}
	if m.User != "" {
		if err := c.Auth(smtp.PlainAuth("", m.User, m.Password, m.Host)); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}
	fa, _ := mail.ParseAddress(m.From)
	ta, _ := mail.ParseAddress(to)
	if err := c.Mail(fa.Address); err != nil {
		return fmt.Errorf("smtp mail from: %w", err)
	}
	if err := c.Rcpt(ta.Address); err != nil {
		return fmt.Errorf("smtp rcpt: %w", err)
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		return fmt.Errorf("smtp write: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp end of data: %w", err)
	}
	return c.Quit()
}
