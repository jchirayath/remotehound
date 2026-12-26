# ADR-0022 — Guacamole on a host name of its own (optional)

Status: **accepted** (2026-12-26, owner decision). Built behind `RH_GUAC_HOST`; unset, nothing changes.

## Context
Guacamole's web app (AngularJS, served by RemoteHound's `/guacamole` proxy) runs on the console's origin under a
relaxed CSP (`unsafe-eval`, inline styles). A script injection in it would run with the console user's cookie and
CSRF token, so it could call RemoteHound's API as that person (THREAT_MODEL R3). Moving it to another origin removes
that reach; the question was how to sign the browser in there without sharing the console's cookie.

## Decision
1. **Optional key** `RH_GUAC_HOST` (host name, https). Not the console's name (another port is not enough: cookies
   ignore ports), not under `RH_SERVICE_DOMAIN`. A separate registrable domain is strongest; a sibling name works.
2. **The console serves no Guacamole content.** `GET /guacamole/…` page loads on the console redirect (302) to the
   same path and query on the Guacamole host, tagged `rh_s=<hash of the console session ID>`; Guacamole's API and
   tunnel paths on the console are 404, and the console's strict CSP covers `/guacamole/` too.
3. **The Guacamole host serves only Guacamole** (`<GuacPath>/…`) and its handoff route; everything else is 404 with
   `default-src 'none'; frame-ancestors 'none'`. Guacamole's own responses keep the proxy's CSP
   (`frame-ancestors 'self'`, `X-Frame-Options: SAMEORIGIN`); all responses carry
   `Cross-Origin-Resource-Policy: same-origin`, COOP, nosniff and `no-referrer`.
4. **Handoff** (`internal/guac/host.go`), the same shape as ADR-0021 5a for web pages:
   1. The Guacamole host, asked for a page by a browser it has no sign-in for (or one tagged by another console
      session), stores where it was going under a one-time code (60 s, in memory; at most 4 waiting per client
      address or IPv6 /64, and 10,000 in all, the oldest dropped rather than a refusal; its own per-address
      limiter) and sets a per-handoff hop cookie
      (`__Host-rh_guac_hop_<hash>`, a nonce); 303 to the console's `GET /auth/guacamole?c=`.
   2. The console spends the code. The browser's own console session is the one signed in; if the redirect was
      tagged, only that same console session may confirm it. It mints a token: sealed with the secrets module
      (AES-256-GCM, AAD `guacamole-handoff:<host>`), fields audience, console session ID, expiry (60 s) and a nonce
      recorded in memory; 303 to `https://<host>/__remotehound/guacamole?token=`.
   3. The Guacamole host opens the token and spends its nonce on arrival, before any other check (single use,
      also under concurrency; a token from before a restart is unknown),
      checks audience, expiry, session ID and the hop cookie (the browser that started step 1), then the console
      session's liveness, and sets the sign-in cookie `__Host-rh_guac` (random handle to an in-memory sign-in;
      HttpOnly, Secure, SameSite=Lax, at most 1 h). One `session.guacamole_handoff` audit record either way.
   The browser keeps the URL fragment (`#/client/…`) across every redirect, so the connect link still opens the
   connection.
5. **Every request on the Guacamole host re-checks the console session** the sign-in came from: user present and
   enabled, same session generation (Sign out and every access change bump it), held by the sign-in ledger
   (ADR-0018), idle and absolute limits from Settings (absolute from the console sign-in; behind a sign-in proxy,
   which RemoteHound does not time, from the sign-in's own handoff; idle from its last request, an open tunnel
   counting as use). A failed re-check, at a request or in the expiry job's sweep, ends the sign-in **and the
   Guacamole sessions opened through it** (`session.guacamole_expired`, attr via guacamole_host); behind a proxy
   those are bound to the console session and this sign-in, so one browser's end does not close another's
   desktops. Past its 1 h cap a sign-in whose console session still holds stops signing anything in: its desktops
   keep running and the next page load hands off again through the console, silently; the new sign-in in that
   browser, for the same console session, inherits the binding ID. The start time is kept on the server, not in
   the browser: every sign-in of one console session (behind a proxy, of the person's sign-in generation, shared
   by all their browsers) belongs to one lineage, whose start is its first handoff, so a browser that loses or
   clears its cookie and hands off again does not restart the limits. A lineage is dropped only once no sign-in
   uses it and it is past the limits (or on Sign out / access change); the next handoff then starts a new one.
   The sign-in cookie's Max-Age (2 h) covers the time the server keeps a capped sign-in. The binding's
   start is what `guac.Sessions` holds as the issue time of those Guacamole sessions, so the expiry job applies
   the absolute limit from it and the idle limit from their last use (an open tunnel counts as use) even after
   every sign-in of the binding is gone (replaced, evicted, or forgotten an hour after its cap). The request then carries that
   session as its actor, so
   `guacGate`, `guac.Sessions`, the expiry job and revocation work unchanged. Non-navigation requests must be
   same-origin (`svcproxy.SameOrigin`): the cookie is Lax and a sibling name's page could otherwise post with it.
6. **SameSite=Lax, not Strict:** the sign-in arrives by a top-level redirect from the console, which may be another
   site; Strict cookies would not be sent on the navigation that follows.

## Consequences
- An injection in Guacamole's app reaches only what the Guacamole host allows: Guacamole's API with the person's own
  Guacamole tokens. It cannot read the console's cookie, CSRF token or API answers (another origin, no CORS), and
  mutations need `X-CSRF-Token`, which it cannot read. On a sibling name it can still send the console's
  `SameSite=Lax` cookie on same-site GETs (no response readable); a separate registrable domain removes that.
- Clipboard permission (Chrome/Edge) is granted to the Guacamole host, not the console.
- Sign out cannot clear Guacamole's `localStorage` on the other origin; the server revokes the tokens (as before)
  and the sign-in there fails its next check.
- A restart ends every sign-in on the Guacamole host (as it ends every tunnel); the next page load hands off again.
- Two more redirects per Connect when the browser has no sign-in there yet; none afterwards.
- Behind a sign-in proxy (`RH_AUTH_MODE=proxy`) the console's hop is behind the proxy as usual; the Guacamole host
  must not be (the handoff is its sign-in). Each hourly re-handoff goes through the proxy-gated console, so the
  proxy's own session ending stops new sign-ins within the hour.
- A Guacamole tab open more than an hour whose app then makes an HTTP request (a file transfer, a reconnect)
  gets 401 for it; reloading the tab hands off again. The open desktop's WebSocket is not affected.
- Redirect `Location` headers carry the connect blob and the handoff values; the bundled Caddy masks them in its
  logs (`resp_headers>Location` in `rh_log_filter`). The final hop to `/guacamole/?data=` cannot avoid the URL:
  Guacamole's page reads the blob from it.
