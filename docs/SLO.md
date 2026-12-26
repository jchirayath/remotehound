# Service level objectives (REL-1)

| SLI | Measure | Target (monthly) |
|---|---|---|
| Sign-in and UI availability | `http_server_request_duration_seconds_count` for `GET /api/v1/me`, non-5xx ratio | 99.5 % |
| Connect success | `POST /api/v1/devices/{id}/connect` non-5xx ratio (409 offline excluded — that is the device) | 99 % |
| Connect latency | p95 of the same route | < 300 ms |
| Public link limits (ADR-0020 §5) | `remotehound_publiclink_requests_total{outcome}`: proxied, banner, continued, unknown, rate_limited, busy, cross_origin, bad_key, service_worker | 60 requests a minute per address and link, 20 at once per link, 10 MiB bodies (bounds, not targets) |
| Device web page overhead (ADR-0020) | p95 of `http_server_request_duration_seconds{http_route="WEB"}` minus the device's own time; watch `remotehound_webproxy_requests_total{outcome="upstream_error"}` for pages that do not answer | < 20 ms to first byte (budget, not yet measured separately) |
| Tunnel freshness | devices online / devices seen in the last 24 h | ≥ 95 % |

Alerts fire on **error-budget burn rate** (fast: 14× over 1 h; slow: 6× over 6 h), never on single errors.
The exceptions are failures that lose data rather than availability, which alert on any increase (OBSERVABILITY.md, LOG-9):
`increase(remotehound_audit_write_failures_total[5m]) > 0` (a gap in the audit trail) and
`increase(remotehound_store_persist_failures_total[5m]) > 0` (changes refused because state.json cannot be written).
When the monthly budget is spent, reliability work takes priority (REL-2).
