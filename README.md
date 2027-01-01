# external-dns-opnsense-webhook

[external-dns](https://github.com/kubernetes-sigs/external-dns) webhook
provider for OPNsense Unbound host overrides. Built on the shape of
[external-dns-unifi-webhook](https://github.com/home-operations/external-dns-unifi-webhook);
see `NOTICE`.

## What it does

- Manages A, AAAA and TXT host overrides under the domains you configure, so
  external-dns's TXT registry and `policy: sync` work: removed workloads remove
  their records.
- Reads the override table in pages and never returns a partial table.
- Writes TXT registry rows before data rows and removes them after, so a
  failure part-way never leaves a record unowned.
- Applies configuration with `service/reconfigure` only when something changed,
  and repairs a failed reconfigure on the next read or at startup.
- Refuses to delete a row that has hand-made aliases attached, and never writes
  CNAME or wildcard records (see [Limitations](#limitations-v1)).

The full design, including the read-consistency rules and the apply invariants,
is in [`docs/design.md`](docs/design.md).

## Deploy with the external-dns chart

```yaml
fullnameOverride: opnsense-dns
provider:
  name: webhook
  webhook:
    image:
      repository: ghcr.io/lukeevanstech/external-dns-opnsense-webhook
      tag: 0.1.2 # pin a release
    env:
      - name: OPNSENSE_HOST
        value: https://fw.example.com
      - name: OPNSENSE_API_KEY
        valueFrom:
          secretKeyRef:
            name: opnsense-dns-secret
            key: api-key
      - name: OPNSENSE_API_SECRET
        valueFrom:
          secretKeyRef:
            name: opnsense-dns-secret
            key: api-secret
      - name: OPNSENSE_DOMAINS
        value: example.com,internal.example.com
      - name: OPNSENSE_TXT_OWNER_ID # same as txtOwnerId below
        value: main
      - name: OPNSENSE_TXT_PREFIX # same as txtPrefix below
        value: k8s.main.%{record_type}-
    livenessProbe:
      httpGet:
        path: /healthz
        port: http-webhook
      initialDelaySeconds: 10
      timeoutSeconds: 5
    readinessProbe:
      httpGet:
        path: /readyz
        port: http-webhook
      initialDelaySeconds: 10
      timeoutSeconds: 5
deploymentStrategy:
  type: Recreate
terminationGracePeriodSeconds: 180
policy: sync
registry: txt
txtOwnerId: main
txtPrefix: k8s.main.%{record_type}-
sources:
  - gateway-httproute
  - service
domainFilters:
  - example.com
  - internal.example.com
extraArgs:
  - --webhook-provider-read-timeout=30s
  - --webhook-provider-write-timeout=180s
serviceMonitor:
  enabled: true
```

If you enable the `crd` source and include TXT in the managed record types,
grant write access to `DNSEndpoint` objects only to trusted writers. Using the
TXT registry alone does not enable management of source TXT records.

The chart maps `http-webhook` to container port 8080, which is this image's
health and metrics listener; the webhook API on 8888 binds to loopback and is
reached by external-dns inside the pod.

## OPNsense side

API user privileges: `Services: Unbound DNS: Edit Host and Domain Override`,
`Services: Unbound (MVC)`, `Status: DNS Overview`. Tested against OPNsense
26.7.

## Configuration

Environment only, parsed with `caarlos0/env/v11` and validated at startup: a
bad value exits non-zero before either listener is bound.

| Var                                                                                                   | Default                        | Notes                                                                                                                                                                                                                      |
| ----------------------------------------------------------------------------------------------------- | ------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `OPNSENSE_HOST`                                                                                       | required                       | Scheme and host, for example `https://fw.example.com`. A path is rejected; a trailing slash is stripped.                                                                                                                   |
| `OPNSENSE_API_KEY` / `OPNSENSE_API_SECRET`                                                            | required                       | `notEmpty,unset`: cleared from the process's own environment after parsing (they are never logged). Sent as HTTP basic auth.                                                                                               |
| `OPNSENSE_DOMAINS`                                                                                    | required, comma list           | Used twice: returned as the negotiated `DomainFilter` on `GET /`, and as the split boundary for FQDN to hostname plus domain. Lower-cased and trailing dots trimmed at load; duplicates are rejected.                      |
| `OPNSENSE_SKIP_TLS_VERIFY`                                                                            | `false`                        | Deliberately not the UniFi default. `true` logs a WARN.                                                                                                                                                                    |
| `OPNSENSE_CA_CERT`                                                                                    | empty                          | PEM bundle path; wins over skip-verify. TLS 1.2 minimum.                                                                                                                                                                   |
| `OPNSENSE_ADD_PTR`                                                                                    | `false`                        | Value of `addptr` on every managed A/AAAA row.                                                                                                                                                                             |
| `OPNSENSE_OWNER_MARKER`                                                                               | `external-dns`                 | Written into `description` on every managed row, for operators filtering the grid and for the startup served-state check. Never used for ownership decisions.                                                              |
| `OPNSENSE_TXT_OWNER_ID`                                                                               | empty                          | external-dns's `--txt-owner-id`. Set it to remove registry rows whose data is gone ([below](#registry-rows-without-data)). Empty: such rows are left alone.                                                                |
| `OPNSENSE_TXT_PREFIX`                                                                                 | empty                          | external-dns's `--txt-prefix`, written the same way, `%{record_type}` included. Rejected without `OPNSENSE_TXT_OWNER_ID`.                                                                                                  |
| `OPNSENSE_PAGE_SIZE`                                                                                  | `150`                          | `rowCount` per `searchHostOverride` page. 1 to 500.                                                                                                                                                                        |
| `OPNSENSE_READ_ATTEMPTS`                                                                              | `3`                            | Full re-reads allowed when a paginated read is inconsistent. At least 1.                                                                                                                                                   |
| `OPNSENSE_APPLY_WORKERS`                                                                              | `1`                            | Goroutines converging names in one apply phase, 1 to 32. Orchestration only: firewall writes are always serialised, as OPNsense's config save is unsafe under concurrent writes (2026-09-15 cutover: 2 of 282 adds lost).  |
| `OPNSENSE_RETRY_ATTEMPTS`                                                                             | `3`                            | 1 to 10. Retries are limited to idempotent calls and any 429.                                                                                                                                                              |
| `OPNSENSE_RETRY_INITIAL_DELAY`                                                                        | `500ms`                        | At least 1ms. Backoff is `initial << attempt` with up to 50% jitter.                                                                                                                                                       |
| `OPNSENSE_RETRY_MAX_DELAY`                                                                            | `10s`                          | Must be at least `OPNSENSE_RETRY_INITIAL_DELAY`.                                                                                                                                                                           |
| `OPNSENSE_REQUEST_TIMEOUT`                                                                            | `20s`                          | Per-call context timeout on the firewall API.                                                                                                                                                                              |
| `OPNSENSE_RECONFIGURE_TIMEOUT`                                                                        | `45s`                          | `service/reconfigure` stops and starts Unbound and waits for the pid.                                                                                                                                                      |
| `OPNSENSE_APPLY_TIMEOUT`                                                                              | `120s`                         | Budget for the converge phases of one `ApplyChanges`. Must exceed `OPNSENSE_RECONFIGURE_TIMEOUT`. Runs detached from the request context.                                                                                  |
| `SERVER_HOST` / `SERVER_PORT`                                                                         | `localhost` / `8888`           | Webhook API, loopback only; external-dns reaches it inside the pod.                                                                                                                                                        |
| `SERVER_READ_TIMEOUT` / `SERVER_READ_HEADER_TIMEOUT` / `SERVER_WRITE_TIMEOUT` / `SERVER_IDLE_TIMEOUT` | `60s` / `5s` / `180s` / `120s` | The write timeout exceeds the apply budget plus one reconfigure so a long batch is never cut off by the server; the binary refuses to start otherwise.                                                                     |
| `SERVER_MAX_HEADER_BYTES` / `SERVER_MAX_BODY_BYTES`                                                   | `65536` / `16777216`           | 64 KiB of headers, 16 MiB of body. A larger body is answered with 503, which external-dns logs and retries. See [Request size](#request-size).                                                                             |
| `HEALTH_SERVER_ADDR`                                                                                  | `:8080`                        | `/healthz`, `/readyz`, `/metrics` on all interfaces. The external-dns chart's `http-webhook` container port is 8080, so kubelet probes and the ServiceMonitor land here. `/healthz` and `/readyz` are also served on 8888. |
| `READINESS_CACHE_TTL`                                                                                 | `30s`                          | How long a `/readyz` verdict is reused before the upstream is probed again.                                                                                                                                                |
| `PPROF_ENABLED`                                                                                       | `false`                        | Mounts `/debug/pprof/*` on the health server. Logs a WARN when on.                                                                                                                                                         |
| `LOG_LEVEL`                                                                                           | `info`                         | `debug`, `warn` or `error`; anything else is `info`. `debug` also adds the call site to every record.                                                                                                                      |
| `LOG_FORMAT`                                                                                          | `json`                         | `text` for humans.                                                                                                                                                                                                         |

Timeout budget, inner to outer — each layer must be shorter than the next:

| Layer                                                | Value |
| ---------------------------------------------------- | ----- |
| One firewall API call                                | 20 s  |
| Reconfigure                                          | 45 s  |
| Whole `ApplyChanges`                                 | 120 s |
| One apply plus its trailing reconfigure (worst case) | 165 s |
| `SERVER_WRITE_TIMEOUT`                               | 180 s |
| external-dns `--webhook-provider-write-timeout`      | 180 s |
| external-dns `--webhook-provider-read-timeout`       | 30 s  |
| Pod `terminationGracePeriodSeconds`                  | 180 s |

Within a phase, the provider interleaves resources and handles one mutation
per record set per round. Writes remain serial. When the plan needs removals,
the first two phases and their verification share the first three quarters
of the apply window (90 s by default). Removals can start sooner and use the
original deadline. An incomplete replacement keeps its remaining rows until
the next reconcile.

The trailing reconfigure runs under its own context, so one apply can take up
to `OPNSENSE_APPLY_TIMEOUT` plus `OPNSENSE_RECONFIGURE_TIMEOUT` — 165 s by
default. `main` compares that sum against `SERVER_WRITE_TIMEOUT` at startup and
exits non-zero rather than let the server cut off the reply to an apply that is
still legitimately running. Measured on a firewall on 2026-09-14 by the
integration suite: a 282-row batch took 8.3 s to create and 7.7 s to delete,
three runs within 1 s of each other, so the 120 s apply budget carries more
than a tenfold margin.

Startup order is listeners first, firewall second: both servers bind, then the
provider probes the firewall in the background. external-dns negotiates `GET /`
with a few retries and exits fatally if none succeeds, so the listener has to
answer within seconds of container start regardless of the firewall.
Reachability gates `/readyz`, never the process.

## Request size

Both POST routes accept one JSON value. The whole body, including the final
newline, must fit in `SERVER_MAX_BODY_BYTES` (16 MiB by default). A larger
body gets a 503. external-dns v0.24.0 logs the error and tries again on its
next pass. No changes are applied until the body fits. Allow several times
the body size for memory when sizing the container.

Within that budget, `POST /adjustendpoints` checks each endpoint separately.
It drops endpoints above 64 KiB of JSON or 256 targets with reason `size`.
The byte count excludes commas between endpoints and surrounding whitespace.
Direct creates and replacements in `POST /records` have the same target
limit. Deletes can still clear larger sets.

After validation, the provider counts endpoints per nonempty resource label.
It logs groups above `OPNSENSE_MAX_RESOURCE_ENDPOINTS` (64 by default).
Set `OPNSENSE_ENFORCE_RESOURCE_LIMIT=true` to keep the first endpoints by
canonical name, record type, sorted targets and TTL. Unlabelled endpoints
do not share a limit. This setting applies after the request is read, so
the original request must still fit. Check endpoint sizes and target counts
before rollout and resource counts before enabling enforcement.

With `policy: sync`, an endpoint that is dropped after it was published looks
removed to external-dns, so its records are deleted. They come back once the
endpoint is within the limits. With `policy: upsert-only` the old records stay
and are no longer updated.

## Ports

| Port | Bind           | Serves                                                                                                 |
| ---- | -------------- | ------------------------------------------------------------------------------------------------------ |
| 8888 | localhost      | webhook API (`GET /`, `GET /records`, `POST /records`, `POST /adjustendpoints`), `/healthz`, `/readyz` |
| 8080 | all interfaces | `/healthz`, `/readyz`, `/metrics` (the chart's `http-webhook` container port)                          |

`/healthz` is a static 200: the process is up. `/readyz` runs one cheap
`searchHostOverride` page of a single row against the firewall, so it reports
not-ready while the API is unreachable or the credentials are wrong. That probe
is cached for `READINESS_CACHE_TTL`, single-flighted so concurrent hits share
one check, detached from the caller's context and separately bounded at 10 s;
the failure cause is logged once per probe rather than returned to the caller.

At startup the provider calls `service/status` and then compares the enabled
rows carrying the owner marker in the saved configuration against what Unbound
is actually serving (`diagnostics/listlocaldata`). Any managed row that is
saved but not served triggers one reconfigure, which is how a reconfigure lost
to a restart repairs itself. Failures there are logged and leave `/readyz`
failing; they never exit the process.

## Limitations (v1)

- No CNAME writes: OPNsense has no CNAME record; an alias is a copy of its
  parent A record, and the provider reads aliases as such. CNAME endpoints are
  dropped with a warning and a metric.
- No wildcard writes: a `*` override makes Unbound redirect the whole domain.
  Existing wildcard rows are read as-is.
- Deleting a row with alias children is refused
  (`externaldns_webhook_opnsense_delete_blocked_total`). Re-home or delete the
  alias by hand.
- MX rows are read, never written.

`AdjustEndpoints` drops what the model cannot hold rather than letting
external-dns retry it forever. The reason set is closed, and it is the `reason`
label on `externaldns_webhook_opnsense_endpoints_dropped_total`: `type` (not A,
AAAA or TXT), `set-identifier`, `wildcard`, `apex` (the name equals a
configured domain), `domain` (outside `OPNSENSE_DOMAINS`), `name` (any other
split failure), `txt` (a TXT target failing the length or character rules),
`registry` (a source ownership marker), `size` (bytes or targets) and
`resource` (an enforced resource limit). See [Request size](#request-size).

In the host part of a name (what is left of the configured domain) every label
must be 1 to 63 bytes of letters, digits, `-` and `_`, and the whole name at
most 253 bytes; any other name is dropped as `name`. A TXT target that contains
`heritage=external-dns`, the marker of external-dns's own registry rows, is
dropped as `registry`. A create of plain TXT data at a key with a registry
row reports a conflict and leaves the rows in place. Explicit updates and
registry refreshes still work.

The rows external-dns's TXT registry adds are checked on write, for the length
and shape of the name and for the TXT rules. One that cannot be written fails
with an error and holds back the creates and updates of the data name it covers;
other names are written. If it does not carry the registry's `ownedRecord`
label, all data creates and updates wait for the next cycle.

A data delete that cannot complete retains the registry rows for that name.
Both address families share this check. The provider retries it when it appears
in a later plan.

### Registry rows without data

If the data of a name is deleted and the delete of its registry row then fails,
external-dns never asks for that delete again. Set `OPNSENSE_TXT_OWNER_ID` and
`OPNSENSE_TXT_PREFIX` to the values external-dns has for `txtOwnerId` and
`txtPrefix`, and the provider finishes the work itself during later reads, also
after a restart and when nothing else changes:

- A registry row of that owner whose data is gone is left out of the records
  returned to external-dns, so it does not claim data created there by hand.
- It is removed once the name has had no data of any type, and no plan has
  created any, for `OPNSENSE_APPLY_TIMEOUT` plus `OPNSENSE_RECONFIGURE_TIMEOUT`
  (165 s by default).
- `externaldns_webhook_opnsense_retained_claims` shows the rows that are not
  removed: `waiting` for that time, `held` because something at the name keeps
  them, or `unmatched` because the prefix does not settle which data they cover.
  Many `unmatched` rows mean that the prefix is not the one they were written
  with.

A read that removes rows also reloads Unbound. On a slow firewall that adds up
to `OPNSENSE_REQUEST_TIMEOUT` plus `OPNSENSE_RECONFIGURE_TIMEOUT` (65 s by
default), so set `--webhook-provider-read-timeout` to 90 s. If a read still
times out, the removal finishes and external-dns reads again on its next pass.

Update both settings together with external-dns's own. Leave them unset with
`txtSuffix` or encrypted registry values. While they are unset, and for `held`
and `unmatched` rows, check for retained claims before reusing a name, as
described in [the design](docs/design.md), section 12.

## Metrics

Everything is registered under the `externaldns_webhook` namespace and carries
`provider="opnsense"`.

HTTP surface:

- `externaldns_webhook_http_requests_total{provider,method,endpoint,status_code}`
- `externaldns_webhook_http_request_duration_seconds{provider,method,endpoint}`
- `externaldns_webhook_http_requests_in_flight{provider}`
- `externaldns_webhook_http_response_size_bytes{provider,method,endpoint}`
- `externaldns_webhook_http_validation_errors_total{provider,header_type}`
- `externaldns_webhook_http_json_errors_total{provider,endpoint}`
- `externaldns_webhook_http_handler_panics_total{provider,endpoint}`

Provider operations:

- `externaldns_webhook_records{provider,record_type}` — gauge, endpoints the
  last read returned for A, AAAA, TXT and MX
- `externaldns_webhook_changes_total{provider,operation}`
- `externaldns_webhook_changes_by_type_total{provider,operation,record_type}`
- `externaldns_webhook_adjust_endpoints_total{provider}`
- `externaldns_webhook_negotiate_total{provider}`

OPNsense API:

- `externaldns_webhook_opnsense_api_errors_total{provider,operation}`
- `externaldns_webhook_opnsense_api_duration_seconds{provider,operation}`
- `externaldns_webhook_opnsense_api_response_size_bytes{operation}`
- `externaldns_webhook_opnsense_api_retries_total{provider,operation,status}`
- `externaldns_webhook_opnsense_api_rate_limits_total{provider,operation}`

Read, apply and reconfigure:

- `externaldns_webhook_opnsense_pages_fetched_total{provider}`
- `externaldns_webhook_opnsense_read_restarts_total{provider}` — paginated
  reads restarted because the table moved
- `externaldns_webhook_opnsense_rows{provider}` — gauge, rows in the last
  accepted snapshot before filtering
- `externaldns_webhook_opnsense_reconfigure_total{provider,result}` — `result`
  is `ok` or `error`
- `externaldns_webhook_opnsense_pending_reconfigure{provider}` — gauge, 1 while
  the saved configuration has not reached the running Unbound
- `externaldns_webhook_opnsense_apply_duration_seconds{provider}`
- `externaldns_webhook_opnsense_delete_blocked_total{provider}`
- `externaldns_webhook_opnsense_endpoints_dropped_total{provider,reason}`
- `externaldns_webhook_opnsense_txt_invalid_total{provider}`
- `externaldns_webhook_opnsense_lost_writes_total{provider,operation}` — writes
  the firewall acknowledged that the re-read after the phase showed were not
  saved; `operation` is `create`, `update` or `delete`
- `externaldns_webhook_opnsense_verify_reads_failed_total{provider}` — verification
  reads that failed, so that apply's writes went unverified
- `externaldns_webhook_opnsense_retained_claims{provider,state}` — gauge, registry
  rows without data that the last read did not remove; `state` is `waiting`,
  `held` or `unmatched`
- `externaldns_webhook_opnsense_retained_claims_removed_total{provider}` —
  registry rows without data that a read removed

Health of the whole loop:

- `externaldns_webhook_consecutive_errors{provider}` — gauge, counted per
  top-level operation, not per API call
- `externaldns_webhook_last_success_timestamp{provider}`
- `externaldns_webhook_info{version,provider}`

Worth alerting on: `externaldns_webhook_opnsense_pending_reconfigure` stuck at
1, any increase in `externaldns_webhook_opnsense_delete_blocked_total` or
`externaldns_webhook_opnsense_lost_writes_total`,
`externaldns_webhook_opnsense_retained_claims` staying above 0, and
`externaldns_webhook_last_success_timestamp` going stale.

## Development

`mise install`, then:

| Task                            | Runs                                                                        |
| ------------------------------- | --------------------------------------------------------------------------- |
| `mise run test`                 | unit tests with the race detector and coverage                              |
| `mise run test-e2e`             | the built binary against the in-memory OPNsense, at protocol level          |
| `mise run test-reconcile`       | external-dns's own planner and TXT registry against the binary and the fake |
| `mise run test-integration`     | against a real firewall, needs `OPNSENSE_*` in the environment              |
| `mise run lint`                 | golangci-lint                                                               |
| `mise run lint-workflows`       | actionlint and zizmor                                                       |
| `mise run vulncheck`            | govulncheck                                                                 |
| `mise run fmt` / `mise run vet` | `go fmt` and `go vet`                                                       |

The integration suite needs a real firewall: see
`test/integration/integration_test.go` for the variables it expects and the
`extdns-itest-*` names it creates and sweeps.

## Releases

Open a `chore(release): X.Y.Z` pull request that only bumps `CHANGELOG.md`,
merge it, then tag the merge commit `vX.Y.Z` and push the tag. The tag push
builds and publishes
`ghcr.io/lukeevanstech/external-dns-opnsense-webhook:X.Y.Z` (and `X.Y`) for
linux/amd64 and linux/arm64, with an SBOM and provenance attached. Pushes to
`main` publish the `main` tag, which is a moving target — pin a released
version in anything that matters.

## Licence

Apache-2.0. See `LICENSE` and `NOTICE`.
