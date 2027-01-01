# external-dns-opnsense-webhook: design

Date: 2026-09-14. This is the design as approved, kept as the record of why the
provider works the way it does. Where it and the shipped code disagree, the
code and `README.md` are authoritative. The written review log and the
operator-side migration plan are not part of this repository.

## 1. Goal

Replace `ghcr.io/crutonjohn/external-dns-opnsense-webhook` with a webhook
provider built the way `home-operations/external-dns-unifi-webhook` is built,
so that an external-dns deployment can run `policy: sync` with external-dns's
TXT registry, the record ceiling and the daily restart CronJob go away, and
removals propagate to Unbound.

Success looks like:

- The external-dns deployment runs `policy: sync`, `registry: txt`, no CronJob,
  no `upsert-only`, and a removed HTTPRoute removes its A row and its TXT row
  within one reconcile.
- Every row on the operator's reviewed migration allowlist is deleted, every
  name the cluster declares is recreated as an owned A row plus one TXT row,
  and every row outside the allowlist is byte-identical before and after.
- A full read of the override table is paginated, never depends on a single
  response under 64 KiB, and never returns a partial table.
- `GET /records` answers external-dns inside its 5 s default read timeout at
  the current table size, and the deployment raises that timeout anyway.
- Replanned writes and pending reconfigures converge on a later reconcile
  without touching unrelated rows (section 6.2). Section 6.5 covers retained
  registry rows that the planner no longer sees.
- Zero fatal log lines from external-dns over a week that are attributable to
  the sidecar.

## 2. Non-goals

- A dnsmasq backend. OPNsense's dnsmasq has its own hosts API with CNAME
  support; upstream PR #37 sketches a backend. Not in this build.
- A Helm chart. The image is consumed through the upstream external-dns chart's
  `provider.webhook` sidecar, as with UniFi.
- MX or SRV writes. MX rows are read so they are visible to external-dns, never
  written.
- CNAME writes in v1. OPNsense has no CNAME record type; a host alias is
  rendered as a copy of its parent's A/AAAA record at the alias name
  (`unbound.inc`, `unbound_add_host_entries`), so it cannot honour a CNAME's
  semantics (address family, multi-target, independent TTL). Aliases are read
  faithfully (section 6.1) and CNAME endpoints are dropped on write (section
  6.4).
- Wildcard writes in v1. A `*` hostname makes OPNsense emit
  `local-zone: "<domain>" redirect`, which answers every name under that domain
  with one address and would shadow every other override in it. Existing
  wildcard rows are read as-is; wildcard endpoints are dropped on write.
- Migrating a consuming cluster's external-dns annotations from the alpha
  prefix to the GA prefix. Separate change.
- An "adopt unowned records" mode. Migration is delete-and-recreate, driven by
  the operator's own migration tooling. Pre-seeding registry TXT rows would
  avoid the outage window and is recorded as the alternative in section 12; it
  was not chosen.
- Upstreaming to crutonjohn. The maintainer has been inactive since 2026-05-23
  and two community PRs conflict; this is a rewrite, credited, not a fork.

## 3. Repository

- `LukeEvansTech/external-dns-opnsense-webhook`, public, Apache-2.0.
- Go module `github.com/LukeEvansTech/external-dns-opnsense-webhook`. Go 1.27
  via mise with a committed `mise.lock`.
- `NOTICE` and `README.md` credit kashalls and onedr0p for the skeleton copied
  from external-dns-unifi-webhook, and crutonjohn for the original OPNsense
  provider idea.

Layout (copied from the UniFi repository, provider package replaced):

```text
cmd/external-dns-opnsense-webhook/main.go   logger, metrics, config, provider, signal ctx, server
internal/config/        SERVER_*, HEALTH_SERVER_ADDR, READINESS_CACHE_TTL, LOG_*, PPROF_ENABLED
internal/dnsprovider/   Init(): env.Parse(opnsense.Config) -> opnsense.NewProvider
internal/opnsense/      types.go, client.go, transport.go, dto.go, snapshot.go, provider.go, apply.go, rounds.go, claims.go, names.go, errors.go
internal/webhook/       protocol adapter over provider.Provider (unchanged from UniFi)
internal/server/        two http.Servers, middleware, cached readiness (unchanged)
internal/metrics/       registry, provider label "opnsense"
internal/httpx/         response recorder (unchanged)
test/fake/              in-memory OPNsense: config table, "served" table published by reconfigure, fault injection
test/reconcile/         build tag reconcile: real external-dns planner + TXT registry + webhook client against the binary and the fake
test/e2e/               build tag e2e: real binary against the fake, protocol-level
test/integration/       build tag integration: real firewall, extdns-itest-* names
hack/capture-fixtures.sh   read-only capture from a real firewall (no mutating API calls; POST searchHostOverride is allowed), sanitise checklist
docs/design.md          this file
```

## 4. Configuration

Env-only via `caarlos0/env/v11`, validated at startup; misconfiguration exits
non-zero before the server starts.

| Var                                                                                                   | Default                        | Notes                                                                                                                                                                                                                      |
| ----------------------------------------------------------------------------------------------------- | ------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `OPNSENSE_HOST`                                                                                       | required                       | Scheme and host, for example `https://fw.example.com`. Trailing slash stripped.                                                                                                                                            |
| `OPNSENSE_API_KEY` / `OPNSENSE_API_SECRET`                                                            | required                       | `notEmpty,unset`: removed from the process environment after load. Sent as HTTP basic auth.                                                                                                                                |
| `OPNSENSE_DOMAINS`                                                                                    | required, comma list           | Used twice: returned as the negotiated `DomainFilter` on `GET /`, and as the split boundary for FQDN to hostname+domain (section 6.3). Lower-cased at load.                                                                |
| `OPNSENSE_SKIP_TLS_VERIFY`                                                                            | `false`                        | Deliberately not the UniFi default. `true` logs a WARN.                                                                                                                                                                    |
| `OPNSENSE_CA_CERT`                                                                                    | empty                          | PEM bundle path; wins over skip-verify. TLS 1.2 minimum.                                                                                                                                                                   |
| `OPNSENSE_ADD_PTR`                                                                                    | `false`                        | Value of `addptr` on every managed A/AAAA row.                                                                                                                                                                             |
| `OPNSENSE_OWNER_MARKER`                                                                               | `external-dns`                 | Written into `description` on every managed row (for operators filtering the grid, and for the startup served-state check in section 8). Never used for ownership decisions.                                               |
| `OPNSENSE_TXT_OWNER_ID`                                                                               | empty                          | external-dns's `--txt-owner-id`. Set it to remove registry rows whose data is gone (section 6.5). Empty: such rows are left alone.                                                                                         |
| `OPNSENSE_TXT_PREFIX`                                                                                 | empty                          | external-dns's `--txt-prefix`, written the same way, `%{record_type}` included. Rejected without `OPNSENSE_TXT_OWNER_ID`.                                                                                                  |
| `OPNSENSE_PAGE_SIZE`                                                                                  | `150`                          | `rowCount` per `searchHostOverride` page. 1..500.                                                                                                                                                                          |
| `OPNSENSE_READ_ATTEMPTS`                                                                              | `3`                            | Full re-reads allowed when a paginated read is inconsistent (section 6.1).                                                                                                                                                 |
| `OPNSENSE_APPLY_WORKERS`                                                                              | `1`                            | Goroutines converging names inside one apply phase. 1..32. Orchestration only: every write to the firewall is serialised behind one mutex whatever this is set to (section 6.2, step 4).                                   |
| `OPNSENSE_RETRY_ATTEMPTS` / `_INITIAL_DELAY` / `_MAX_DELAY`                                           | `3` / `500ms` / `10s`          | Retry only idempotent calls and any 429 (section 7).                                                                                                                                                                       |
| `OPNSENSE_REQUEST_TIMEOUT`                                                                            | `20s`                          | Per-call context timeout on the firewall API.                                                                                                                                                                              |
| `OPNSENSE_RECONFIGURE_TIMEOUT`                                                                        | `45s`                          | `service/reconfigure` stops and starts Unbound and waits up to 10 s for the pid.                                                                                                                                           |
| `OPNSENSE_APPLY_TIMEOUT`                                                                              | `120s`                         | Budget for the converge phases of one `ApplyChanges`; the trailing reconfigure runs on its own `OPNSENSE_RECONFIGURE_TIMEOUT`, so one apply can take up to their sum. Detached from the request context (section 6.2).     |
| `SERVER_HOST` / `SERVER_PORT`                                                                         | `localhost` / `8888`           | Webhook API, loopback only; external-dns reaches it inside the pod.                                                                                                                                                        |
| `SERVER_READ_TIMEOUT` / `SERVER_READ_HEADER_TIMEOUT` / `SERVER_WRITE_TIMEOUT` / `SERVER_IDLE_TIMEOUT` | `60s` / `5s` / `180s` / `120s` | Write timeout exceeds the apply budget plus one reconfigure so a long batch is never cut off by the server; the binary refuses to start otherwise. 64 KiB headers, 16 MiB body.                                            |
| `HEALTH_SERVER_ADDR`                                                                                  | `:8080`                        | `/healthz`, `/readyz`, `/metrics` on all interfaces. The external-dns chart's `http-webhook` container port is 8080, so kubelet probes and the ServiceMonitor land here. `/healthz` and `/readyz` are also served on 8888. |
| `READINESS_CACHE_TTL`                                                                                 | `30s`                          |                                                                                                                                                                                                                            |
| `LOG_LEVEL` / `LOG_FORMAT`                                                                            | `info` / `json`                | `text` for humans.                                                                                                                                                                                                         |

Timeout budget, inner to outer (each layer must be shorter than the next):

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

The trailing reconfigure runs under its own context, so one apply can take up
to `OPNSENSE_APPLY_TIMEOUT` plus `OPNSENSE_RECONFIGURE_TIMEOUT` (165 s by
default); `main` exits non-zero at startup if that sum exceeds
`SERVER_WRITE_TIMEOUT`. Measured on the firewall on 2026-09-14 by the
integration suite: a 282-row batch took 8.3 s to create and 7.7 s to delete
(three runs within 1 s of each other) with four workers. With writes
serialised (6.2) and the verification reads added, the same batch measured
12.4 s to create and 11.4 s to delete on 2026-09-15, so the 120 s apply budget
still carries close to a tenfold margin. OPNsense stores an uncompressed IPv6 literal verbatim,
so A/AAAA targets are compared as written.

Startup order: parse config, bind both listeners, then probe the firewall.
external-dns negotiates `GET /` with up to five attempts and exponential backoff
(`provider/webhook/webhook.go`, v0.24.0) and exits fatally if none succeeds, so
the listener must be up within a few seconds of container start regardless of
the firewall. Firewall reachability gates `/readyz`, not the process.

Required OPNsense privileges for the API user:
`Services: Unbound DNS: Edit Host and Domain Override`,
`Services: Unbound (MVC)`, `Status: DNS Overview`.

## 5. Webhook protocol

Unchanged from the UniFi adapter: `GET /` negotiates
`application/external.dns.webhook+json;version=1` and returns the domain
filter; `GET /records`; `POST /records` with `plan.Changes`, 204 on success;
`POST /adjustendpoints`; strict media-type validation (406/415/400). Built
against `sigs.k8s.io/external-dns v0.24.0` types only.

Both POST routes require one JSON value. The handler reads through trailing
whitespace before calling the provider. A second value returns 400. A body
over `SERVER_MAX_BODY_BYTES` returns 503. external-dns treats
500 to 510 as a soft error that it logs and retries on its next pass, and exits
on any other failure (`provider/webhook/webhook.go` and
`controller/controller.go`, v0.24.0). The `/adjustendpoints` array is decoded
one element at a time, and an endpoint over 256 targets or 64 KiB of JSON is
dropped on its own with the reason `size`. Only the encoded element counts
towards the byte limit. The provider applies section 6.4 to the remaining
endpoints. Resource limits do not change the incoming body limit.

## 6. Provider semantics

### 6.1 Records()

- **1.** Page through `POST /api/unbound/settings/searchHostOverride` with
  `{"current": n, "rowCount": PAGE_SIZE, "sort": {"domain": "asc", "hostname": "asc", "rr": "asc", "server": "asc"}}`.
  OPNsense appends each row's uuid to its sort key (`ArrayField::sortedBy`), so
  the order is total and deterministic for an unchanged table. Offset
  pagination gives no snapshot guarantee, so a read is accepted only if all of
  these hold: `total` is present and identical on every page; a page with a
  `total` of 0 carries no rows; no page before the last is empty; the page count does not exceed `ceil(total / PAGE_SIZE) + 1`; and the
  number of unique uuids collected, counted before any filtering, equals
  `total`. Otherwise the whole read restarts, up to `OPNSENSE_READ_ATTEMPTS`,
  then `Records()` returns an error. A partial table is never returned and
  never used to plan writes. The read's deadline is the caller's context
  (external-dns's read timeout), and `Records()` returns early on it.
- **2.** Skip rows with `isAlias` true wherever they appear, and rows with
  `enabled == "0"`.
- **3.** Map by `rr`, lower-casing names and trimming trailing dots:
  - `A`, `AAAA`: endpoint
    `{name: hostname+"."+domain, type, target: server, ttl}`; group by (name,
    type) so a multi-target endpoint returns one endpoint with N targets. If
    grouped rows carry different TTLs the smallest wins, with one WARN per name
    per snapshot.
  - `TXT`: target is `txtdata` with surrounding double quotes restored (`"` +
    value + `"`), because the registry expects the quoted form and the provider
    strips it on write (round-tripped against a live firewall on 2026-09-14).
  - `MX`: endpoint with target `"<mxprio> <mx>"`, read-only.
  - anything else: skipped with a debug log.
- **4.** For each A/AAAA row, each `_children` entry with `enabled != "0"`
  becomes an endpoint of the **parent's type** with the parent's target and TTL
  at the alias name, because that is what `unbound.inc` serves. A child with
  empty hostname or domain inherits the parent's. These endpoints carry no
  registry TXT, so external-dns treats them as unowned and leaves them alone; a
  desired endpoint colliding with one is skipped by external-dns with its
  owner-mismatch log, the same as any hand-made row.
- **5.** `ttl` of `""` or `"0"` means unset (`RecordTTL(0)`).
- **6.** With `OPNSENSE_TXT_OWNER_ID` set, registry rows without data are left
  out of the result and in time removed (section 6.5).

### 6.2 ApplyChanges()

The TXT registry marks a name as owned only while its TXT row exists, so the
provider keeps four invariants:

- **I1** A managed data row never outlives a failed request without its TXT
  row: creates write TXT endpoints before A/AAAA endpoints, deletes remove
  A/AAAA before TXT.
- **I2** An in-place change never removes the TXT row and never leaves a name
  with zero data rows: updates converge the row set (add, set, then remove)
  rather than delete-then-create.
- **I3** Every write is idempotent against the snapshot: a create whose (name,
  type, target) row already exists is a no-op that reconciles
  `ttl`/`description` in place, a delete of a missing row is a no-op, so a lost
  response converges on the next reconcile.
- **I4** The saved configuration and the running Unbound never diverge
  silently: a pending-reconfigure state survives an empty next plan.

Algorithm:

- **1. Single writer.** One lock serialises `ApplyChanges` and `Records()`;
  external-dns is sequential, so a second request only ever arrives after a
  client timeout or restart. A second apply waits. A read waits up to 10 s and
  then returns an error, which external-dns retries on its next pass, so it
  never reads or publishes a table between two phases. The apply runs under
  `context.WithoutCancel(req.Context())` bounded by `OPNSENSE_APPLY_TIMEOUT`,
  so a client disconnect cannot abort a batch half way. Across pods, the
  chart's `deploymentStrategy: Recreate` (its default, stated explicitly in the
  HelmRelease) prevents two controllers from applying stale snapshots during a
  rollout.
- **2. Snapshot** as in 6.1, keeping uuids, raw rows and `_children`, indexed
  by (name, type, target) and by (name, type).
- **3. Desired row sets.** Fold the plan into one desired target set per (name,
  type): `Create` and `UpdateNew` set it to the endpoint's targets, `Delete`
  sets it to empty. `UpdateOld` is not consulted: the snapshot, not the plan,
  is the source of truth for what exists. Names (section 6.3) and TXT targets
  (section 6.4's TXT rule) are validated here and an invalid one fails that
  endpoint before any write. Rejected TXT writes count as failures of
  phase 1, including all definitions discarded for a conflict or an oversized
  target set. Rejected data deletes count as failures of phase 3.
- **4. Phases**, each drained before the next, names inside a phase spread over
  an `errgroup` with `SetLimit(APPLY_WORKERS)`. Each key plans its row
  changes once per phase. A round takes at most one mutation from each key,
  interleaving resources and using the associated data name for registry
  rows without a resource label. The next round waits for all workers.
  If surplus will remain after row reuse, additions and their verification
  end a quarter of the apply timeout before the original deadline. Removals
  retain that deadline. The client holds one
  mutex across every `addHostOverride`, `setHostOverride` and
  `delHostOverride`, so the firewall never sees two mutating calls at once
  whatever `APPLY_WORKERS` is. OPNsense's config save is load-modify-write with
  no lock around it, and two concurrent saves can each answer `saved` while
  only one row survives: on the 2026-09-15 cutover, with four workers, 2 of 282
  acknowledged adds were never saved. Reads and `reconfigure` are not held by
  the write mutex. The phases:
  - **1.** create and set TXT rows;
  - **2.** create and set A/AAAA rows (`setHostOverride` on kept rows whose
    `ttl` or `description` differ, `addHostOverride` for missing targets);
  - **3.** remove surplus A/AAAA rows;
  - **4.** remove surplus TXT rows.

  Phases 1 and 3 protect phases 2 and 4, per data name: a name whose TXT write
  failed or was rejected in phase 1 is held back from phase 2 (no data row is
  created without its registry row), and a name whose data delete failed in
  phase 3 is held back from phase 4 (no registry row is removed while its data
  row remains). Every key held back from the add/set phase is marked failed, so
  the remove phase keeps its existing rows too: a name never loses the rows its
  new targets were meant to replace.

  The registry's prefix is external-dns's concern, so a TXT row's own name does
  not say which data name it covers. The endpoint does: the TXT registry sets
  the label `ownedRecord` to the data name on every TXT endpoint it generates
  (`registry/txt/registry.go`, v0.24.0), and labels are part of the webhook
  JSON. The label carries no record type, so A and AAAA of one name are held
  together. A TXT endpoint without the label falls back to the whole phase: its
  failure in phase 1 holds every data key, and any failure in phase 3 holds it.

  A held name is tried again whenever external-dns plans it again. That
  converges by I3 once the cause is gone; a registry row that can never be
  written (a value over 255 bytes, or a name 6.3 rejects) keeps its own data
  name unwritten, with an error on every reconcile, until the row changes. No
  name's failure stops another name, except through the fallback. Errors are
  collected with `errors.Join`.

  After each phase that wrote, the provider re-reads the table (the same
  consistent paginated read as 6.1, one read per writing phase, so at most
  four per apply, each three calls at 150 rows a page, all inside
  `OPNSENSE_APPLY_TIMEOUT`) and checks
  every acknowledged write: a created or updated row is present and reads as
  written on the fields the converge compares (name, type, target, `ttl`,
  `description`, `addptr`), a deleted row is gone. A write the firewall
  acknowledged but did not keep is logged at error with name, type and uuid,
  counted in `externaldns_webhook_opnsense_lost_writes_total{operation}`, and
  recorded against the affected name. A lost registry TXT blocks its data
  creates and a lost data delete keeps its registry row. `ApplyChanges` returns
  an error naming the write. The rows that did land are still reconfigured.
  A verification read interrupted by the phase deadline marks its keys
  incomplete so removal keeps their remaining rows. Other read failures
  are logged and the apply carries on.

- **5. Deletes never cascade silently.** `delHostOverride` deletes the row's
  aliases with it, so a row with any enabled `_children` is never deleted by
  the provider: that endpoint fails with `ErrAliasChildren`,
  `externaldns_webhook_opnsense_delete_blocked_total` increments, and the
  operator re-homes or removes the alias by hand. v1 creates no aliases, so
  every child is hand-made. A target change on such a row uses
  `setHostOverride`, which keeps the uuid and its children.
- **6. Response decoding.** Every write is decoded as
  `{"result": string, "uuid": string, "validations": map[string]StringOrList}`
  where `StringOrList` accepts a string or an array of strings (the base
  controller switches to an array on the second message for a field).
  `addHostOverride` requires `result == "saved"` and a non-empty `uuid`;
  `setHostOverride` requires `"saved"`; `delHostOverride` treats `"deleted"` as
  done and `"not found"` as already gone (not counted as a mutation); anything
  else is an error carrying the validations verbatim.
- **7. Pending reconfigure.** The provider sets `pending = true` before its
  first write in an apply and after any ambiguous write (a timeout after the
  request was sent, since the firewall may have committed it). After the
  phases, if `pending`, it calls `POST /api/unbound/service/reconfigure` under
  a fresh context bounded by `OPNSENSE_RECONFIGURE_TIMEOUT`, requires
  `{"status":"ok"}`, and only then clears `pending`. `Records()` checks
  `pending` first and runs the same reconfigure before reading, so an empty
  next plan still repairs the running service. Write errors and reconfigure
  errors are both returned. `externaldns_webhook_opnsense_pending_reconfigure`
  is a gauge.
- **8. Restart recovery.** `pending` lives in memory. At startup, after the
  listeners are up, the provider runs a served-state check: it fetches
  `diagnostics/listlocaldata` once and compares the enabled rows carrying the
  owner marker in the config snapshot against what Unbound serves; any managed
  row that is saved but not served triggers one reconfigure. The marker is a
  heuristic for this check only, never an ownership signal.
- **9. Return.** Any error becomes a 500 whose body is the joined message (the
  webhook adapter writes it, so it reaches external-dns's log); external-dns
  re-plans on its next cycle. I3 covers writes in the new plan. See section
  6.5 for registry rows omitted from later plans. A repair reconfigure from
  `Records()` and the trailing reconfigure of an apply share one mutex, so at
  most one reconfigure is in flight.

### 6.3 Names

- Join: `hostname + "." + domain`, both trimmed of trailing dots, lower-cased.
- Split on write: longest suffix in `OPNSENSE_DOMAINS` matched
  case-insensitively at a label boundary (`name == d` or `name` ends with
  `"." + d`); the domain is that suffix and the hostname is the rest.
  `badexample.com` does not match `example.com`. A name matching no configured
  domain is an error for that endpoint; there is no fallback (external-dns's
  own domain filter, negotiated from the same list, makes this unreachable in
  practice).
- A name equal to a configured domain (apex) is rejected with a clear error,
  because the Unbound model requires a hostname.
- Wildcards: read as-is (hostname `*`); rejected on write in v1 (section 2).
- A name that is written has no empty label in its host part, no host label over
  63 bytes and at most 253 bytes in all, and hostname and domain join back to
  the same name. This holds for source names (6.4, reason `name`) and for
  registry rows (6.2 step 3); a delete is not checked. The host part of a source
  name may also hold only letters, digits, `-`, `_` and dots; a registry name is
  exempt, because its affix is external-dns's setting.
- Lookups on write always compare joined FQDNs, never the hostname/domain pair,
  so hand-made rows split differently are still found.
- TTL: the model accepts 0..2147483647. Negative or zero from external-dns
  means unset; larger than the maximum is clamped with a WARN. All rows of one
  endpoint get the endpoint's TTL on write.

### 6.4 AdjustEndpoints()

- Lower-case names, trim trailing dots, clamp TTL as in 6.3.
- Limit each endpoint to 256 targets (`size`), including direct creates and
  replacements at fold time. Deletes remain possible. After validation,
  report groups over `OPNSENSE_MAX_RESOURCE_ENDPOINTS` (64 by default) for
  each nonempty resource label. By default this only logs counts. With
  `OPNSENSE_ENFORCE_RESOURCE_LIMIT` enabled, drop excess endpoints
  (`resource`) by canonical name, type, sorted targets and TTL.
- Drop endpoints the provider cannot write, with a WARN and
  `externaldns_webhook_opnsense_endpoints_dropped_total{reason}`, so
  external-dns never loops on them. The other fixed reasons alongside
  `size` and `resource` are `type` (not
  A/AAAA/TXT), `wildcard`, `set-identifier` (the provider has no set
  identifiers), `apex` (name equals a configured domain), `domain` (outside
  `OPNSENSE_DOMAINS`), `name` (any other split failure), `txt` (a source TXT
  target failing the TXT rule below), `registry` (a source ownership marker).
- TXT rule (applied here for source TXT endpoints and again in 6.2 step 3 for
  registry rows, which do not pass through this call): exactly one pair of
  surrounding double quotes, a single character-string (no `"a" "b"`
  concatenation), printable ASCII only, no inner `"` or `\`, and at most 255
  bytes after stripping (the model's `txtdata` limit and RFC 1035's
  character-string limit coincide because the content is ASCII). Violations
  fail the endpoint with an error naming the length and the record, and
  increment `externaldns_webhook_opnsense_txt_invalid_total`; nothing is
  truncated.
- A source TXT target that contains `heritage=external-dns`, the marker of the
  registry's own rows, is dropped as `registry` after syntax validation.
  Registry writes skip source adjustment. Before changing any row, a plain
  TXT create at an existing registry key returns a conflict. The normal
  phase gate handles it and the removal phase retains the key's rows.
  An explicit update or a registry refresh can still reuse the old row.

### 6.5 Retained registry rows

A registry row can outlive its data: the data delete of phase 3 succeeds and the
TXT delete of phase 4 fails, is held back or is cut short, or the data row is
removed by hand. external-dns folds registry rows into ownership labels and
never returns them as endpoints, so no later plan deletes such a row. In v0.24.0
an empty plan does not reach `ApplyChanges` at all. The provider therefore
reviews the registry rows on every `Records()` call, once
`OPNSENSE_TXT_OWNER_ID` is set. Without it nothing in this section happens.

- **Settings.** `OPNSENSE_TXT_OWNER_ID` and `OPNSENSE_TXT_PREFIX` repeat
  external-dns's `--txt-owner-id` and `--txt-prefix`. The row's value names its
  owner but not its data, and its name gives the data away only to a reader who
  knows the prefix. Neither value is part of the webhook protocol outside a
  plan. A registry with `--txt-suffix` or encrypted values is not supported:
  leave the owner unset.
- **Which rows.** An enabled TXT row whose value names the configured owner, and
  whose name is the prefix, for A, AAAA or TXT, in front of a name that 6.3 can
  split. It is without data when the snapshot has no row of that type at the
  data name. Disabled rows and aliases count as data.
- **Left out of the read.** A row without data is not returned to external-dns.
  A plan that creates data at the name then carries the registry row again, and
  phase 1 refreshes the row in place before phase 2 writes the data. Data that
  appears at the name by other means stays unowned: the provider remembers the
  row, by uuid, name and value, for as long as the process runs and no plan
  creates that data.
- **Removal.** A read removes the row when every read since the first one,
  for at least `OPNSENSE_APPLY_TIMEOUT` plus `OPNSENSE_RECONFIGURE_TIMEOUT`
  (165 s by default), showed no data of any type at the name and no plan
  created or updated the record it covers. The uuid, name and value must be the
  ones first seen. The delete goes through phase 4, so it is verified and
  published like any other, at most 20 rows per read and within
  `OPNSENSE_REQUEST_TIMEOUT`, plus one reconfigure. External-dns therefore
  needs a read timeout of 90 s here, not the 30 s of section 4. A failure is logged, does not fail the read, and
  is tried again on the next.
- **Why wait.** Between phases 1 and 2 a new name looks the same as a retained
  row. In this process the single-writer mutex covers that gap, because every
  read takes it. A second writer is not expected (6.2 step 1), but its
  apply ends within the same budget, so the wait covers it as well. The wait is
  in memory: a restart starts it again and needs no stored state.
- **Why only on a read.** external-dns omits a registry row from a plan when its
  last read showed the row. Removing rows during an apply or at startup could
  fall between that read and that plan. A row that is removed on a read was
  already left out of the earlier ones.
- **Rows it does not judge.** The configured prefix may differ from the one the
  rows were written with, which would make live rows look as if their data were
  gone. If the row's name also ends in another data name, that name must have
  its own registry row where the configured prefix puts it; otherwise the row is
  left alone and still reported. The same holds for a wildcard row at the level
  of the data name, for two TXT rows at one name, and for a name the prefix does
  not produce. A row that was already left out before this became unclear stays
  left out, because reporting it again would claim data that came later; it is
  not removed, and its wait starts again.
- **Reporting.** `externaldns_webhook_opnsense_retained_claims{state}` counts the
  rows of the last read that were not removed: `waiting`; `held`, because the
  name has data of another type, data this provider did not write, or the row
  has aliases; `unmatched`, not judged as above. Changed counts are logged once.
  `externaldns_webhook_opnsense_retained_claims_removed_total` counts removals.

## 7. Client and transport

- `http.Client` with a custom `http.Transport`: `ForceAttemptHTTP2: true`,
  `TLSClientConfig` per config, `DialContext` 10 s, `TLSHandshakeTimeout` 10 s,
  `ResponseHeaderTimeout` = request timeout, `IdleConnTimeout` 90 s,
  `MaxConnsPerHost` = workers + 2.
- Every request built with `NewRequestWithContext`; the caller's context
  carries the per-call timeout.
- Response bodies read through a `LimitReader` (8 MiB) and always drained and
  closed.
- Retry: 429 for any method (honouring `Retry-After`); 5xx and network errors
  only for `searchHostOverride`, `getHostOverride`, `listlocaldata`,
  `service/status`, and deletes (a repeated delete is answered `not found`,
  which 6.2 treats as done). Adds, sets and reconfigure are never retried: an
  add may have committed before the error, and I3 converges it next cycle.
- Exponential backoff `initial << attempt` with 0 to 50 % jitter, clamped to
  max delay.
- Startup: listeners first (section 4), then `GET /api/unbound/service/status`
  and the served-state check (6.2 step 8) in the background. Failure there logs
  at ERROR and leaves `/readyz` at 503; it does not exit the process.

## 8. Ops surface

- `/healthz`: static 200.
- `/readyz`: cached (`READINESS_CACHE_TTL`), single-flighted, context-detached
  probe that fetches page 1 of `searchHostOverride` with `rowCount: 1`. 503
  `not ready` with the cause logged once per probe.
- `/metrics`: every metric is registered under the `externaldns_webhook`
  namespace and carries `provider="opnsense"`. Alongside the HTTP, record and
  change metrics inherited from UniFi:
  `externaldns_webhook_opnsense_api_errors_total{operation}`,
  `externaldns_webhook_opnsense_api_duration_seconds{operation}`,
  `externaldns_webhook_opnsense_api_response_size_bytes{operation}`,
  `externaldns_webhook_opnsense_api_retries_total{operation,status}`,
  `externaldns_webhook_opnsense_api_rate_limits_total{operation}`,
  `externaldns_webhook_opnsense_pages_fetched_total`,
  `externaldns_webhook_opnsense_read_restarts_total`,
  `externaldns_webhook_opnsense_rows` (gauge from the last accepted snapshot),
  `externaldns_webhook_opnsense_reconfigure_total{result}`,
  `externaldns_webhook_opnsense_pending_reconfigure` (gauge),
  `externaldns_webhook_opnsense_apply_duration_seconds`,
  `externaldns_webhook_opnsense_delete_blocked_total`,
  `externaldns_webhook_opnsense_endpoints_dropped_total{reason}`,
  `externaldns_webhook_opnsense_txt_invalid_total`,
  `externaldns_webhook_opnsense_lost_writes_total{operation}` (writes the
  firewall acknowledged that the re-read after the phase showed were not
  saved), `externaldns_webhook_opnsense_verify_reads_failed_total` (verification
  reads that failed, so that apply's writes went unverified),
  `externaldns_webhook_opnsense_retained_claims{state}` (gauge) and
  `externaldns_webhook_opnsense_retained_claims_removed_total` (section 6.5).
  `README.md` lists the whole set with its labels.
- Logs: `log/slog` JSON; every write logs name, type, target, uuid and outcome
  at info; the raw table is never logged, even at debug.
- Alerts for the consuming cluster to define: `ExternalDNSStale` (no successful
  sync for 15 min), `OPNsensePendingReconfigure` (gauge 1 for 10 min),
  `OPNsenseDeleteBlocked` (counter increased in the last hour),
  `OPNsenseLostWrite` (lost-writes counter increased in the last hour).

## 9. Cluster-side changes

Out of scope for this repository. Swapping a cluster's external-dns deployment
onto this image, moving it to `policy: sync` with the TXT registry, and
clearing the unowned rows an earlier provider left behind are the operator's
work, driven by the operator's own migration tooling against the same API and
credentials.

## 10. Testing

- Unit: table-driven stdlib tests with `httptest.NewServer` standing in for
  OPNsense. Must cover: pagination across three pages with a duplicate uuid on
  the boundary; `total` changing between pages restarts the read and exhausting
  attempts errors; a row deleted between pages is detected by the unique-uuid
  count; `isAlias` and disabled rows skipped; `_children` mapped to parent-type
  endpoints including inherited hostname/domain; differing TTLs in a group; TXT
  quote strip/restore round trip; TXT rule rejections (256 bytes, inner quote,
  backslash, non-ASCII, concatenated strings) and a 255-byte acceptance;
  multi-target grouping and converge (add one target, remove one, change TTL in
  place); name split against configured domains, label-boundary and case rules,
  no-match error, wildcard rejection, apex rejection; response decoding for
  `saved`, `failed` with string and array validations, missing uuid, `deleted`,
  `not found`; delete blocked by children; reconfigure called only after a
  write, after a partial failure, and from `Records()` while pending; retry
  only on idempotent calls; readiness cache and detachment; listeners answer
  `GET /` before the upstream probe has finished.
- Fake (`test/fake`): in-memory config table with the real row shape, a
  separate served table that only `reconfigure` publishes, fault injection per
  operation (fail once, time out after commit, return `failed`, acknowledge a
  write without saving it), and a record of the most write requests ever in
  flight at once.
- Reconcile suite (`test/reconcile`, runs in CI): imports external-dns
  v0.24.0's `plan`, `registry/txt` and `provider/webhook` client packages and
  drives them against the real binary and the fake, so the planner, the TXT
  registry and the webhook protocol are all the pinned real code. Scenarios:
  create; a second reconcile is a no-op; target change; TTL change;
  multi-target add and remove; delete; an unrelated hand-made row and a
  hand-made alias are untouched throughout; a TXT row with another owner ID is
  ignored; fault injection at each step (TXT create succeeds then A create
  fails; A create committed but response lost; partial update; A delete
  succeeds then TXT delete fails; reconfigure fails and the next plan is empty;
  TXT create, A create, update and A delete each acknowledged by the firewall
  but not saved; process restart with a pending reconfigure). Each scenario
  checks the config and served tables within three reconciles. The failed
  TXT delete case runs with the default settings and expects the retained claim
  described in section 12. Separate scenarios set the registry owner and expect
  the claim to be removed after a restart and empty plans, refreshed when
  external-dns uses the name again, and not applied to a hand-made row (6.5).
  In a separate scenario, a name whose registry value is over 255
  bytes stays unwritten while another name is created, updated and deleted.
- End-to-end (`-tags e2e`, CI on PRs): protocol level against the fake:
  negotiate, records, apply with a create and a delete, 406/503, readiness
  reflecting upstream failure.
- Integration (`-tags integration`, manual): against a real firewall with
  `extdns-itest-<label>-<rand>` names under a configured domain, sweep
  leftovers at start, cleanup at end. Includes the TXT round trip, the
  local-data-before-cache ordering (query a name, get NXDOMAIN, add it,
  reconfigure, query again), a timed 282-row create-and-delete batch recorded
  in the run log and read back after each half so every acknowledged row is
  proven present and then absent, and a read-only look at what a wildcard row
  makes Unbound serve for the apex, an explicit child and a missing child.
- Known-bad control: every test that asserts "nothing was written" or "nothing
  unrelated changed" is paired with a case that proves the assertion fires.

## 11. Release engineering

- Releases are cut by hand, not by release-please: a `chore(release): X.Y.Z`
  pull request that bumps `CHANGELOG.md`, then a `vX.Y.Z` tag pushed at the
  merge commit.
- `.github/workflows/docker-publish.yml` builds `linux/amd64,linux/arm64` with
  Buildx and attaches an SBOM and provenance, pushing to
  `ghcr.io/lukeevanstech/external-dns-opnsense-webhook`: `X.Y.Z` and `X.Y` from
  a tag, `main` from a push to the default branch, and the short commit SHA for
  every build. Pull requests build without pushing. Distroless static nonroot
  image, `EXPOSE 8888/tcp`.
- CI (`.github/workflows/ci.yaml`): golangci-lint v2, `go test -race` with a
  `go mod tidy` check, the end-to-end and reconcile suites, govulncheck,
  actionlint + zizmor. super-linter runs from `LukeEvansTech/shared-workflows`
  in `.github/workflows/lint.yml` with `soft-launch: false`, its own Go linters
  disabled because the bundled golangci-lint predates this module's Go version
  (house gate: run the real image locally before pushing).
- Renovate via `github>LukeEvansTech/renovate-config`. Digest pinning of the
  image in the consuming cluster is Renovate's job.
- `AGENTS.md` carries the fleet Go conventions.

## 12. Risks and open items

- **Alias `_children` shape** is read from 26.1/26.7 source. A future OPNsense
  change to the grid could alter it; the integration suite catches that, and
  `searchHostAlias` remains a fallback path behind a build-time constant.
- **`txtsupport` general option**: when enabled, OPNsense also emits every
  row's `description` as a TXT record. The owner marker would then be visible
  in DNS. Harmless; documented.
- **Registry TXT under 255 bytes**: label strings here are around 105
  characters; a long namespace/name pair could approach the cap. The provider
  refuses rather than truncates, the metric makes it visible, and only the name
  that row covers stays unwritten (6.2 step 4).
- **Hand-made aliases on managed rows** block deletion (6.2 step 5) by design;
  `externaldns_webhook_opnsense_delete_blocked_total` makes it visible and the
  operator re-homes or removes the alias.
- **Pagination is offset-based**; the consistency rules in 6.1 detect a moving
  table and restart, they cannot make a single read atomic. A page can still
  exceed 64 KiB if rows carry many children; that no longer matters on 26.7.1+
  (kTLS disabled by default) and the page size is configurable.
- **Migration outage window** is accepted. The zero-window alternative is to
  pre-seed one registry TXT row per declared name with the exact label string
  external-dns would write, so the new controller finds every row owned on its
  first reconcile; it needs no provider feature, only a script, but it
  duplicates the registry's serialisation and was not chosen. Available if the
  measured window turns out unacceptable.
- **Orphan registry TXT rows** stay when the data row's delete succeeds and the
  TXT delete then fails (phase 3 succeeds, phase 4 fails), or when the TXT row is
  held back from phase 4 although its own data row went (the name's other record
  type failed, or the endpoint had no label). No later plan deletes them. With
  `OPNSENSE_TXT_OWNER_ID` set the provider removes them on a later read
  (section 6.5), also after a restart and when every later plan is empty.
  Without it they are permanent until swept, and the reconcile suite pins that.
  A check by hand is needed before reusing a name when the setting is absent,
  and for a row counted as `held` or `unmatched`: verify the original claim is
  unchanged (uuid, name and exact value) and all data it covers is absent, in
  both address families and with no aliases, before removing it. The provider
  keeps no persistent history of delete requests. Data created by hand at the
  name is therefore taken for the registry's own if it is there before the first
  read that would have shown the row without data, or if the process restarts
  while both are there. Before reusing a name by hand, wait for a read after the
  delete and for `externaldns_webhook_opnsense_retained_claims` to be 0 in every
  state, or check that no counted row is for that name: `waiting` and `held`
  rows are logged when first seen, `unmatched` rows at debug level.
- **Unbound restart per apply**: each apply with changes stops and starts
  Unbound (cache preserved unless `cacheflush` is set).
  `--min-event-sync-interval` on the controller bounds the rate if HTTPRoute
  churn ever makes this noisy.
