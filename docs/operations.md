# Operating meiosis

One binary, one directory, SQLite. Nothing here needs an external service.

## What lives where

```
<repo>/.meiosis/
  meiosisd.db            the object graph (SQLite, WAL mode)
  git/NAME.git/          bare repositories served by `mei serve`
  human.private.key      signs intents, tokens, ref updates  (SECRET)
  human.public.key       the trusted issuer key
  agent.private.key      the agent's signing key              (SECRET)
  agent.public.key
  config.yaml            repo: . / format / strict / secrets
<repo>/.agents/
  meiosis-capability.json   the agent's token (a credential)  (SECRET)
  AGENTS.md
```

`mei init` adds the secrets to `.gitignore`. Keep them out of version control.

## First run

```sh
mei serve        # sets the repository up if needed, then serves git + MCP + API
```

Serves `http://127.0.0.1:8484/NAME.git` (git), `/mcp` (MCP over HTTP), `/api/v1/`
(JSON API) and `/metrics` (Prometheus, loopback clients only). Bind to anything but
loopback only behind TLS: tokens are bearer credentials.

## Configuration

`.meiosis/config.yaml`:

| key | values | meaning |
|---|---|---|
| `strict` | `true` (default after init) / `false` | `true` forbids running without capability tokens, and `--allow-unauthenticated` is refused |
| `secrets` | `warn` (default) / `block` / `off` | credential scanning of pushes; `block` refuses high-confidence matches |

Flags override config; `mei serve --help` lists them.

## Backup and restore (NFR-3.3)

```sh
mei backup /backups/meiosis-2026-11-10            # safe while the server runs
mei backup /backups/with-keys --include-keys       # also copies private keys: protect it
mei restore /backups/meiosis-2026-11-10 --repo /srv/project
```

A backup holds a snapshot of the database taken in one transaction, a mirror
clone of each served repository, the config and a manifest with the database's
SHA-256. `restore` verifies the checksum and SQLite's integrity check before it
changes anything, and will not overwrite an existing database without `--force`.

**Do not copy `meiosisd.db` while the server is running.** In WAL mode the
database is the `.db`, `.db-wal` and `.db-shm` files together, and a file copy
can catch them out of step. `mei backup` (or `sqlite3 meiosisd.db ".backup FILE"`)
does not.

**Keys are not in a backup unless you ask.** Without them a restored server
keeps every record, and tokens and signatures stay verifiable from the public
keys, but it cannot sign anything new. Store the private keys separately.

After a restore, start the server and check `mei status` and `mei refs`.
(Replaying the audit log to prove a restore reproduced the same graph, NFR-3.4,
needs the audit log, which is M3.)

## Upgrades

Schema migrations run on start and only add tables; there is no downgrade. Take
a backup first. A release states the oldest version it can upgrade from.

## Monitoring

`GET /metrics` (loopback only unless `MetricsRemote` is set in code) exposes, in
Prometheus text format: `meiosis_up`, `meiosis_build_info{version}`,
`meiosis_http_requests_total{route,code}`,
`meiosis_http_request_duration_seconds{route}`,
`meiosis_tool_calls_total{tool,outcome}` and
`meiosis_tool_call_duration_seconds{tool}`. Label values come from a fixed set;
nothing a client sends becomes a label.

Logs are structured (`log/slog`, text) on standard error. **Not provided:**
OpenTelemetry traces (NFR-5.5), and metrics for pushes (they are handled by git
hooks, separate processes; use `mei refs`).

## Capacity

One SRS performance target is checked in CI: NFR-1.4, recomputing a change's
standing in under 200 ms at the 99th percentile. `make budget` measures it on a
ref that moved 200 times over a 300-file tree since the change landed, with the
last push breaking it (the worst case, a full walk); it fails the build above
the budget. It runs without the race detector, which slows code several times
over. Measured: p99 about 55 ms on a laptop (`go test ./internal/graph -bench
ChangeStanding`).

The other targets (NFR-1.x, NFR-2.x) have no benchmark in CI yet and should not
be treated as met. Measured and recorded: forking a workspace takes about
0.35 ms whether it holds 10 files or 1,000 (`go test ./internal/graph -bench
ForkAttempt`).

## Change standing (FR-4.10, FR-3.6)

Every change delivered to a ref has a live standing, recomputed on each read
from the recorded pushes and their world manifests (never the working
directory), and never stored:

| state | meaning |
|---|---|
| `verified` | every requirement is met at the ref's tip by independent passing evidence that is fresh or carried, and no pinned document has changed |
| `stale` | the requirements were met when the change landed, but the evidence no longer holds at the tip, or a pinned document has changed |
| `unverified` | the requirements were never met, or no push to the ref carried the attempt's world |

The requirement is one independent passing `test-run`. A stale change names the
first push that broke it: its commit, who pushed it, when, and the path that
changed (or "the world changed" for evidence with no footprint). Evidence that
expired or was superseded makes a change stale with no push to blame.

A context pin is compared with the file's digest in the tip's manifest. A
changed or deleted pinned document makes every attempt on that intent stale:
delivered ones, and ones still in flight (for intents of this repository, or
with a change on the ref). Pins that are URLs or issue IDs are reported
`unchecked`.

```sh
mei standing                        # every change on main, and what is stale
mei standing att_…                  # one change: landed, unmet, the culprit push, pins
mei standing --ref refs/heads/release --name web --format json
```

The same report is the `change_standing` tool (MCP and `POST
/api/v1/tools/change_standing`). A token bound to an intent sees only that
intent's changes.
