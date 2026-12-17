# Account query measurements

Run `uv run crates/ankh-db/bench/measure.py` from the repository root.
Install PostgreSQL with `initdb`, `pg_ctl` and `libpq` first. Add `--offline`
after `run` to use cached Python packages. The script starts a disposable
cluster in `tmp/` with TCP disabled and ignores PostgreSQL environment
variables. It prints a summary and saves the median plans, timings and
ordered ID digests in `tmp/ankh-plans.json`.

## Workload

Seed 30,000 users (including 1,200 verified waitlisted users),
5,000 organizations, 90,512 web sessions and 10,000 device sessions. Each
user has three web sessions. One user has 512 additional sessions spread
over eight dates. Convert the same data with the shared SQL and restore
the synthetic device fixtures after the migration reset. Measure again
after installing each set of indexes in the tables below.
The harness exercises the SQL directly. Migration and runtime privilege
tests run separately.

Use 50 rows plus one lookahead. Compare the first three pages against a
single ordered query and compare IDs across schemas. Check tied timestamps
at page boundaries. Use the state expression in the admin query. As in a
custom plan, omit filters whose parameters are null. The legacy waitlist
query uses the equivalent stored state. The JSON includes first-page and
cursor plans from `EXPLAIN (ANALYZE, BUFFERS, WAL)`. Discard one warmup and
take the median of seven executions. Roll back each write measured with `EXPLAIN`.

## Observations on PostgreSQL 15.19 and Apple M2 Max

Each cell gives first-page execution time in milliseconds and shared
blocks hit or read. These synthetic measurements reflect local machine
load and data distribution.

| Page | Legacy | Converted | Global pages | Release | With device index |
| --- | ---: | ---: | ---: | ---: | ---: |
| Verified waitlist | 5.425 / 1,222 | 9.021 / 2,171 | 0.103 / 359 | 0.189 / 359 | 0.135 / 359 |
| All users | 15.631 / 1,222 | 50.493 / 2,063 | 0.090 / 310 | 0.236 / 310 | 0.143 / 310 |
| Organizations | 4.569 / 455 | 5.211 / 455 | 0.050 / 187 | 0.072 / 187 | 0.061 / 187 |
| Web sessions | 46.933 / 3,566 | 42.399 / 4,227 | 0.136 / 259 | 0.132 / 267 | 0.127 / 274 |
| One user, 515 sessions | 0.250 / 20 | 0.224 / 23 | 0.899 / 5,582 | 0.034 / 32 | 0.049 / 42 |
| One user, 3 sessions | 0.021 / 9 | 0.023 / 10 | 0.012 / 10 | 0.011 / 11 | 0.014 / 11 |
| Device sessions | 8.430 / 1,037 | 13.895 / 2,420 | 9.120 / 2,420 | 11.938 / 2,420 | 0.082 / 257 |

The global indexes support the verified waitlist, users, organizations
and web sessions. The waitlist index uses the same immutable expression
as the standing view. The global web index can lead PostgreSQL to scan
other users' sessions to find one user's page. For the long history, the
first page touched 5,582 blocks. Replacing the single-column user index with
`(user_id, created_at, id)` reduced that to 32 blocks. This replacement adds
2.9 MiB. Keep all five release indexes.

Compare median write-ahead log bytes for rolled-back statements.

| Write | Converted | Global pages | Release | With device index |
| --- | ---: | ---: | ---: | ---: |
| Insert 128 web sessions | 68,170 | 82,552 | 85,604 | 88,704 |
| Release 128 users | 58,011 | 69,173 | 69,903 | 69,175 |
| Touch one device | 426 | 426 | 426 | 505 |

The extra device index cuts the list to 0.082 ms but adds 79 log bytes
per device request. Assuming devices authenticate more often than admins
page through the list, omit that index. Keep the 15-minute web touch
threshold and 90-day sliding device expiry. Every successful device lookup updated one row.

## Authentication

Use 16 open psycopg connections and 20 simultaneous callers, each with a
distinct valid credential. Discard two warmups per caller, then measure
30 rounds. Timing includes Python scheduling, pool checkout, SQL and
result decoding. The following timings are driver proxies. Measure Rust
pool wait and end-to-end HTTP latency on the deployment host separately.

| Path | Queries / round trips | Wait p95, ms | Elapsed p50 / p95, ms |
| --- | ---: | ---: | ---: |
| Web, legacy | 3 / 5 | 9.04 | 11.22 / 19.88 |
| Web, release | 1 / 1 | 2.76 | 5.75 / 11.20 |
| Device, legacy | 2 / 2 | 10.02 | 13.46 / 23.67 |
| Device, release | 1 / 1 | 4.04 | 5.91 / 12.54 |

Legacy web authentication includes the separate standing query and a
transaction around expiry and touch checks. The release reads standing
with the cookie and uses one statement. Both check expiry on each use.

Argon2id at 19,456 KiB, two passes and one lane took 16.0 ms to hash
and 16.3 ms to verify (20 serial samples, medians). These measurements
use the C library through Python. Size the Rust worker pool separately
on the smaller service.
