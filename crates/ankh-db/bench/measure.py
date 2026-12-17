# /// script
# requires-python = ">=3.11"
# dependencies = ["psycopg==3.3.10", "argon2-cffi==25.1.0"]
# ///
"""Measure the account SQL on a private Unix socket. Never use an existing cluster."""

import argparse
import hashlib
import json
import os
import queue
import shlex
import statistics
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

import psycopg
import queries
from argon2 import PasswordHasher

HERE = Path(__file__).resolve().parent
PAGE = 50
ROUNDS = 7


@contextmanager
def cluster():
    for k in list(os.environ):
        if k.startswith("PG"):
            del os.environ[k]
    scratch = Path.cwd() / "tmp"
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as root:
        data = Path(root) / "db"
        ctl = ["pg_ctl", "-D", data, "-w", "-s"]
        subprocess.run(
            [
                "initdb",
                "-D",
                data,
                "--auth-local=trust",
                "--auth-host=reject",
                "--locale=C",
                "--encoding=UTF8",
                "--no-sync",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        subprocess.run(
            [
                *ctl,
                "-l",
                Path(root) / "log",
                "-o",
                f"-h '' -k {shlex.quote(root)}",
                "start",
            ],
            check=True,
        )
        try:
            yield {
                "host": root,
                "dbname": "postgres",
                "autocommit": True,
                "prepare_threshold": None,
            }
        finally:
            subprocess.run([*ctl, "stop"], check=True)


def explain(db, sql):
    plans = []
    for _ in range(ROUNDS + 1):
        with db.transaction(force_rollback=True):
            plan = db.execute(
                "EXPLAIN (ANALYZE,BUFFERS,WAL,FORMAT JSON) " + sql
            ).fetchone()[0][0]
            plans.append(plan)
    plans = sorted(plans[1:], key=lambda item: item["Execution Time"])
    median = plans[len(plans) // 2]
    node = median["Plan"]
    return {
        "ms": median["Execution Time"],
        "blocks": node["Shared Hit Blocks"] + node["Shared Read Blocks"],
        "wal_bytes": statistics.median(p["Plan"]["WAL Bytes"] for p in plans),
        "plan": median,
    }


def pages(db, spec):
    select, a, where, created, order = spec
    base = f"{select} WHERE {where}"
    suffix = f" ORDER BY {a}.created_at {order},{a}.id {order}"
    expected = db.execute(base + suffix + f" LIMIT {PAGE * 3}").fetchall()
    first = base + suffix + f" LIMIT {PAGE + 1}"
    previous = None
    seen = []
    for _ in range(3):
        page = first
        if previous:
            op = ">" if order == "ASC" else "<"
            page = (
                base
                + f" AND ({a}.created_at,{a}.id) {op} ('{previous[created].isoformat()}','{previous[0]}')"
                + suffix
                + f" LIMIT {PAGE + 1}"
            )
        rows = db.execute(page).fetchall()
        seen.extend(rows[:PAGE])
        if len(rows) <= PAGE:
            break
        previous = rows[PAGE - 1]
        assert previous[created] == rows[PAGE][created], (
            "fixture must cross tied timestamps"
        )
    assert expected and seen == expected
    ids = [str(r[0]) for r in seen]
    assert len(ids) == len(set(ids))
    return {
        "ids": hashlib.sha256("".join(ids).encode()).hexdigest(),
        "first": explain(db, first),
        "cursor": explain(db, page),
    }


def distribution(sample):
    return {
        "p50_ms": round(statistics.median(sample), 4),
        "p95_ms": round(sorted(sample)[(95 * len(sample) - 1) // 100], 4),
    }


def requests(pool, sql, concurrency):
    barrier = threading.Barrier(concurrency)

    def worker(index):
        # Each caller uses its own valid user and device. Avoid artificial
        # contention on a single device row.
        who = 1 + 110 * index
        statements = [
            [
                q.replace("web1", f"web{who}")
                .replace("device1", f"device{who}")
                .replace("user-1@", f"user-{who}@")
                for q in batch
            ]
            for batch in sql
        ]
        samples = []
        for _ in range(32):
            # Start simultaneous requests each round. Do not let a fast worker
            # take its own connection repeatedly while another starves.
            barrier.wait()
            start = time.perf_counter_ns()
            waits, writes = 0, 0
            try:
                for batch in statements:
                    before = time.perf_counter_ns()
                    db = pool.get()
                    waits += time.perf_counter_ns() - before
                    try:
                        for stmt in batch:
                            result = db.execute(stmt)
                            if result.description:
                                assert len(result.fetchall()) == 1
                            if result.statusmessage.startswith("UPDATE "):
                                writes += result.rowcount
                    finally:
                        pool.put(db)
            except BaseException:
                barrier.abort()
                raise
            samples.append(
                (waits / 1e6, (time.perf_counter_ns() - start) / 1e6, writes)
            )
        return samples[2:]

    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        samples = [
            s for batch in executor.map(worker, range(concurrency)) for s in batch
        ]
    return {
        "round_trips": sum(map(len, sql)),
        "queries": sum(q not in ["BEGIN", "COMMIT"] for batch in sql for q in batch),
        "device_updates": statistics.mean(s[2] for s in samples),
        "wait": distribution([s[0] for s in samples]),
        "elapsed": distribution([s[1] for s in samples]),
    }


def auth(config, legacy):
    pool = queue.Queue()
    try:
        for _ in range(16):
            pool.put(psycopg.connect(**config))
        return {
            f"{method}_{n}": requests(pool, sql, n)
            for method, sql in [
                (
                    "web",
                    [queries.WEB[:-1], queries.WEB[-1:]]
                    if legacy
                    else [[queries.WEB_NOW]],
                ),
                ("device", [queries.DEVICE] if legacy else [[queries.DEVICE_NOW]]),
            ]
            for n in [1, 20]
        }
    finally:
        while not pool.empty():
            pool.get().close()


def password():
    ph = PasswordHasher(
        time_cost=2, memory_cost=19456, parallelism=1, hash_len=32, salt_len=16
    )
    result = {}
    stored = ph.hash("benchmark")
    for label, action in [
        ("hash", lambda: ph.hash("benchmark")),
        ("verify", lambda: ph.verify(stored, "benchmark")),
    ]:
        sample = []
        for _ in range(21):
            start = time.perf_counter_ns()
            action()
            sample.append((time.perf_counter_ns() - start) / 1e6)
        result[label] = distribution(sample[1:])
    return result


def measure(db, legacy):
    db.execute("VACUUM ANALYZE")
    return {
        "lists": {
            name: pages(db, spec) for name, spec in queries.lists(legacy).items()
        },
        "writes": {
            name: explain(db, sql) for name, sql in queries.writes(legacy).items()
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sql", type=Path, default=HERE.parent / "sql")
    parser.add_argument("--out", type=Path, default=Path("tmp/ankh-plans.json"))
    args = parser.parse_args()
    with cluster() as config, psycopg.connect(**config) as db:
        data = {
            "postgres": db.execute("SHOW server_version").fetchone()[0],
            "argon2id": password(),
        }
        db.execute((args.sql / "schema.sql").read_text())
        db.execute((HERE / "seed.sql").read_text())
        data["legacy"] = measure(db, True)
        data["legacy"]["requests"] = auth(config, True)
        with db.transaction():
            for name in ["identity_v5", "shared", "jobs", "actions", "ledger"]:
                db.execute((args.sql / f"{name}.sql").read_text())
            db.execute(
                "ALTER TABLE namespaces DROP COLUMN tier,DROP COLUMN gen,DROP COLUMN limits_override; DROP TABLE ankh_schema_version"
            )
        # Simulate fresh sign-ins after the mandatory migration reset.
        db.execute("UPDATE device_sessions SET revoked_at=NULL")
        db.execute("""INSERT INTO signup_answers(user_id,question_key,answer)
                   SELECT id,'interest','Synthetic answer' FROM users WHERE waitlisted""")
        data["converted"] = measure(db, False)
        global_sql, by_user = (
            (HERE.parent / "sql/list_indexes.sql").read_text().split("\n\n", 1)
        )
        db.execute(global_sql)
        data["global"] = measure(db, False)
        data["single_user_index_bytes"] = db.execute(
            "SELECT pg_relation_size('sessions_user_id_idx')"
        ).fetchone()[0]
        db.execute(by_user)
        data["indexed"] = measure(db, False)
        data["indexed"]["requests"] = auth(config, False)
        db.execute((HERE / "candidates.sql").read_text())
        data["extra"] = measure(db, False)
        data["index_bytes"] = dict(
            db.execute("""SELECT indexrelname,pg_relation_size(indexrelid)
            FROM pg_stat_user_indexes WHERE indexrelname LIKE '%_page'""").fetchall()
        )
        for name, case in data["legacy"]["lists"].items():
            assert all(
                case["ids"] == data[phase]["lists"][name]["ids"]
                for phase in ["converted", "global", "indexed", "extra"]
            )
    args.out.parent.mkdir(exist_ok=True, parents=True)
    args.out.write_text(json.dumps(data, indent=2) + "\n")
    for phase in ["legacy", "converted", "global", "indexed", "extra"]:
        for name, case in data[phase]["lists"].items():
            print(
                phase,
                name,
                *[(case[k]["ms"], case[k]["blocks"]) for k in ["first", "cursor"]],
            )
        for name, case in data[phase]["writes"].items():
            print(phase, name, case["ms"], case["blocks"], case["wal_bytes"])
        print(data[phase].get("requests", {}))
    print(data["argon2id"], data["index_bytes"])


if __name__ == "__main__":
    main()
