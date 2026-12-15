"""Run the split-index workload. One fresh client per repetition."""
import argparse
import csv
import hashlib
import json
import platform
import subprocess
import sys
import tempfile
from collections import Counter
from contextlib import nullcontext
from datetime import datetime
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "common"))
from redis_backend import temporary_redis

SIZES = (1024, 2048, 4096, 8192)
REPEATS = 5
PAIRS = 50


def workload(folder, size=None):
    frequency = Counter()
    files = sorted((p for p in folder.iterdir() if p.is_file()),
                   key=lambda p: (len(p.name.encode()), p.name.encode()))
    for path in files[:size or min(SIZES)]:
        with path.open("rb") as stream:
            words = stream.readline().rstrip(b"\r\n").split(b",")
            frequency.update(set(words) - {b""})
    if size is not None:
        # Java String.compareTo uses UTF-16 code units.
        if len(frequency) < 10:
            raise ValueError("Need ten distinct nonempty keywords")
        return sorted(frequency, key=lambda w: w.decode("utf-8").encode("utf-16-be"))[:10]
    ranked = sorted(frequency, key=lambda w: (-frequency[w], w))
    if len(ranked) < PAIRS:
        raise ValueError("Insufficient distinct keywords")
    return [ranked[i * len(ranked) // PAIRS] for i in range(PAIRS) for _ in range(2)]


def read(path):
    with path.open(newline="") as stream:
        return list(csv.DictReader(stream))


def save(path, rows):
    with path.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def validate(meta, rows, n, queries):
    if int(meta["docs"]) != n or len(rows) != len(queries) or int(meta["keywords_per_filter"]) != 128:
        raise ValueError("Unexpected corpus, split setting or query count")
    columns, bits = int(meta["bf_columns"]), int(meta["bf_bits"])
    stride = (columns+7)//8
    depth = max(1, ((bits+7)//8-1).bit_length())
    if int(meta["matrix_bytes_per_party"]) != stride*((bits+7)//8)*8:
        raise ValueError("Incorrect matrix size")
    prev = 0
    for r in rows:
        v = {k: int(x) for k,x in r.items() if not k.endswith("_ms")}
        fetched, written = v["fetched"], v["written"]
        if not (fetched == v["target_blocks"] == v["misses"]+v["padding"]
                and v["candidate_blocks"] == v["hits"]+v["misses"]
                and prev+fetched == v["cache_before_write"] == v["cache_after"]+written
                and not v["recovery_writes"]
                and v["key_bytes"] == 14*(23+18*depth) and v["reply_bytes"] == 14*stride
                and v["write_bytes"] == 1068*written+16*((written+511)//512)
                and v["cache_before_bytes"] >= v["cache_after_bytes"]
                and float(r["total_ms"])+0.00001 >= sum(float(r[k]) for k in
                    ("keyword_ms","document_ms","write_ms"))):
            raise ValueError(f"Accounting mismatch for {n} documents, query {r['query']}")
        prev = v["cache_after"]
    return [(r["matched_docs"], r["rejected_docs"], r["candidate_blocks"], r["fetched"]) for r in rows]


def collect(cli, source, dest, lex10=False, db=None):
    backend = "redis" if db is not None else "memory"
    config = source.read_text()
    fields = dict(line.split("=", 1) for line in config.splitlines()
                  if "=" in line and not line.strip().startswith("#"))
    fields = {k.strip(): v.strip() for k,v in fields.items()}
    folder = Path(fields["folder_emails"])
    if lex10:
        words = {n: workload(folder, n) for n in SIZES}
    else:
        words = dict.fromkeys(SIZES, workload(folder))
    queries = words[SIZES[0]]
    fields.update(Keywords_per_filter=128, Bloom_bits=0, N_queries=len(queries))
    if db is not None:
        fields.pop("port", None)  # Assigned per session by the launcher.
    config = "".join(f"{k} = {v}\n" for k,v in fields.items()
                     if k not in ("N_emails", "folder_output"))
    info = dict(sizes=SIZES, queries=len(queries), repeats=REPEATS, backend=backend,
                client_merge="shared-key-batch-256", retrieval_unit="encrypted_blocks",
                workload_sha256=hashlib.sha256(b"\0".join(queries)).hexdigest(),
                executable_sha256=hashlib.sha256(cli.read_bytes()).hexdigest(),
                platform=platform.platform(), python=platform.python_version(),
                cpu=next((line.split(":",1)[-1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                          if line.startswith("model name")), "unknown"))
    if db is not None:
        info.update(tcp_nodelay=True,
                    redis_version=db.version, redis_persistence=False, transport="localhost TCP",
                    server_sha256=hashlib.sha256((cli.parent/"server").read_bytes()).hexdigest())
    if lex10:
        info["workload"] = "lex10"
        info["workload_sha256"] = {n: hashlib.sha256(b"\0".join(seq)).hexdigest()
                                   for n, seq in words.items()}
    (dest/"environment.json").write_text(json.dumps(info, indent=2)+"\n")
    (dest/"settings.conf").write_text(config)
    data, builds, checks = [], [], []
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        for n in SIZES:
            queries = words[n]
            cfg = work/"run.conf"
            for run in range(REPEATS+1):
                session = db.session(cli.parent) if db is not None else nullcontext()
                with session as port:
                    endpoint = f"port = {port}\n" if db is not None else ""
                    cfg.write_text(config+endpoint+f"N_emails = {n}\nfolder_output = {work}\n")
                    args = [cli, cfg] + (["--memory"] if db is None else [])
                    if not run:
                        args.append("--verify")
                    subprocess.run(args+queries, stdout=subprocess.DEVNULL, check=True,
                                   timeout=300 if db is not None else None)
                if db is not None and db.command("DBSIZE") != "0":
                    raise RuntimeError("Redis session data remained after client exit")
                meta, = read(work/f"dswsse_{n}_{backend}_setup.csv")
                rows = read(work/f"dswsse_{n}_{backend}.csv")
                signature = validate(meta, rows, n, queries)
                if not run:
                    expected = signature
                    checks.append(dict(docs=n, verified_queries=len(rows), matched_docs=sum(int(r["matched_docs"]) for r in rows)))
                    print(f"{n} docs: plaintext verification passed", flush=True)
                    continue
                if expected != signature:
                    raise ValueError("Measured results disagree with verified workload")
                builds.append(dict(run=run, **meta))
                if lex10:
                    for r, word in zip(rows, queries):
                        r["keyword"] = word.decode("utf-8")
                for r in rows:
                    r["retrieval_ms"] = round(float(r["keyword_ms"])+float(r["document_ms"]),6)
                data.extend(dict(docs=n, run=run, **r) for r in rows)
                print(f"  {run}/{REPEATS}: {sum(float(r['total_ms']) for r in rows)/len(rows):.2f} ms/query", flush=True)
            save(dest/"verified.csv", checks)
            save(dest/"queries.csv", data)
            save(dest/"setup.csv", builds)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("config", type=Path)
    parser.add_argument("--lex10", action="store_true")
    parser.add_argument("--redis", action="store_true")
    args = parser.parse_args()
    prefix = "lex10" if args.lex10 else "split128"
    if args.redis:
        prefix += "_redis"
    with temporary_redis() if args.redis else nullcontext() as db:
        if db is not None:
            print(f"Temporary Redis {db.version} on 127.0.0.1:{db.port}", flush=True)
        dest = Path("results/single")/datetime.now().strftime(prefix+"_%Y%m%d_%H%M%S")
        dest.mkdir(parents=True)
        print(dest, flush=True)
        collect(args.cli, args.config, dest, args.lex10, db)
    subprocess.run([sys.executable, "-B", Path(__file__).with_name("report.py"), dest], check=True)
    print(f"Benchmark complete: {(dest/'report.md').resolve()}")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, subprocess.SubprocessError) as exc:
        sys.exit(f"Benchmark failed: {exc}")
