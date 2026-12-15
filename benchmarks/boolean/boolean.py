"""Run the document-only Boolean benchmark against a disposable Redis or memory."""
import csv
from datetime import datetime
from pathlib import Path
import subprocess
import sys
from statistics import mean
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "common"))
from redis_backend import temporary_redis


def run(build, backend):
    folder = Path("results/boolean") / f"boolean_{backend}_{datetime.now():%Y%m%d_%H%M%S_%f}"
    folder.mkdir(parents=True)
    raw = folder / "queries.csv"
    exe = build / "bench_boolean"
    if backend == "redis":
        with temporary_redis() as db:
            print(f"Temporary Redis {db.version}", flush=True)
            with db.session(build) as port:
                subprocess.run([exe, port, raw], check=True)
            if db.command("DBSIZE") != "0":
                raise RuntimeError("Redis session data remained after client exit")
    elif backend == "memory":
        subprocess.run([exe, "--memory", raw], check=True)
    else:
        raise ValueError("Expected redis or memory")
    summarize(folder)


def summarize(folder):
    with (folder / "queries.csv").open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    metrics = ["real_blocks", "fetched", "document_ms", "written", "write_ms", "total_ms"]
    with (folder / "summary.csv").open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["result_docs", "query_type", "rounds"] + ["mean_"+k for k in metrics])
        for n in sorted({int(r["result_docs"]) for r in rows}):
            group = [r for r in rows if int(r["result_docs"]) == n]
            if len({r["real_blocks"] for r in group}) != 1:
                raise RuntimeError("Unequal real block counts")
            for op in ("AND", "OR", "A-O-N"):
                subset = [r for r in group if r["query_type"] == op]
                values = [round(mean(float(r[k]) for r in subset), 4) for k in metrics]
                writer.writerow([n, op, len(subset), *values])
                print(f"{n:4d} {op:5s}  fetched {values[1]:6.1f}  document {values[2]:6.2f} ms"
                      f"  write {values[4]:6.2f} ms  total {values[5]:6.2f} ms")
    print("Results", (folder / "summary.csv").resolve())


if __name__ == "__main__":
    run(Path(sys.argv[1]), sys.argv[2])
