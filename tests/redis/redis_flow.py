"""Run one end-to-end experiment against a disposable Redis process."""
import csv
from pathlib import Path
import subprocess as sp
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/"benchmarks"/"common"))
from redis_backend import temporary_redis


def test(tmp, build, source):
    with temporary_redis() as db:
        db.command("SET", "sentinel", "retained")
        with db.session(build) as listen:
            config = tmp / "test.conf"
            config.write_text(source.read_text() + f"\nport = {listen}\nfolder_output = {tmp}\n")
            sp.run([build / "output_executable", config, "--verify",
                    "oil", "oil", "desk", "missing_dswsse", "desk"],
                   timeout=60, check=True)
        with next(tmp.glob("*_redis.csv")).open() as f:
            rows = list(csv.DictReader(f))
        assert len(rows) == 5 and int(rows[0]["matched_docs"]) > 0
        assert rows[0]["fetched"] == rows[1]["fetched"]
        assert rows[3]["matched_docs"] == "0"
        assert db.command("GET", "sentinel") == "retained" and db.command("DBSIZE") == "1"
        print("Redis session cleanup and unrelated data verified")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as scratch:
        try:
            test(Path(scratch), Path(sys.argv[1]), Path(sys.argv[2]))
        except (RuntimeError, sp.SubprocessError) as exc:
            sys.exit(f"Redis test failed: {exc}")
