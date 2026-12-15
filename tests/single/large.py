"""Reproduce the same query pairs across changes to bucket ordering."""
import csv
from pathlib import Path
import subprocess
import sys

build, config = map(Path, sys.argv[1:])
words = """return desk timing franchise aside mystery forgo neatly unquestionably unsure
           copied flyer commando cheered salaried cowboy sideration imaginable reckon hypertrophic""".split()
queries = [w for w in words for _ in range(2)]
settings = build / "large.conf"
settings.write_text(config.read_text() + f"\nN_emails = 10000\nfolder_output = {build}\n")
subprocess.run([build / "output_executable", settings, "--memory", "--verify", *queries], check=True)
with (build / "dswsse_10000_memory.csv").open() as f:
    rows = list(csv.DictReader(f))
assert len(rows) == len(queries)
for r in rows:
    assert int(r["target_blocks"]) == int(r["fetched"]) == int(r["misses"]) + int(r["padding"])
    assert int(r["cache_before_write"]) == int(r["written"]) + int(r["cache_after"])
for a,b in zip(rows[::2], rows[1::2]):
    assert a["fetched"] == b["fetched"] and a["matched_docs"] == b["matched_docs"]
print("Bucket counts verified for all 40 queries")
