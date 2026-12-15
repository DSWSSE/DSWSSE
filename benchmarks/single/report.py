"""Rebuild summary tables and a vector figure from saved measurements."""
import json
import math
import sys
from pathlib import Path
from statistics import mean, stdev
from run import read, save


def summarize(q, setup):
    def avg(field):
        return mean(float(r[field]) for r in q)

    def hit_rate(rows):
        candidates = sum(int(r["candidate_blocks"]) for r in rows)
        return 100*sum(int(r["hits"]) for r in rows)/max(1, candidates)

    meta = setup[0]
    out = {k:int(x) for k,x in meta.items() if k not in ("run", "setup_ms")}
    out.update(samples=len(q), setup_ms=mean(float(r["setup_ms"]) for r in setup))
    for key in ("total_ms","retrieval_ms","keyword_ms","document_ms","write_ms","keygen_ms",
                "party1_ms","party2_ms","merge_ms"):
        out[key] = avg(key)
    for k in q[0]:
        if k.endswith("_ms") and k.startswith(("document_", "write_")) and k not in out:
            out[k] = avg(k)
    out["eval_ms"] = out["party1_ms"]+out["party2_ms"]
    out.setdefault("correction_bytes", 0)  # Reports from before the correction table.
    out["client_static_bytes"] = sum(out[k] for k in
        ("aidx_bytes","bown_bytes","column_map_bytes","client_key_bytes","correction_bytes"))
    for k in ("cache_before_bytes","cache_after_bytes","key_bytes","reply_bytes",
              "write_bytes","matched_docs","rejected_docs","fetched","padding","written","extra_writes"):
        out[k] = avg(k)
    out["peak_cache_bytes"] = max(int(r["cache_before_bytes"]) for r in q)
    out["candidate_hit_pct"] = hit_rate(q)
    if "keyword" not in q[0]:
        out["first_hit_pct"] = hit_rate(q[::2])
        out["repeat_hit_pct"] = hit_rate(q[1::2])
    return {k: round(x,6) for k,x in out.items()}


def figure(path, data, backend):
    # Standard-library SVG so the benchmark also runs on machines without a plotting package.
    parts = ['<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="880" viewBox="0 0 1200 880">',
             '<rect width="1200" height="880" fill="white"/>',
             '<g font-family="DejaVu Sans, sans-serif" fill="#193348">']
    colors = ("#235a86","#128878","#e49743")

    def label(x,y,t,size=15,bold=400,anchor="start"):
        parts.append(f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{bold}" text-anchor="{anchor}">{t}</text>')

    def rect(x,y,w,h,color):
        parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{color}"/>')

    def panel(x,y,title,legend,series,divisor=1,total_field=None):
        label(x,y,title,19,700)
        for j,name in enumerate(legend):
            xx = x + j*510/len(legend)
            rect(xx,y+19,12,12,colors[j])
            label(xx+18,y+30,name,14)
        segments = [[sum(r[k] for k in ks)/divisor for ks in series] for r in data]
        totals = [sum(vals) for vals in segments]
        if total_field:
            totals = [r[total_field] for r in data]
        peak = max(totals)
        scale = 10**math.floor(math.log10(peak/4))
        step = next(n*scale for n in (1,1.5,2,2.5,3,4,5,6,8,10) if n*scale>=peak/4)
        bottom = y+271
        ratio = 196/(4*step)
        for j in range(5):
            yy = bottom-j*49
            rect(x+48,yy,465,1,"#d8e1e7")
            label(x+39,yy+5,f"{step*j:g}",13,400,"end")
        for i,(row,values) in enumerate(zip(data,segments)):
            cx = x+48+(i+.5)*465/len(data)
            top = bottom
            for j,v in enumerate(values):
                top -= v*ratio
                rect(cx-29,top,58,v*ratio,colors[j])
            label(cx,top-8,f"{totals[i]:.2f}",14,700,"middle")
            label(cx,bottom+23,f'{row["docs"]:,}',14,400,"middle")

    label(47,44,"DSWSSE    /    Single-keyword search",27,700)
    store = "Redis over local TCP" if backend == "redis" else "In-memory document store"
    label(47,73,f"128 keywords per filter    ·    {store}    ·    Two DPF parties evaluated sequentially",16)
    panel(47,125,"A    Total including write-back  (ms)",["Keyword","Document","Write-back"],
          [["keyword_ms"],["document_ms"],["write_ms"]],total_field="total_ms")
    panel(634,125,"B    Keyword latency  (ms)",["Key generation","Both parties","Client merge"],
          [["keygen_ms"],["eval_ms"],["merge_ms"]])
    panel(47,494,"C    Encrypted blocks read per query",["Blocks including padding"],[["fetched"]])
    panel(634,494,"D    Client payload  (KiB)",["Static metadata + keys","Mean retained cache"],
          [["client_static_bytes"],["cache_after_bytes"]],1024)
    label(600,826,"Original documents",16,700,"middle")
    label(600,857,"All panels show means. Reads include padding and exclude cache hits.",14,400,"middle")
    path.write_text("\n".join(parts+["</g></svg>"]))


def markdown(path, rows, env, details):
    if env["backend"] == "redis":
        store = f"local Redis {env['redis_version']}"
        timing = ("Document retrieval includes TCP transfers, HMGET and HDEL. "
                  "Write-back includes block selection, address generation, encryption, "
                  "the HSET acknowledgment and local state updates. Redis persistence is disabled.")
    else:
        store = "in-memory storage"
        timing = ("Write-back includes block selection, address generation, encryption, "
                  "the in-memory write and local state updates.")
    lines = [
        "# DSWSSE single-keyword search",
        "",
        f"CPU: {env['cpu']}. The client uses {store} and builds a fresh index for each "
        f"of {env['repeats']} runs per corpus size. Each run contains {env['queries']} queries. "
        "Each filter holds up to 128 keywords. The two DPF parties run sequentially in one process.",
        "",
        "![Latency, document reads and client storage](benchmark.svg)",
        "",
        "## Latency",
        "",
        "All times are in milliseconds. Setup includes the initial upload and is averaged over runs. "
        "Query means cover all timed calls at each corpus size. Retrieval combines keyword and document "
        "search. Total time measures the full search call, including write-back. " + timing,
        "",
        "| Emails | Setup | Keyword | Document | Retrieval | Write-back | Total | SD of run means |",
        "|" + " ---: |"*8,
    ]
    for r in rows:
        lines.append(("| {docs:,} | {setup_ms:.2f} | {keyword_ms:.2f} | {document_ms:.2f} | "
                      "{retrieval_ms:.2f} | {write_ms:.2f} | "
                      "{total_ms:.2f} | {run_mean_sd_ms:.2f} |").format(**r))
    lines += ["", "Keyword search includes key generation, both evaluations, unmasking, "
              "merging split columns by document ID and temporary buffer management.", "",
              "| Emails | Key generation | Party 1 | Party 2 | Client merge | Merge share of total |",
              "| ---: | ---: | ---: | ---: | ---: | ---: |"]
    for r in rows:
        lines.append(("| {docs:,} | {keygen_ms:.3f} | {party1_ms:.2f} | {party2_ms:.2f} | {merge_ms:.2f} | ".format(**r))
                     +f"{100*r['merge_ms']/r['total_ms']:.1f}% |")
    lines += ["", "## Storage", "",
              "Sizes are logical KiB. Both parties share one matrix in the local simulation. "
              "Mean cache size is measured after write-back and peak size before write-back. "
              "Container, allocator, temporary buffer and Redis overhead are excluded.",
              "", "| Emails | Columns | Matrix per party | Initial document index | Client state | Mean cache | Peak cache |",
              "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
    for r in rows:
        lines.append(f"| {r['docs']:,} | {r['bf_columns']:,} | " + " | ".join(f"{r[k]/1024:,.2f}" for k in
                  ("matrix_bytes_per_party","initial_document_bytes","client_static_bytes","cache_after_bytes","peak_cache_bytes"))+" |")
    lines += ["", "## Document reads", "",
              "The fetched block count includes padding and excludes cache hits.",
              "", "| Emails | Mean blocks fetched |", "| ---: | ---: |"]
    for r in rows:
        lines.append("| {docs:,} | {fetched:.2f} |".format(**r))
    lines += ["", "## Keyword search and write-back traffic", "",
              "Estimated protocol payload per query in KiB.", "",
              "| Emails | DPF keys | Both replies | Write-back |", "| ---: | ---: | ---: | ---: |"]
    for r in rows:
        lines.append(f"| {r['docs']:,} | " + " | ".join(f"{r[k]/1024:,.2f}" for k in
                  ("key_bytes","reply_bytes","write_bytes"))+" |")
    if details:
        lines += ["", "## Lexicographic workload", "",
                  "Each run queries the first ten nonempty keywords of its corpus in order. "
                  "The cache persists within a run. Times are in milliseconds and counts are means across runs.",
                  "", "[Per-keyword results](keywords.csv)", "",
                  "| Emails | Order | Keyword | Matches | Blocks read | Blocks written | Keyword time | Document time | Retrieval | Write-back | Total |",
                  "|" + " ---: |"*11]
        for item in details:
            lines.append(("| {docs:,} | {query} | {keyword} | {matched_docs:.0f} | {fetched:.0f} | {written:.1f} | "
                          "{keyword_ms:.3f} | {document_ms:.3f} | {retrieval_ms:.3f} | {write_ms:.3f} | {total_ms:.3f} |").format(**item))
    else:
        lines += ["", "## Cache and padding", "",
                  "The workload samples 50 evenly spaced terms ranked by frequency in the smallest corpus. "
                  "Each term is queried twice in succession. Hit rates use candidate blocks as the denominator. "
                  "False positives count candidates rejected during exact matching.",
                  "", "| Emails | First hit rate | Repeat hit rate | Blocks read | Padding | Blocks written | False positives |",
                  "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
        for r in rows:
            lines.append("| {docs:,} | {first_hit_pct:.2f}% | {repeat_hit_pct:.2f}% | {fetched:.2f} | {padding:.2f} | {written:.2f} | {rejected_docs:.2f} |".format(**r))
    lines += ["", "[Summary](summary.csv) · [Runs](runs.csv) · [Queries](queries.csv) · "
              "[Setup](setup.csv) · [Verification](verified.csv)"]
    path.write_text("\n".join(lines)+"\n")


def report(folder):
    queries = read(folder/"queries.csv")
    for r in queries:
        r["retrieval_ms"] = round(float(r["keyword_ms"])+float(r["document_ms"]),6)
    setups = read(folder/"setup.csv")
    env = json.loads((folder/"environment.json").read_text())
    by_size, by_run, details = [], [], []
    for n in env["sizes"]:
        q = [r for r in queries if int(r["docs"])==n]
        s = [r for r in setups if int(r["docs"])==n]
        if len(q)!=env["repeats"]*env["queries"] or len(s)!=env["repeats"]:
            raise ValueError("Incomplete run")
        if env.get("workload") == "lex10":
            for i in range(1, env["queries"]+1):
                samples = [r for r in q if int(r["query"]) == i]
                if len(samples) != env["repeats"] or len({r["keyword"] for r in samples}) != 1:
                    raise ValueError("Inconsistent lexical workload")
                item = dict(docs=n, query=i, keyword=samples[0]["keyword"], samples=len(samples))
                for k in ("matched_docs","fetched","written","keyword_ms","document_ms","retrieval_ms","write_ms","total_ms"):
                    item[k] = round(mean(float(r[k]) for r in samples), 6)
                details.append(item)
        runs = []
        for meta in s:
            group = [r for r in q if r["run"]==meta["run"]]
            runs.append(dict(run=meta["run"], **summarize(group,[meta])))
        by_run.extend(runs)
        row = summarize(q,s)
        row["run_mean_sd_ms"] = round(stdev(r["total_ms"] for r in runs),6)
        by_size.append(row)
        print(f'{n:5d} docs  retrieval {row["retrieval_ms"]:.2f} ms  write {row["write_ms"]:.2f} ms  total {row["total_ms"]:.2f} ms')
    save(folder/"summary.csv", by_size)
    save(folder/"runs.csv", by_run)
    if details:
        save(folder/"keywords.csv", details)
    figure(folder/"benchmark.svg", by_size, env.get("backend", "memory"))
    markdown(folder/"report.md", by_size, env, details)


if __name__ == "__main__":
    report(Path(sys.argv[1]))
