#!/usr/bin/env python3
"""summarize_e2e.py <results-dir>: pass/fail per run and driver row from the
e2e outputs (accounts-*.jsonl, tool-*.jsonl, vault-*/results.json); writes
<results-dir>/e2e-summary.json and prints a table. Exit 1 on any failure."""
import collections, glob, json, os, sys

root = sys.argv[1]
e2e = os.path.join(root, "e2e")
rows = collections.OrderedDict()


def add(run, row, rec_pass):
    r = rows.setdefault((run, row), [0, 0])
    r[0 if rec_pass else 1] += 1


for f in sorted(glob.glob(f"{e2e}/accounts-*.jsonl")):
    run = os.path.basename(f)[len("accounts-"):-len(".jsonl")]
    for line in open(f):
        d = json.loads(line)
        if "summary" in d or "pass" not in d:
            continue
        add(run, "accounts (mldsa_e2e_full)", d["pass"] is True)
for f in sorted(glob.glob(f"{e2e}/tool-*.jsonl")):
    run = os.path.basename(f)[len("tool-"):-len(".jsonl")]
    for line in open(f):
        d = json.loads(line)
        if "summary" in d or "pass" not in d:
            continue
        add(run, f"tool {d.get('validator', '?')}", d["pass"] is True)
for f in sorted(glob.glob(f"{e2e}/checks-*.jsonl")):
    run = os.path.basename(f)[len("checks-"):-len(".jsonl")]
    for line in open(f):
        d = json.loads(line)
        add(run, "checks (e2e.sh)", d["pass"] is True)
for f in sorted(glob.glob(f"{e2e}/vault-*/results.json")):
    name = os.path.basename(os.path.dirname(f))[len("vault-"):]
    doc = json.load(open(f))
    run, row = name.rsplit("-", 2)[0], "-".join(name.rsplit("-", 2)[1:])
    for t in doc.get("transactions", []):
        add(run, f"vault {row} ({doc.get('scenario', 'full')})", t.get("pass") is True)
# Rows whose driver produced no results at all count as a failure.
for log in glob.glob(f"{e2e}/rows.log"):
    for line in open(log):
        parts = line.split()
        if len(parts) > 1 and parts[1].startswith("[") and parts[1].endswith("]"):
            # "<ts> [run] <label> ...": drop the run tag (older logs have none).
            parts = parts[:1] + parts[2:]
        if "exit=" in line and not line.rstrip().endswith("exit=0"):
            add(parts[1], f"driver exit: {' '.join(parts[2:])}", False)
        elif line.rstrip().endswith("validator failed"):
            # The run never started: none of its drivers produced rows.
            add(parts[1], "validator failed to start", False)

tot = [0, 0]
out = []
print(f"{'run':22} {'row':48} {'pass':>5} {'fail':>5}")
for (run, row), (p, fl) in rows.items():
    print(f"{run:22} {row:48} {p:5} {fl:5}")
    tot[0] += p
    tot[1] += fl
    out.append({"run": run, "row": row, "pass": p, "fail": fl})
print(f"{'TOTAL':71} {tot[0]:5} {tot[1]:5}")
json.dump({"rows": out, "pass": tot[0], "fail": tot[1]}, open(os.path.join(root, "e2e-summary.json"), "w"), indent=1)
sys.exit(1 if tot[1] else 0)
