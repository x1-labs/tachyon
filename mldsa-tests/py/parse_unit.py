#!/usr/bin/env python3
"""parse_unit.py <unit-dir>: per-crate passed / failed / ignored from the
cargo test logs written by unit.sh; writes <unit-dir>/unit.json.

cargo runs a crate's lib unit tests first, then its bin and integration-test
binaries, so a `src/main.rs`, `src/bin/*` or `tests/*.rs` binary is counted
under the crate whose `unittests src/lib.rs` ran just before it.

Tests that failed in the parallel run and passed in the single-threaded
re-run (rerun.log, memlock-limited snapshot tests) are counted as passed and
listed under `rerun_passed`; `failed` lists only tests that failed in the
last run that executed them.
"""
import collections, json, os, re, sys

d = sys.argv[1]
RUN = re.compile(r"\s+Running (.+?) \((?:.*/)?deps/([A-Za-z0-9_]+)-[0-9a-f]+\)")
RESULT = re.compile(r"test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored")
FAIL = re.compile(r"^test (\S+) \.\.\. FAILED$")
OKT = re.compile(r"^test (\S+) \.\.\. ok$")

res = collections.OrderedDict()
bins = []
logs = ["test.log", "test-core.log", "test-core-snapshots.log", "vault-test.log", "vault-syscall-test.log", "vault-cli-test.log"]
for name in logs:
    p = os.path.join(d, name)
    if not os.path.exists(p):
        continue
    crate = None
    cur = None
    for line in open(p, errors="replace"):
        m = RUN.match(line)
        if m:
            what, b = m.groups()
            if what.startswith("unittests src/lib.rs") or crate is None:
                crate = "solana_core" if name == "test-core-snapshots.log" else b
                if name.startswith("vault-syscall"):
                    crate += " (syscall)"
            cur = (crate, what, b)
            continue
        if line.lstrip().startswith("Doc-tests "):
            cur = None
            continue
        m = RESULT.search(line)
        if m and cur:
            v = res.setdefault(cur[0], [0, 0, 0, 0])
            v[0] += int(m[2]); v[1] += int(m[3]); v[2] += int(m[4]); v[3] += 1
            bins.append((name, cur[0], cur[1], cur[2], m[1], int(m[2]), int(m[3]), int(m[4])))

# Failures, then the single-threaded re-run.
failed = {}
for name in ["test.log", "test-core.log", "test-core-snapshots.log", "vault-test.log", "vault-syscall-test.log", "vault-cli-test.log"]:
    p = os.path.join(d, name)
    if os.path.exists(p):
        for l in open(p, errors="replace"):
            m = FAIL.match(l.rstrip())
            if m:
                failed[m[1]] = name
rerun_passed = []
p = os.path.join(d, "rerun.log")
if os.path.exists(p):
    rerun_ok = set()
    rerun_fail = set()
    for l in open(p, errors="replace"):
        l = l.rstrip()
        if OKT.match(l):
            rerun_ok.add(OKT.match(l)[1])
        elif FAIL.match(l):
            rerun_fail.add(FAIL.match(l)[1])
    for t in list(failed):
        if t in rerun_ok and t not in rerun_fail:
            rerun_passed.append(t)
            del failed[t]
# Move re-run passes from "fail" to "pass" in the crate that reported them.
if rerun_passed:
    # Attribute by the log they failed in: all re-run tests come from test.log
    # binaries that had failures, in order.
    remaining = len(rerun_passed)
    for b in bins:
        if remaining and b[0] == "test.log" and b[6] > 0:
            k = min(b[6], remaining)
            v = res[b[1]]
            v[0] += k; v[1] -= k
            remaining -= k

tot = [sum(v[i] for v in res.values()) for i in range(3)]
for c, v in res.items():
    print(f"{c:40} pass {v[0]:5} fail {v[1]:3} ign {v[2]:3} bins {v[3]}")
print("TOTAL pass %d fail %d ignored %d" % tuple(tot))
for t in rerun_passed:
    print("RERUN-PASSED (1 thread)", t)
for t, n in failed.items():
    print("FAILED", n, t)
json.dump(dict(crates=res, total=tot, bins=bins, failed=sorted(failed), rerun_passed=rerun_passed),
          open(os.path.join(d, "unit.json"), "w"), indent=1)
