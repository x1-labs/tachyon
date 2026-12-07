#!/usr/bin/env python3
"""parse_unit.py <unit-dir>: per-crate passed / failed / ignored from the
cargo test logs written by unit.sh; writes <unit-dir>/unit.json.

cargo runs a crate's lib unit tests first, then its bin and integration-test
binaries, so a `src/main.rs`, `src/bin/*` or `tests/*.rs` binary is counted
under the crate whose `unittests src/lib.rs` ran just before it.

Known-OK failures: ENOMEM ("Cannot allocate memory", the io_uring
locked-memory limit of small sandboxes, hit by the snapshot tests). A test
that failed in the parallel run with ENOMEM and passed in the single-threaded
re-run (rerun.log) is counted as passed (`rerun_passed`); one that failed with
ENOMEM in both runs is listed as `known_ok_enomem` and not counted as a
failure. Every other failure fails: a test that failed in the parallel run for
any other reason fails even if it passed on the re-run (FLAKY), and a crashed
test binary (signal) fails.

Exit status: 1 if anything failed, 0 otherwise.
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

# Failures (with the captured output of each failing test), crashed
# binaries, then the single-threaded re-run.
failed = {}
enomem = set()
crashed = []
STDOUT = re.compile(r"^---- (\S+) stdout ----$")
for name in ["test.log", "test-core.log", "test-core-snapshots.log", "vault-test.log", "vault-syscall-test.log", "vault-cli-test.log"]:
    p = os.path.join(d, name)
    if not os.path.exists(p):
        continue
    cur_test = None
    for l in open(p, errors="replace"):
        l = l.rstrip("\n")
        m = FAIL.match(l)
        if m:
            failed[m[1]] = name
        m = STDOUT.match(l)
        if m:
            cur_test = m[1]
            continue
        if l in ("failures:", "") or l.startswith("test result:"):
            if l == "failures:":
                cur_test = None
        if cur_test and ("Cannot allocate memory" in l or "OutOfMemory" in l):
            enomem.add(cur_test)
        if "process didn't exit successfully" in l and "(signal:" in l:
            crashed.append((name, l.strip()[:200]))
rerun_passed = []
known_ok_enomem = []
rerun_ok_all = set()
p = os.path.join(d, "rerun.log")
if os.path.exists(p):
    rerun_ok = set()
    rerun_fail = set()
    rerun_enomem = set()
    cur_test = None
    for l in open(p, errors="replace"):
        l = l.rstrip()
        if OKT.match(l):
            rerun_ok.add(OKT.match(l)[1])
            rerun_ok_all.add(OKT.match(l)[1])
        elif FAIL.match(l):
            rerun_fail.add(FAIL.match(l)[1])
        m = STDOUT.match(l)
        if m:
            cur_test = m[1]
        elif l == "failures:":
            cur_test = None
        elif cur_test and ("Cannot allocate memory" in l or "OutOfMemory" in l):
            rerun_enomem.add(cur_test)
    for t in list(failed):
        if t not in enomem:
            continue
        if t in rerun_ok and t not in rerun_fail:
            rerun_passed.append(t)
            del failed[t]
        elif t in rerun_fail and t in rerun_enomem:
            known_ok_enomem.append(t)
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
flaky = sorted(t for t in failed if t in rerun_ok_all)
for t in rerun_passed:
    print("KNOWN-OK ENOMEM in the parallel run, passed on the 1-thread re-run:", t)
for t in known_ok_enomem:
    print("KNOWN-OK ENOMEM in the parallel run and in the 1-thread re-run (memlock limit):", t)
for t, n in failed.items():
    print("FLAKY" if t in flaky else "FAILED", n, t)
for n, l in crashed:
    print("CRASHED", n, l)
bad = bool(failed or crashed or tot[1] > len(known_ok_enomem))
json.dump(dict(crates=res, total=tot, bins=bins, failed=sorted(failed), flaky=flaky, crashed=crashed,
               rerun_passed=rerun_passed, known_ok_enomem=known_ok_enomem, ok=not bad),
          open(os.path.join(d, "unit.json"), "w"), indent=1)
print("RESULT", "FAIL" if bad else "OK")
sys.exit(1 if bad else 0)
