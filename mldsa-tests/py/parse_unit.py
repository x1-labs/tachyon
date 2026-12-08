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
any other reason fails even if it passed on the re-run (FLAKY).

Also a failure (nothing is assumed to have run):
* no exit-codes.txt (`<log> <exit status>` per cargo test run, written by
  unit.sh), or a listed log that is missing, empty or has no `test result:`
  line (NO-RESULTS);
* a compile error (`could not compile`, `error[E...]`) in any log (COMPILE);
* a test binary that did not exit normally: any `process didn't exit
  successfully` line, whatever the status or signal (cargo prints it only
  for abnormal exits, not for ordinary test failures) (CRASHED);
* a run that exited non-zero although it reported no failing test, or whose
  failures are not all accepted ENOMEM cases (EXIT).

Known upstream hang: the solana-unified-scheduler-pool lib test binary can
deadlock (checkpoint-ordering race in its sleepless_testing tests). unit.sh's
watchdog kills that binary only (usp-watchdog.txt) and re-runs it once
(usp-rerun.log, usp-rerun-exit.txt). The kill is accepted (KNOWN-OK HANG) only
if the re-run exits 0 with `test result: ok`; the crate is then counted from
the re-run. A kill whose re-run did not pass fails (USP-HANG).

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
problems = []  # (kind, detail): NO-RESULTS / COMPILE / EXIT
exit_codes = collections.OrderedDict()
p = os.path.join(d, "exit-codes.txt")
if os.path.exists(p):
    for line in open(p, errors="replace"):
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("-").isdigit():
            exit_codes[parts[0]] = int(parts[1])
        elif parts:
            problems.append(("EXIT", f"unreadable exit-codes.txt line: {line.strip()[:80]}"))
if not exit_codes:
    problems.append(("NO-RESULTS", "no exit status recorded (exit-codes.txt missing or empty)"))
logs = list(exit_codes) or ["test.log", "test-core.log", "test-core-snapshots.log"]
COMPILE = re.compile(r"could not compile|^error\[E\d+\]")
for name in logs + ["rerun.log"]:
    p = os.path.join(d, name)
    if not os.path.exists(p):
        if name != "rerun.log":
            problems.append(("NO-RESULTS", f"{name}: missing"))
        continue
    text = open(p, errors="replace").read()
    if name != "rerun.log" and not re.search(r"^test result: ", text, re.M):
        problems.append(("NO-RESULTS", f"{name}: no `test result:` line"))
    for l in text.splitlines():
        if COMPILE.search(l):
            problems.append(("COMPILE", f"{name}: {l.strip()[:200]}"))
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
for name in logs:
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
        if "process didn't exit successfully" in l:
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
        if "process didn't exit successfully" in l:
            crashed.append(("rerun.log", l.strip()[:200]))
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

# The watchdog-killed scheduler-pool binary (see the docstring).
usp_hang = None
p = os.path.join(d, "usp-watchdog.txt")
if os.path.exists(p) and open(p, errors="replace").read().strip():
    watchdog = open(p, errors="replace").read().strip()
    rr = os.path.join(d, "usp-rerun.log")
    rx = os.path.join(d, "usp-rerun-exit.txt")
    rerun_rc = open(rx).read().strip() if os.path.exists(rx) else ""
    m = RESULT.search(open(rr, errors="replace").read()) if os.path.exists(rr) else None
    if rerun_rc == "0" and m and m[1] == "ok":
        usp_hang = dict(watchdog=watchdog, rerun_passed=int(m[2]), rerun_ignored=int(m[4]))
        res["solana_unified_scheduler_pool"] = [int(m[2]), 0, int(m[4]), 1]
        crashed = [c for c in crashed if not (c[0] == "test.log" and "solana_unified_scheduler_pool-" in c[1])]
    else:
        problems.append(("USP-HANG", f"scheduler-pool test binary killed by the watchdog ({watchdog[:120]}); "
                                     f"its re-run did not pass (exit {rerun_rc or 'missing'})"))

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
# A run that exited non-zero must have reported failing tests, all of them
# accepted (any other failure is already in `failed`).
accepted = set(rerun_passed) | set(known_ok_enomem)
for name, rc in exit_codes.items():
    if rc == 0:
        continue
    p = os.path.join(d, name)
    log_failed = set()
    if os.path.exists(p):
        log_failed = {m[1] for m in (FAIL.match(l.rstrip("\n")) for l in open(p, errors="replace")) if m}
    if not log_failed:
        if not (name == "test.log" and usp_hang):
            problems.append(("EXIT", f"{name}: exit status {rc} but no failing test reported"))
    elif not log_failed <= accepted:
        problems.append(("EXIT", f"{name}: exit status {rc}; not accepted: {' '.join(sorted(log_failed - accepted))[:200]}"))
if usp_hang:
    print("KNOWN-OK HANG solana-unified-scheduler-pool lib tests killed by the watchdog, passed on the re-run:",
          usp_hang["watchdog"])
for n, l in crashed:
    print("CRASHED", n, l)
for kind, detail in problems:
    print(kind, detail)
bad = bool(failed or crashed or problems or tot[1] > len(known_ok_enomem))
json.dump(dict(crates=res, total=tot, bins=bins, failed=sorted(failed), flaky=flaky, crashed=crashed,
               problems=problems, exit_codes=exit_codes,
               rerun_passed=rerun_passed, known_ok_enomem=known_ok_enomem, usp_hang=usp_hang, ok=not bad),
          open(os.path.join(d, "unit.json"), "w"), indent=1)
print("RESULT", "FAIL" if bad else "OK")
sys.exit(1 if bad else 0)
