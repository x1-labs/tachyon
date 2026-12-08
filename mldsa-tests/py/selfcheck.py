#!/usr/bin/env python3
"""selfcheck.py: check that the suite's result judges report failures.

Feeds synthetic cargo-test logs to parse_unit.py and synthetic e2e outputs to
summarize_e2e.py and checks their exit status. Needs no cargo and no
validator; run with `mldsa-tests/run.sh selfcheck`. Exit 1 if any case is
judged wrongly.
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
RUNNING = "     Running unittests src/lib.rs (target/debug/deps/demo_crate-0123456789abcdef)\n"
OK = "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
FAILED = "test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out\n"


def parallel_failure(reason):
    return (RUNNING + "test a::ok ... ok\ntest a::snap ... FAILED\n\nfailures:\n\n"
            "---- a::snap stdout ----\n" + reason + "\n\nfailures:\n    a::snap\n\n" + FAILED)


ENOMEM = ("called `Result::unwrap()` on an `Err` value: Io(Os { code: 12, kind: OutOfMemory, "
          "message: \"Cannot allocate memory\" })")
RERUN_OK = RUNNING + "test a::snap ... ok\n" + "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out\n"
RERUN_FAIL = RUNNING + "test a::snap ... FAILED\n" + "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 1 filtered out\n"

ALL_PASS = RUNNING + "test a::ok ... ok\ntest a::b ... ok\n" + OK
USP_RUNNING = ("     Running unittests src/lib.rs (target/debug/deps/solana_unified_scheduler_pool-0123456789abcdef)\n"
               "running 30 tests\ntest tests::x ... ok\n")
USP_HUNG = (USP_RUNNING + "test tests::test_scheduler_active_after_stale has been running for over 60 seconds\n"
            "error: test failed, to rerun pass `-p solana-unified-scheduler-pool --lib`\n\nCaused by:\n"
            "  process didn't exit successfully: `target/debug/deps/solana_unified_scheduler_pool-0123456789abcdef "
            "--test-threads=4` (signal: 15, SIGTERM: termination signal)\n")
USP_WATCHDOG = ("1234 target/debug/deps/solana_unified_scheduler_pool-0123456789abcdef 615s "
                "tests::test_scheduler_active_after_stale\n")
USP_RERUN_OK = USP_RUNNING + "test result: ok. 30 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
USP_RERUN_FAIL = USP_RUNNING + "test result: FAILED. 29 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out\n"
UNIT_CASES = [
    # (name, test.log or None (missing), rerun.log or None, exit status of the
    #  test.log run or None (no exit-codes.txt), expected parse_unit exit
    #  [, other files of the unit dir])
    ("all pass", ALL_PASS, None, 0, 0),
    ("ENOMEM, passes on re-run (known-OK)", parallel_failure(ENOMEM), RERUN_OK, 101, 0),
    ("ENOMEM, fails on re-run with ENOMEM again (known-OK)", parallel_failure(ENOMEM),
     RUNNING + "test a::snap ... FAILED\n\nfailures:\n\n---- a::snap stdout ----\n" + ENOMEM + "\n\nfailures:\n    a::snap\n\n"
     + "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 1 filtered out\n", 101, 0),
    ("ENOMEM, fails on re-run for another reason", parallel_failure(ENOMEM),
     RUNNING + "test a::snap ... FAILED\n\nfailures:\n\n---- a::snap stdout ----\nassertion failed\n\nfailures:\n    a::snap\n\n"
     + "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 1 filtered out\n", 101, 1),
    ("assertion failure, passes on re-run (flaky)", parallel_failure("assertion failed: x == y"), RERUN_OK, 101, 1),
    ("assertion failure, no re-run", parallel_failure("assertion failed: x == y"), None, 101, 1),
    ("crashed binary", RUNNING + "error: test failed, to rerun pass `-p demo --lib`\n"
     "Caused by:\n  process didn't exit successfully: `demo-0123` (signal: 11, SIGSEGV: invalid memory reference)\n",
     None, 101, 1),
    # Review R2 F-2: these three were judged OK before.
    ("compile error", "   Compiling solana-runtime v4.1.3\nerror[E0308]: mismatched types\n"
     "error: could not compile `solana-runtime` (lib test) due to 1 previous error\n", None, 101, 1),
    ("test binary exits with status 1 (no signal)", RUNNING + "running 2 tests\n"
     "error: test failed, to rerun pass `-p demo --lib`\n\nCaused by:\n"
     "  process didn't exit successfully: `demo-0123` (exit status: 1)\n", None, 101, 1),
    ("empty log", "", None, 0, 1),
    ("compile error in an otherwise passing log", ALL_PASS
     + "error: could not compile `demo` (test \"x\") due to 1 previous error\n", None, 101, 1),
    ("all pass, but the run exited non-zero", ALL_PASS, None, 101, 1),
    ("all pass, no exit status recorded", ALL_PASS, None, None, 1),
    ("log missing", None, None, 0, 1),
    # Known upstream scheduler-pool hang: watchdog kill + one re-run of the binary.
    ("scheduler-pool hang killed, passes on re-run (known-OK)", ALL_PASS + USP_HUNG, None, 101, 0,
     {"usp-watchdog.txt": USP_WATCHDOG, "usp-rerun.log": USP_RERUN_OK, "usp-rerun-exit.txt": "0\n"}),
    ("scheduler-pool hang killed, re-run fails", ALL_PASS + USP_HUNG, None, 101, 1,
     {"usp-watchdog.txt": USP_WATCHDOG, "usp-rerun.log": USP_RERUN_FAIL, "usp-rerun-exit.txt": "101\n"}),
    ("scheduler-pool hang killed, re-run hangs too", ALL_PASS + USP_HUNG, None, 101, 1,
     {"usp-watchdog.txt": USP_WATCHDOG, "usp-rerun.log": USP_RUNNING, "usp-rerun-exit.txt": "124\n"}),
    ("scheduler-pool binary killed, no watchdog record", ALL_PASS + USP_HUNG, None, 101, 1),
    ("scheduler-pool hang accepted, another binary crashed", ALL_PASS + USP_HUNG
     + "Caused by:\n  process didn't exit successfully: `demo-0123` (signal: 11, SIGSEGV: invalid memory reference)\n",
     None, 101, 1,
     {"usp-watchdog.txt": USP_WATCHDOG, "usp-rerun.log": USP_RERUN_OK, "usp-rerun-exit.txt": "0\n"}),
]


def run(cmd):
    return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode


def unit_cases():
    bad = 0
    for name, log, rerun, rc, want, *extra in UNIT_CASES:
        with tempfile.TemporaryDirectory() as d:
            for fname, content in (extra[0] if extra else {}).items():
                open(os.path.join(d, fname), "w").write(content)
            if log is not None:
                open(os.path.join(d, "test.log"), "w").write(log)
            if rerun is not None:
                open(os.path.join(d, "rerun.log"), "w").write(rerun)
            if rc is not None:
                open(os.path.join(d, "exit-codes.txt"), "w").write(f"test.log {rc}\n")
            got = run([sys.executable, os.path.join(HERE, "parse_unit.py"), d])
        ok = (got == 0) == (want == 0)
        bad += not ok
        print(f"{'ok  ' if ok else 'BAD '} parse_unit: {name}: exit {got} (want {'0' if want == 0 else 'non-zero'})")
    return bad


def e2e_case(name, rows, rows_log, want):
    with tempfile.TemporaryDirectory() as root:
        os.makedirs(os.path.join(root, "e2e"))
        with open(os.path.join(root, "e2e", "accounts-demo.jsonl"), "w") as f:
            for p in rows:
                f.write(json.dumps({"id": "x", "pass": p}) + "\n")
            f.write(json.dumps({"summary": True}) + "\n")
        open(os.path.join(root, "e2e", "rows.log"), "w").write(rows_log)
        got = run([sys.executable, os.path.join(HERE, "summarize_e2e.py"), root])
    ok = (got == 0) == (want == 0)
    print(f"{'ok  ' if ok else 'BAD '} summarize_e2e: {name}: exit {got} (want {'0' if want == 0 else 'non-zero'})")
    return not ok


def e2e_cases():
    good_log = "2026-01-01T00:00:00Z demo accounts mode=on exit=0\n"
    return sum([
        e2e_case("all rows pass", [True, True], good_log, 0),
        e2e_case("one row fails", [True, False], good_log, 1),
        e2e_case("driver exits non-zero", [True], "2026-01-01T00:00:00Z demo accounts mode=on exit=101\n", 1),
        e2e_case("validator failed to start", [True], good_log + "2026-01-01T00:00:01Z all-off validator failed\n", 1),
        e2e_case("validator failed to start (tagged line)", [True],
                 good_log + "2026-01-01T00:00:01Z [all-off] all-off validator failed\n", 1),
        e2e_case("driver exits non-zero (tagged line)", [True],
                 "2026-01-01T00:00:00Z [demo] demo accounts mode=on exit=1\n", 1),
    ])


if __name__ == "__main__":
    bad = unit_cases() + e2e_cases()
    print("selfcheck:", "FAIL" if bad else "OK")
    sys.exit(1 if bad else 0)
