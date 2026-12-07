#!/usr/bin/env python3
"""onchain_guide.py <results-dir>: write <results-dir>/analysis/onchain-identification.md,
"how to identify each ML-DSA transaction type on chain", with real
getTransaction excerpts from the captured e2e run (analysis/all.json from
analyze.py and the raw explorer/*.json captures). Long base58/base64 values
are truncated; keys are shown in short form."""
import json, os, sys

root = sys.argv[1]
allj = json.load(open(f"{root}/analysis/all.json"))
PRE = "MLDSASigVerify11111111111111111111111111111"
AUTH = "MLDSAAccountAuth111111111111111111111111111"
ED = "Ed25519SigVerify111111111111111111111111111"
NAMED = {PRE: "ML-DSA precompile", AUTH: "native-account auth", ED: "Ed25519 precompile",
         "11111111111111111111111111111111": "System program",
         "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA": "SPL Token",
         "Sysvar1nstructions1111111111111111111111111": "Instructions sysvar",
         "SysvarC1ock11111111111111111111111111111111": "Clock sysvar"}
V0 = os.environ.get("X1_MLDSA_V0", "54YscWN3QhMd3TtGjU6wsFjfV37rPzf6v9GucRJ63ahU")
V3 = os.environ.get("X1_MLDSA_V3", "7cj8VrDhHvBLm5J6qaqzxa8nLUBQaiT47cQPhvgpuBi3")
VAULTS = os.environ.get("X1_MLDSA_VAULT_IDS",
                        "BRh9YB57t4HBQtUnyd8F1B24TLXVziexFdeoMnQ88cJm,5v7goV3sKCv39PZeRUKJsfvWdYrk48ckGvZEF4a3EHmW").split(",")
NAMED[V0] = "verify-example (SBPF v0)"
NAMED[V3] = "verify-example (SBPF v3)"
NAMED[VAULTS[0]] = "mldsa-vault (default build)"
NAMED[VAULTS[1]] = "mldsa-vault (syscall build)"


def short(k):
    return k if k in NAMED else f"{k[:4]}..{k[-4:]}"


def trunc(s, n=24):
    return s if len(s) <= 2 * n else f"{s[:n]}…{s[-8:]} ({len(s)} chars)"


def excerpt(run, name):
    """A trimmed getTransaction (json encoding) result."""
    p = f"{root}/explorer/{run}/{name}.json.json"
    r = json.load(open(p))["result"]
    m = r["transaction"]["message"]
    keys = m["accountKeys"]
    out = {
        "slot": r["slot"],
        "version": r.get("version"),
        "transaction": {
            "signatures": [trunc(s, 12) for s in r["transaction"]["signatures"]],
            "message": {
                "header": m["header"],
                "accountKeys": [short(k) for k in keys],
                "transactionConfig": m.get("transactionConfig"),
                "instructions": [
                    {"programIdIndex": ix["programIdIndex"], "accounts": ix["accounts"],
                     "data": trunc(ix["data"], 16)}
                    for ix in m["instructions"]
                ],
            },
        },
        "meta": {k: r["meta"].get(k) for k in ("err", "fee", "computeUnitsConsumed", "costUnits")},
    }
    logs = r["meta"].get("logMessages") or []
    out["meta"]["logMessages"] = [trunc(l, 60) for l in logs[:8]] + (["…"] if len(logs) > 8 else [])
    return json.dumps(out, indent=1, ensure_ascii=False)


def classify(a):
    kinds = [i["kind"] for i in a["instructions"]]
    lvl = None
    for i in a["instructions"]:
        if i["kind"] == "mldsa-precompile" and i["records"] and lvl is None:
            lvl = i["records"][0]["parameter_set"]
        if i["kind"] == "mldsa-account-auth" and i["entries"]:
            lvl = i["entries"][0]["level"]
        if i["kind"] == "verify-example Register":
            lvl = i["parameter_set"]
        if i["kind"] == "mldsa-vault Create":
            lvl = i["parameter_set"]
        if i["kind"].startswith("verify-example Verify") and lvl is None:
            # data = tag | signature | message (key in the registered account)
            lvl = 87 if i["sig_plus_msg"] >= 4627 else 44
    vault = [k for k in kinds if k.startswith("mldsa-vault")]
    if vault:
        vi = [i for i in a["instructions"] if i["kind"].startswith("mldsa-vault")][0]
        build = "syscall build" if vi["program"] == VAULTS[1] else "default build"
        base = vault[0].replace("mldsa-vault ", f"mldsa-vault ({build}) ")
        mode = vi.get("mode")
        if lvl is None:
            lvl = vi.get("level")
        if lvl is None:
            # Prepare / RevertRotate / precompile-mode actions carry no key or signature
            # of their own: take the level from the vault run name.
            lvl = 87 if "-87-" in a["id"] else 44 if "-44-" in a["id"] else None
        if mode == 1:
            base += " (precompile mode)"
        if "mldsa-precompile" in kinds:
            base += " + ML-DSA precompile"
        return base, lvl
    if "mldsa-account-auth" in kinds:
        n_marker = sum(1 for s in a["sig_slots"] if s.get("magic"))
        hybrid = a["header"]["numRequiredSignatures"] > n_marker
        return ("native ML-DSA account transaction" + (" + Ed25519 co-signer (hybrid)" if hybrid else "")), lvl
    ve = [k for k in kinds if k.startswith("verify-example")]
    if ve:
        t = ve[0].replace("verify-example ", "syscall program ")
        if "ed25519-precompile" in kinds and "mldsa-precompile" in kinds:
            t += " + Ed25519 + ML-DSA precompiles"
        elif "ed25519-precompile" in kinds:
            t += " + Ed25519 precompile (hybrid)"
        return t, lvl
    if "mldsa-precompile" in kinds:
        return ("ML-DSA precompile verify" + (" + Ed25519 precompile (hybrid)" if "ed25519-precompile" in kinds else "")), lvl
    return None, None


groups = {}
for key, a in sorted(allj.items(), key=lambda kv: (kv[1]["run"] != "on", kv[1]["slot"])):
    t, lvl = classify(a)
    if not t:
        continue
    g = groups.setdefault((t, lvl), {"ok": None, "fail": None, "count": 0, "runs": set()})
    g["count"] += 1
    g["runs"].add(a["run"])
    slot = "ok" if a["err"] is None else "fail"
    if g[slot] is None:
        g[slot] = (key, a)

lines = ["<!-- generated by mldsa-tests/py/onchain_guide.py from the e2e captures -->", ""]
lines.append("| transaction type | level | landed ok / total | size (B) | fee (lamports) | CU |")
lines.append("|---|---|---|---|---|---|")
for (t, lvl), g in sorted(groups.items(), key=lambda kv: (kv[0][0], kv[0][1] or 0)):
    ex = (g["ok"] or g["fail"])[1]
    oks = sum(1 for a in allj.values() if classify(a) == (t, lvl) and a["err"] is None)
    lines.append(f"| {t} | {lvl or '–'} | {oks} / {g['count']} | {ex['size']:,} | {ex['fee']:,} | {ex['cu']:,} |")
lines.append("")
for (t, lvl), g in sorted(groups.items(), key=lambda kv: (kv[0][0], kv[0][1] or 0)):
    key, a = g["ok"] or g["fail"]
    run, name = key.split("/", 1)
    lines.append(f"#### {t}{f', ML-DSA-{lvl}' if lvl else ''}")
    lines.append("")
    lines.append(f"Run `{run}`, `{a['id']}`, slot {a['slot']}, v{a['version']}, {a['size']:,} bytes, "
                 f"fee {a['fee']:,}, CU {a['cu']:,}, status {'ok' if a['err'] is None else json.dumps(a['err'])}.")
    lines.append("")
    for i, ix in enumerate(a["instructions"]):
        d = {k: v for k, v in ix.items() if k not in ("accounts", "program", "records", "entries")}
        prog = short(ix["program"])
        desc = ", ".join(f"{k}={v}" for k, v in d.items() if k != "kind")
        lines.append(f"* ix {i}: **{prog}** — {ix['kind']}" + (f" ({desc})" if desc else ""))
        for r in ix.get("records", []):
            if "parameter_set" not in r:
                lines.append(f"  * Ed25519 record: sig @ {r['sig_off']} (ix {r['sig_ix']}), pk @ {r['pk_off']} "
                             f"(ix {r['pk_ix']}), msg {r['msg_len']} B @ {r['msg_off']} (ix {r['msg_ix']})")
                continue
            lines.append(f"  * record: parameter_set={r['parameter_set']}, sig {r['sig_len']} B @ {r['sig_off']} "
                         f"(ix {r['sig_ix']}), pk {r['pk_len']} B @ {r['pk_off']} (ix {r['pk_ix']}), "
                         f"msg {r['msg_len']} B @ {r['msg_off']} (ix {r['msg_ix']}), ctx {r['ctx_len']} B")
        for e in ix.get("entries", []):
            lines.append(f"  * auth entry: signer_index={e['signer_index']}, scheme={e['scheme']} (ML-DSA-{e['level']}), "
                         f"pk {e['pk_len']} B, sig {e['sig_len']} B, address {short(e['address'] or '?')} "
                         f"re-derived with bump {e['derived_bump']}")
    for n, s in enumerate(a["sig_slots"]):
        if s.get("magic"):
            lines.append(f"* signature slot {n}: marker, bytes 56..64 = `{s['hex_tail']}` "
                         f"(scheme {s['tag']}, then ASCII \"x1mldsa\"); commitment matches the auth signature: "
                         f"{s.get('commitment_ok')}")
    lines.append("")
    lines.append("```json")
    lines.append(excerpt(run, name))
    lines.append("```")
    lines.append("")
os.makedirs(f"{root}/analysis", exist_ok=True)
open(f"{root}/analysis/onchain-identification.md", "w").write("\n".join(lines))
print(f"{len(groups)} transaction types")
