#!/usr/bin/env python3
"""capture.py <run> <rpc-url> <outdir> <results...>

For every transaction signature found in the driver results (JSON lines from
mldsa_e2e_full / mldsa-localnet-tool, or a vault driver results.json), fetch
getTransaction in json, jsonParsed and base64 encodings plus getAccountInfo of
its account keys, and append an index line to <outdir>/index.jsonl.
Signatures are public; nothing here reads key files."""
import json, os, sys, urllib.request

run, url, out = sys.argv[1:4]
files = sys.argv[4:]
os.makedirs(out, exist_ok=True)


def rpc(method, params):
    req = urllib.request.Request(
        url,
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
        {"Content-Type": "application/json"},
    )
    return json.load(urllib.request.urlopen(req, timeout=30))


def sigs(o, acc):
    if isinstance(o, dict):
        for k, v in o.items():
            if isinstance(v, str) and "sig" in k.lower() and 80 <= len(v) <= 90:
                acc.append(v)
            else:
                sigs(v, acc)
    elif isinstance(o, list):
        for v in o:
            sigs(v, acc)


def records(path):
    """(id, scenario, record) for every result record in a file."""
    base = os.path.basename(os.path.dirname(path)) if path.endswith("results.json") else None
    if base:  # vault driver: one JSON document with "transactions"
        doc = json.load(open(path))
        for i, t in enumerate(doc.get("transactions", [])):
            yield f"{base}:{i + 1}", t.get("step"), t
        return
    for line in open(path):
        try:
            d = json.loads(line)
        except Exception:
            continue
        if "summary" in d:
            continue
        rid = d.get("id") or f"{d.get('validator', d.get('label'))}:{d.get('scenario')}"
        yield rid, d.get("scenario"), d


idx = []
for f in files:
    if not os.path.exists(f):
        continue
    stem = os.path.basename(os.path.dirname(f)) if f.endswith("results.json") else os.path.basename(f).split(".")[0]
    for rid, scenario, d in records(f):
        acc = []
        sigs(d, acc)
        for n, s in enumerate(dict.fromkeys(acc)):
            name = f"{stem}__{rid}".replace(":", "_").replace("/", "_").replace(" ", "_") + (f"__{n}" if n else "")
            name = "".join(c for c in name if c.isalnum() or c in "_-.")[:150]
            ent = {"run": run, "file": os.path.basename(f), "source": stem, "id": rid,
                   "scenario": scenario, "sig": s, "name": name}
            for enc in ("json", "jsonParsed", "base64"):
                res = None
                for mv in (1, 0, None):
                    cfg = {"encoding": enc, "commitment": "confirmed"}
                    if mv is not None:
                        cfg["maxSupportedTransactionVersion"] = mv
                    try:
                        res = rpc("getTransaction", [s, cfg])
                    except Exception as e:  # noqa: BLE001
                        res = {"error": str(e)}
                    if res.get("result"):
                        ent[f"mv_{enc}"] = mv
                        break
                json.dump(res, open(f"{out}/{name}.{enc}.json", "w"), indent=1)
                ent[f"ok_{enc}"] = bool(res.get("result"))
            try:
                tx = json.load(open(f"{out}/{name}.json.json"))["result"]
                keys = tx["transaction"]["message"]["accountKeys"]
                ai = {k: rpc("getAccountInfo", [k, {"encoding": "base64", "commitment": "confirmed"}])
                      .get("result", {}).get("value") for k in keys}
                json.dump(ai, open(f"{out}/{name}.accounts.json", "w"), indent=1)
            except Exception as e:  # noqa: BLE001
                ent["acct_err"] = str(e)
            idx.append(ent)
with open(f"{out}/index.jsonl", "a") as fh:
    for e in idx:
        fh.write(json.dumps(e) + "\n")
print(f"[{run}] captured {len(idx)} txs ({sum(e.get('ok_json', False) for e in idx)} found)")
