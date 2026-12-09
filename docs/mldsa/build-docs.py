#!/usr/bin/env python3
"""Render the ML-DSA docs.

    python3 docs/mldsa/build-docs.py                 # regenerate docs/mldsa/mldsa-docs.html
    python3 docs/mldsa/build-docs.py --pdf DOC.md OUT.pdf   # one document as PDF (weasyprint)

mldsa-docs.html is generated: edit the Markdown files, then re-run this script.
Needs python3 `markdown` (and `weasyprint` for --pdf).
"""
import html
import os
import re
import sys

import markdown

HERE = os.path.dirname(os.path.abspath(__file__))
# Order of the combined page: index, why, how, specifications, operations,
# integration, then the record (tests, reviews, decisions, limits, PR map).
DOCS = [
    ("README.md", "Overview and index"),
    ("WHITEPAPER.md", "White paper"),
    ("TECH-DESIGN-GUIDE.md", "Technical design guide"),
    ("DESIGN.md", "Precompile specification"),
    ("native-accounts.md", "Native accounts"),
    ("mldsa-87.md", "ML-DSA-87"),
    ("IDENTITY-KEYS.md", "Validator identity keys"),
    ("rollout.md", "Rollout"),
    ("WALLET_API.md", "Wallet integration"),
    ("WALLET-EXTENSION-GUIDE.md", "Wallet extension guide"),
    ("TESTING.md", "Testing"),
    ("REVIEWS.md", "Review history"),
    ("REVIEW-ANSWERS.md", "Answers to the external review"),
    ("DECISIONS.md", "Decisions log"),
    ("KNOWN-LIMITS.md", "Known limits"),
    ("PR-MAP.md", "Old PRs to PR #71"),
]

CSS = """
:root{--bg:#ffffff;--fg:#1b1f24;--muted:#57606a;--accent:#0b5cad;--border:#d0d7de;--code:#f4f6f8;--th:#eef1f4}
@media (prefers-color-scheme: dark){:root:not([data-theme="light"]){--bg:#0d1117;--fg:#e6edf3;--muted:#a9b4c2;--accent:#58a6ff;--border:#30363d;--code:#161b22;--th:#1c2330}}
:root[data-theme="dark"]{--bg:#0d1117;--fg:#e6edf3;--muted:#a9b4c2;--accent:#58a6ff;--border:#30363d;--code:#161b22;--th:#1c2330}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.wrap{display:grid;grid-template-columns:260px minmax(0,1fr);max-width:1400px;margin:0 auto}
nav{position:sticky;top:0;height:100vh;overflow:auto;padding:16px;border-right:1px solid var(--border);font-size:13.5px}
nav a{color:var(--accent);text-decoration:none;display:block;padding:2px 0}
nav .doc{font-weight:700;margin-top:10px}
nav .sec{padding-left:12px;color:var(--muted)}
main{padding:16px 32px 80px;min-width:0}
article{border-bottom:2px solid var(--border);padding-bottom:32px;margin-bottom:32px}
a{color:var(--accent)}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
code{background:var(--code);padding:1px 4px;border-radius:4px;overflow-wrap:anywhere}
pre{background:var(--code);padding:10px 12px;border-radius:6px;overflow:auto;border:1px solid var(--border)}
pre code{background:none;padding:0}
table{border-collapse:collapse;margin:10px 0;display:block;overflow-x:auto;max-width:100%}
th,td{border:1px solid var(--border);padding:4px 8px;vertical-align:top;font-size:13px}
th{background:var(--th)}
h1{font-size:26px}h2{font-size:21px;margin-top:28px}h3{font-size:17px}
.gen{color:var(--muted);font-size:12px}
@media (max-width:800px){.wrap{display:block}nav{position:static;height:auto;border-right:0;border-bottom:1px solid var(--border)}main{padding:16px}}
"""

PDF_CSS = """
@page{size:A4;margin:16mm 14mm;@bottom-center{content:counter(page);font-size:9px;color:#666}}
body{font:10.5px/1.45 "DejaVu Sans",Helvetica,Arial,sans-serif;color:#111}
h1{font-size:20px}h2{font-size:15px;margin-top:18px;page-break-after:avoid}h3{font-size:12.5px;page-break-after:avoid}
code,pre{font-family:"DejaVu Sans Mono",monospace;font-size:8.3px}
code{background:#f2f4f6;padding:0 2px;overflow-wrap:anywhere}
pre{background:#f4f6f8;border:1px solid #d0d7de;padding:6px;white-space:pre-wrap;word-break:break-all}
table{border-collapse:collapse;margin:6px 0;width:100%}
th,td{border:1px solid #bbb;padding:2px 4px;font-size:8.6px;vertical-align:top;overflow-wrap:anywhere}
th{background:#eef1f4}
tr{page-break-inside:avoid}
"""

EXT = ["tables", "fenced_code", "toc", "sane_lists"]


def slug_prefix(name):
    return re.sub(r"[^a-z0-9]+", "-", name.lower().rsplit(".", 1)[0])


def render(name, prefix):
    src = open(os.path.join(HERE, name), encoding="utf-8").read()
    md = markdown.Markdown(extensions=EXT, extension_configs={"toc": {"slugify": lambda v, s: prefix + "-" + re.sub(r"[^a-z0-9]+", "-", v.lower()).strip("-")}})
    body = md.convert(src)
    # Links inside the document: #section -> #<prefix>-section.
    body = re.sub(r'href="#([^"]+)"', lambda m: f'href="#{prefix}-{m.group(1)}"', body)
    # Cross-document links: FOO.md -> #foo, FOO.md#section -> #foo-section
    # (in the combined page).
    for doc, _ in DOCS:
        p = slug_prefix(doc)
        body = body.replace(f'href="{doc}"', f'href="#{p}"')
        body = re.sub(rf'href="{re.escape(doc)}#([^"]+)"', lambda m: f'href="#{p}-{m.group(1)}"', body)
    return body, md.toc_tokens


def combined():
    nav, arts = [], []
    for doc, label in DOCS:
        p = slug_prefix(doc)
        body, toc = render(doc, p)
        nav.append(f'<a class="doc" href="#{p}">{html.escape(label)}</a>')
        for t in toc:
            for c in t.get("children", []):
                nav.append(f'<a class="sec" href="#{c["id"]}">{html.escape(html.unescape(c["name"]))}</a>')
        arts.append(f'<article id="{p}"><p class="gen">{doc}</p>{body}</article>')
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>X1 ML-DSA Docs</title><style>{CSS}</style></head>
<body><div class="wrap"><nav>{''.join(nav)}</nav><main>
<p class="gen">Generated from the Markdown files in docs/mldsa by build-docs.py. Do not edit by hand.</p>
{''.join(arts)}</main></div></body></html>
"""


def pdf(doc, out):
    from weasyprint import HTML

    body, _ = render(doc, slug_prefix(doc))
    page = f'<!doctype html><html><head><meta charset="utf-8"><style>{PDF_CSS}</style></head><body>{body}</body></html>'
    HTML(string=page, base_url=HERE).write_pdf(out)


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--pdf":
        pdf(sys.argv[2], sys.argv[3])
    elif len(sys.argv) == 1:
        open(os.path.join(HERE, "mldsa-docs.html"), "w", encoding="utf-8").write(combined())
    else:
        sys.exit(__doc__)
