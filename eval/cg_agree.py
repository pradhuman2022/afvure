"""Where our map and codegraph's agree and differ on a repo with no recorded run, for functions both have; prints a random sample of each side to check by hand.
Usage: run `codegraph init` in the repo copy, then  PYTHONPATH=src:eval python eval/cg_agree.py <repo copy> <folder prefix, e.g. src/> [sample size]"""
import random, sys
from collections import Counter
from pathlib import Path
import cg_map as cgmap
from afvure import codemap
repo, pre, k = Path(sys.argv[1]).resolve(), sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 0
ours, cg = codemap.build(repo), cgmap.build(repo)
def fns(g):
    return {n["id"]: (n["file"], n["name"], n["line"]) for n in g["nodes"] if n["kind"] == "function" and n["file"].startswith(pre) and "__tests__" not in n["file"]}
fo, fc = fns(ours), fns(cg)
key_c = {}
for i, (f, name, line) in fc.items():
    for d in (0, -1, 1, -2, 2):
        key_c.setdefault((f, name, line + d), i)
match = {i: key_c[v] for i, v in fo.items() if v in key_c}      # our id -> their id
back = {v: i for i, v in match.items()}
print(f"functions in {pre}: ours {len(fo):,}  codegraph {len(fc):,}  same function in both {len(match):,}")
def calls(g, ok, tr=lambda x: x):
    out = {}
    for e in g["edges"]:
        if e["kind"] == "calls" and e["from"] in ok and e["to"] in ok and e["from"] != e["to"]:
            out.setdefault((tr(e["from"]), tr(e["to"])), (e["how"], e["line"]))
    return out
import re
def named(i):  # a call inside a function only we keep (written in place, or held in an object) belongs, for this comparison, to the named function around it
    while i not in match and "." in i.split("::")[-1]:
        i = i.rsplit(".", 1)[0]
    return i
for e in ours["edges"]:
    if e["kind"] == "calls": e["from"] = named(e["from"])
cg["edges"] = [e for e in cg["edges"] if e["how"] != "-" or e["kind"] != "calls"]  # their interface -> implementation links are not calls
co, cc = calls(ours, match), calls(cg, back, lambda x: back[x])
both, only_o, only_c = co.keys() & cc.keys(), co.keys() - cc.keys(), cc.keys() - co.keys()
print(f"call links between those functions: ours {len(co):,}  codegraph {len(cc):,}  in both {len(both):,}  only ours {len(only_o):,}  only codegraph {len(only_c):,}")
print("  only ours, by evidence:", dict(Counter(co[e][0] for e in only_o).most_common()))
print("  only codegraph, by evidence:", dict(Counter(cc[e][0] for e in only_c).most_common()))
print("  in both, by our evidence:", dict(Counter(co[e][0] for e in both).most_common()))
random.seed(7)
src = {}
def line(f, n):
    if f not in src: src[f] = (repo / f).read_text(errors="replace").splitlines()
    return src[f][n - 1].strip()[:150] if 0 < n <= len(src[f]) else ""
for label, es, m in (("ONLY OURS", only_o, co), ("ONLY CODEGRAPH", only_c, cc)):
    for a, b in random.sample(sorted(es), min(k, len(es))):
        how, ln = m[(a, b)]
        print(f"\n[{label}/{how}] {a.replace(pre, '')}:{ln}\n    line: {line(fo[a][0], ln)}\n    to:   {b.replace(pre, '')}  (line {fo[b][2]})")
