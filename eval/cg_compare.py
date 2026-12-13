"""Our map and codegraph's against one recorded run of a repo's own tests.
Usage: run `codegraph init` in a copy of the repo, then  PYTHONPATH=src:eval python eval/cg_compare.py <repo copy> <truth.json>"""
import json, sys, time
from collections import defaultdict
from pathlib import Path
from afvure import codemap
import cg_map as cgmap
repo, truth = Path(sys.argv[1]).resolve(), json.load(open(sys.argv[2]))
ours = codemap.build(repo)
kids = defaultdict(set)   # one family tree for both tools (ours: written parents and classes that fit an interface)
for e in ours["edges"]:
    if e["kind"] == "extends": kids[e["to"]].add(e["from"])
def parents_of(m):  # the same method on any class above
    cls, _, name = m.rpartition(".")
    out, todo = set(), [cls]
    for c in todo:
        for p, ks in kids.items():
            if c in ks and p not in todo: todo.append(p); out.add(f"{p}.{name}")
    return out
ran = {tuple(x) for x in truth["lines"]}
for label, g in (("ours", ours), ("codegraph", cgmap.build(repo))):
    static = defaultdict(set)
    for e in g["edges"]:
        if e["kind"] in ("calls", "uses"): static[e["from"]].add(e["to"])
    nodes = {n["id"]: n for n in g["nodes"]}
    gt = [(a, b) for a, b, l, d in truth["edges"] if d and nodes.get(b, {"kind": "function"})["kind"] == "function"]
    strict = sum(b in static[a] for a, b in gt)
    lenient = sum(b in static[a] or bool(parents_of(b) & static[a]) for a, b in gt)
    seen = set(gt) | {(a, p) for a, b in gt for p in parents_of(b)}
    ok = tot = 0
    for e in g["edges"]:
        if e["kind"] != "calls" or nodes[e["to"]]["kind"] != "function" or e["from"] == e["to"]: continue
        if not nodes[e["from"]]["file"].startswith("src/") or not nodes[e["to"]]["file"].startswith("src/") or (nodes[e["from"]]["file"], e["line"]) not in ran: continue
        tot += 1; ok += (e["from"], e["to"]) in seen
    print(f"{label:10} found the function that ran {strict}/{len(gt)} = {strict/len(gt):.1%} | found it or the declared parent method {lenient}/{len(gt)} = {lenient/len(gt):.1%} | links right {ok}/{tot} = {ok/tot:.1%}")
