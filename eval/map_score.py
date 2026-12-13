"""Score a static map against the recorded truth. Usage: PYTHONPATH=src python eval/map_score.py <repo> <truth.json> [module] [-v]   (after eval/map_truth.py)"""
import json, sys, time
from collections import Counter, defaultdict
from pathlib import Path
import importlib
G = importlib.import_module(sys.argv[3] if len(sys.argv) > 3 and not sys.argv[3].startswith('-') else 'afvure.codemap')
repo, truth = Path(sys.argv[1]).resolve(), json.load(open(sys.argv[2]))
t = time.time(); g = G.build(repo); took = time.time() - t
static = defaultdict(set)
for e in g["edges"]:
    if e["kind"] in ("calls", "uses"):
        static[e["from"]].add(e["to"])
nodes = {n["id"] for n in g["nodes"]}
fnodes = {n["id"] for n in g["nodes"] if n["kind"] == "function"}
gt = [(a, b, l, d) for a, b, l, d in truth["edges"] if b in fnodes or b not in nodes]
known = [(a, b, l, d) for a, b, l, d in gt if a in nodes and b in nodes]
print(f"build {took:.2f}s | truth edges {len(gt)}, both ends are nodes of the map: {len(known)} ({len(gt)-len(known)} name a node the map does not have)")
if "-v" in sys.argv:
    print("  missing nodes:", sorted({x for a, b, *_ in gt for x in (a, b) if x not in nodes})[:40])
direct = [(a, b) for a, b, l, d in gt if d]; indirect = [(a, b) for a, b, l, d in gt if not d]
hit = [(a, b) for a, b in direct if b in static[a]]
print(f"RECALL direct calls: {len(hit)}/{len(direct)} = {len(hit)/len(direct):.1%}")
def reach(a, b, k=4):
    seen, todo = {a}, [(a, 0)]
    for x, d in todo:
        if x == b: return True
        if d < k:
            for y in static[x]:
                if y not in seen: seen.add(y); todo.append((y, d + 1))
    return False
ih = [(a, b) for a, b in indirect if reach(a, b)]
print(f"RECALL through a library (callbacks, threads): {len(ih)}/{len(indirect)} = {len(ih)/max(len(indirect),1):.1%}")
if "-v" in sys.argv:
    for a, b in sorted(set(direct) - set(hit)): print("   MISSED", a.replace("src/afvure/", ""), "->", b.replace("src/afvure/", ""))
    for a, b in sorted(set(indirect) - set(ih)): print("   MISSED (lib)", a.replace("src/afvure/", ""), "->", b.replace("src/afvure/", ""))
ran = {tuple(x) for x in truth["lines"]}; file_of = {n["id"]: n["file"] for n in g["nodes"]}
kind_of = {n["id"]: n["kind"] for n in g["nodes"]}
seen_pairs = {(a, b) for a, b, *_ in gt}; started = set(truth["started"])
kids = defaultdict(set)
for e in g["edges"]:
    if e["kind"] == "extends": kids[e["to"]].add(e["from"])
def child_ran(a, b):  # the declared method is a parent's; a child's own version is what ran
    cls, _, m = b.rpartition(".")
    todo = list(kids.get(cls, ()))
    for k in todo:
        if (a, f"{k}.{m}") in seen_pairs: return True
        todo += [x for x in kids.get(k, ()) if x not in todo]
    return False
tiers = defaultdict(lambda: [0, 0]); wrong = []
for e in g["edges"]:
    if e["kind"] not in ("calls", "uses") or not file_of[e["from"]].startswith("src/") or not file_of[e["to"]].startswith("src/"): continue
    if kind_of[e["to"]] != "function" or e["from"] == e["to"] or (file_of[e["from"]], e["line"]) not in ran: continue
    ok = (e["to"] in started) if e["kind"] == "uses" else ((e["from"], e["to"]) in seen_pairs or child_ran(e["from"], e["to"]))
    k = f"{e['kind']}/{e.get('how', '-')}"
    tiers[k][0] += ok; tiers[k][1] += 1
    if not ok: wrong.append((k, e["from"], e["to"], e["line"]))
tot = [sum(v[0] for k, v in tiers.items() if k.startswith("calls")), sum(v[1] for k, v in tiers.items() if k.startswith("calls"))]
print(f"PRECISION of call edges on lines that really ran: {tot[0]}/{tot[1]} = {tot[0]/max(tot[1],1):.1%}")
for k, (a, b) in sorted(tiers.items()): print(f"    {k:28} {a}/{b} = {a/b:.1%}")
if "-v" in sys.argv:
    for k, a, b, l in sorted(wrong): print("   NOT SEEN", k, a.replace("src/afvure/", ""), "->", b.replace("src/afvure/", ""), "line", l)
