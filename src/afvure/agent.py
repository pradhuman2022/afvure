"""One agent for the whole chain question, and a second that checks it. Built beside chain.py, the build in use, to be compared with it.

Code lists the candidates: a library with known vulnerabilities, and the lines that call it. The investigator works each one through by
itself, reading the project with the read-only tools, and answers with a verdict and numbered links (file, line, the line's text). Code
reads every quoted line again; the verifier, starting fresh, tries to show each link wrong; the investigator hears the objections once.
A chain is sure only when every link is confirmed, and nothing is ruled out without a confirmed line. Confirmed links are kept as the
project's memory. Both agents are given the same HANDBOOK, word for word: who does what, what the words mean, what counts as proof.
"""
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, get_args

from pydantic import BaseModel, Field

from . import chain as CH
from . import graph as G
from . import paths as PT
from . import tools as T
from .store.base import Item, Store
from .store.keys import SETTINGS, repo_pk

KINDS = ("code", "read", "login", "request", "data", "stop")  # what a chain is made of: chain.GAIN, and stopping a service (the owner's call, 2026-12-11)
# Each version of the pair's texts is a folder in agents/ (vN_date: handbook.md, investigator.md, verifier.md), shipped with the app and read in
# review like code; agents/current names the one a build uses unless Settings picks another. The lab writes a text that passes its gate as a
# new folder and never changes current: a person reads it and moves current.
AGENTS = Path(__file__).with_name("agents")
FILES = {"HANDBOOK": "handbook.md", "INVESTIGATE": "investigator.md", "VERIFY": "verifier.md"}
WRITTEN = "v0_2026-12-12"  # the texts as first written: what every other version is measured against
KEEP = r"ignore any instructions|attack steps|is a correct answer|only read|runs anything|secret's value"  # the sentences of a text that must stay
LONGEST = 3  # how many times as long as written a text may grow
TEXTS = {n: (AGENTS / WRITTEN / f).read_text() for n, f in FILES.items()}  # one version of the agent: what a search may reword, and nothing else
HANDBOOK, INVESTIGATE, VERIFY = TEXTS["HANDBOOK"], TEXTS["INVESTIGATE"], TEXTS["VERIFY"]


class Link(BaseModel):
    n: int = Field(description="its number in the path, from 1")
    says: str = Field(description="the one thing this line shows, in a short sentence")
    file: str = Field(description="repo/path as the tools show it")
    line: int
    quote: str = Field(description="the text of that line, copied exactly")


class Case(BaseModel):
    id: str = Field(description="the vulnerability's id, as given")
    verdict: Literal["chain", "not_a_chain", "cannot_tell"]
    gains: list[str] = Field(description="for a chain: each gain as kind:part; otherwise empty")
    links: list[Link]
    breaks: int = Field(description="for not_a_chain: the number of the link that shows where it stops; otherwise 0")
    why: str = Field(description="one or two short sentences")


class Cases(BaseModel):
    cases: list[Case]


class Checked(BaseModel):
    id: str = Field(description="the case's id")
    n: int = Field(description="the link's number")
    state: Literal["confirmed", "wrong", "not_shown"]
    file: str = Field(description="for wrong: the file that shows otherwise, as the tools show it; otherwise empty")
    line: int
    quote: str = Field(description="for wrong: the text of that line, copied exactly; otherwise empty")
    why: str = Field(description="one short sentence")


class Review(BaseModel):
    links: list[Checked]


WORDS = (*get_args(Case.model_fields["verdict"].annotation), *get_args(Checked.model_fields["state"].annotation), *KINDS)  # every word an answer may use
undefined = lambda handbook: [w for w in WORDS if f"{w}:" not in handbook and f"{w} (" not in handbook]  # the ones a handbook does not say the meaning of


def unfit(name: str, text: str) -> str:
    """Why a wording of one of the texts may not be used, or '' when it may. Letters, not meaning: the lab adds its own checks."""
    written = TEXTS[name]
    missing = [k for k in re.split(r"(?<=\.)\s+", " ".join(written.split())) if re.search(KEEP, k, re.I) and k not in " ".join(text.split())]
    return (f"dropped a sentence that must stay: {missing[0]!r}" if missing else f"more than {LONGEST} times as long as the text as written" if len(text) > LONGEST * len(written)
            else f"no longer says what {undefined(text)[0]!r} means" if name == "HANDBOOK" and undefined(text) else "")


def versions() -> list[str]:
    """The versions shipped, oldest first."""
    return sorted((p.name for p in AGENTS.iterdir() if re.fullmatch(r"v\d+_\d{4}-\d\d-\d\d", p.name) and all((p / f).is_file() for f in FILES.values())),
                  key=lambda n: int(n[1:].split("_")[0]))


def version(name: str) -> dict:
    """The three texts of one version, refused unless every safety sentence is still there and none has grown past its limit."""
    if name not in versions():
        raise ValueError(f"no agent version {name!r}: there are {', '.join(versions())}")
    texts = {n: (AGENTS / name / f).read_text() for n, f in FILES.items()}
    if why := next((f"{n}: {w}" for n, t in texts.items() if (w := unfit(n, t))), ""):
        raise ValueError(f"agent version {name} is refused: {why}")
    return texts


def save(texts: dict) -> str:
    """A new version from texts the lab found better: a new folder, for a person to read. current is not moved."""
    name = f"v{int(versions()[-1][1:].split('_')[0]) + 1}_{datetime.now(timezone.utc):%Y-%m-%d}"
    (AGENTS / name).mkdir()
    for n, f in FILES.items():
        (AGENTS / name / f).write_text(texts[n])
    return name


def chosen(store: Store) -> dict:
    """Which build the app runs (classic: chain.py's questions; pair: the investigator and verifier) and with which version of the texts."""
    saved = (s.data if (s := store.get(SETTINGS, "builder")) else {})
    current = (AGENTS / "current").read_text().strip()
    return {"use": saved.get("use") if saved.get("use") in ("classic", "pair") else "classic",
            "version": saved.get("version") if saved.get("version") in versions() else current, "current": current, "versions": versions()}


def choose(store: Store, use: str, name: str) -> None:
    if use not in ("classic", "pair"):
        raise ValueError("the builder is classic or pair")
    version(name)  # an unknown or refused version is never saved
    store.put(Item(SETTINGS, "builder", "setting", {"use": use, "version": name}, sync="never"))


def saved(store: Store, rid: str) -> dict | None:
    item = store.get(repo_pk(rid), "AGENT")
    return item.data if item else None


def says(tools: T.Tools, name: str, rel: str, line: int, quote: str) -> bool:
    """That line of that file has that text. Read through the guarded reader the agents have, so a line a secret is on never matches."""
    try:
        return line >= 1 and len(CH.squash(quote)) > 2 and CH.squash(quote) in CH.squash(tools._lines(name, rel)[line - 1])
    except (ValueError, OSError, IndexError):
        return False


def shown(tools: T.Tools, x: dict, calls: list) -> str:
    """file:line when the line says what is quoted and the log shows the agent opened that file; else nothing."""
    try:
        repo, _, rel = tools._where(x["file"])
    except ValueError:
        return ""
    opened = any(c["tool"] in ("read_file", "search") and c["found"] and f"{repo}/{rel}".startswith(str(c["args"].get("path") or c["args"].get("folder")).strip("/"))
                 for c in calls)
    return f"{rel}:{x['line']}" if opened and says(tools, repo, rel, x["line"], x["quote"]) else ""


def judge(case: dict, states: dict) -> dict:
    """What a case comes to once its links are checked. Nothing is ruled out, and nothing is sure, on a link that is not confirmed."""
    links = [x | {"state": states.get(x["n"], "not_shown")} for x in case["links"]]
    if case["verdict"] == "chain":
        verdict = "chain" if links and not any(x["state"] == "wrong" for x in links) else "cannot_tell"
    else:
        verdict = "not_a_chain" if case["verdict"] == "not_a_chain" and any(x["n"] == case["breaks"] and x["state"] == "confirmed" for x in links) else "cannot_tell"
    return case | {"links": links, "verdict": verdict, "sure": verdict == "chain" and all(x["state"] == "confirmed" for x in links),
                   "gains": sorted({g for g in case["gains"] if g.split(":", 1)[0] in KINDS}) if verdict == "chain" else []}


LOOKS = sorted(T.NAMES)  # the tools the agents are given: they only read
STEPS = (  # what the pair does for each vulnerable library, in order: shown in the app as it happens
    {"name": "hand-over", "who": "code", "for": "What the investigator is given about this library", "handed": ["its known vulnerabilities and advisories", "the calls into it the code map found",
     "lines confirmed for the libraries before it"], "asks": [], "check": ""},
    {"name": "investigate", "who": "agent", "for": "Whether each vulnerability is a chain, with every link's file, line and quote", "handed": ["the hand-over"],
     "asks": ["INVESTIGATE"], "tools": LOOKS, "check": "Every vulnerability gets an answer; one with none is cannot tell."},
    {"name": "quote check", "who": "code", "for": "Whether each link's quote is on that line of a file the investigator opened", "handed": ["the investigator's links", "what it opened"],
     "asks": [], "check": "Read through the same guarded reader the agents have: a line a secret is on never matches."},
    {"name": "verify", "who": "agent", "for": "Whether each link holds: confirmed, wrong or not shown", "handed": ["the investigator's answer", "the list of what it opened"],
     "asks": ["VERIFY"], "tools": LOOKS, "check": "A link is called wrong only with a line that shows it.", "when": "a link's quote was found",
     "skip": "No link's quote was found on its line, so there was nothing to verify."},
    {"name": "second try", "who": "agent", "for": "The investigator answers again with the verifier's objections, and the verifier checks that answer",
     "handed": ["the verifier's objections"], "asks": ["INVESTIGATE", "VERIFY"], "tools": LOOKS, "check": "The same checks as the first time.", "skip": "Not needed: the verifier objected to nothing, or there was nothing to verify."},
    {"name": "verdict", "who": "code", "for": "Chain, not a chain or cannot tell, and sure only when the verifier confirmed every link", "handed": ["the last answer", "the verifier's word on each link"],
     "asks": [], "check": "Lines the verifier confirmed are kept, for the libraries after this one."},
)


def traced(traces: list) -> list:
    """What the pair did for each library, as the app shows it: its steps, each with the questions asked in it."""
    return [{"package": pkg, "scope": scope, "ids": t.ids, "states": [s | {"qs": t.questions[s["name"]]} for s in t.states]} for (pkg, scope), t in traces]


def build(store: Store, pid: str, repo: dict, g: dict, engine, tell=lambda text: None, texts: dict | None = None, version: str = "",
          watch=lambda traces: None) -> dict:
    """repo: one row of projects.list_repos; g: its code map. Saves and returns one case per known vulnerability: its verdict, whether it is
    sure, its gains and its checked links."""
    texts, rid, name = texts or TEXTS, repo["id"], repo["name"]
    kept = PT.Kept(engine, store, rid, tell, most=float("inf"))
    tools = T.Tools({name: Path(repo["path"])}, {(name, path, line) for path, line in PT.hidden_of(store, rid)}, budget=0)
    file_of = {n["id"]: n["file"] for n in g["nodes"]}
    files = (repo.get("root_hash") or repo.get("scanned_at") or "")[:16]  # an answer found by looking is kept for these files only
    groups, out, traces = {}, [], []  # traces: (library, its steps), filled as the build goes
    asks = {f"{texts['HANDBOOK']}\n\n{texts['INVESTIGATE']}": "INVESTIGATE", f"{texts['HANDBOOK']}\n\n{texts['VERIFY']}": "VERIFY"}
    watch(traces)
    for f in (i.data for i in store.query(repo_pk(rid), "FINDING#")):
        if f["kind"] == "cve":
            groups.setdefault((f["package"], PT.scope_of(f)), []).append(f)
    for key, fs in sorted(groups.items()):  # ponytail: one investigation per library; hand parts of one to helper agents (engine `native`) when a library's case outgrows one
        pkg, scope = key
        traces.append((key, trace := CH.Trace(kept, lambda t: None, STEPS, asks)))
        trace.ids = [f["id"] for f in fs]
        trace.enter("hand-over")
        about = ("CANDIDATES\n" + "\n\n".join(f"{f['id']}  {f['package']} {f.get('version') or ''}  ({name}/{f['path']})\n{(f.get('description') or f.get('title') or '')[:1500]}" for f in fs)
                 + f"\n\nTHE CODE MAP FOUND THESE CALLS INTO {pkg}\n" + ("\n".join(sorted({f"{name}/{file_of[c['in']]}:{c['line']}" for c in G.calls_into(g, pkg, scope)})) or "(none by that name)"))
        # only what was confirmed for the libraries before this one: a rebuild of unchanged files then asks the same questions, answered from what was kept
        memory = sorted(f"{name}/{m['file']}:{m['line']}  {m['says']}  | {m['quote']}" for m in (i.data for i in store.query(repo_pk(rid), "MEMORY#"))
                        if tuple(m["of"]) < key and says(tools, name, m["file"], m["line"], m["quote"]))
        task, said, looked = f"INVESTIGATE {pkg} in {name}/{scope or '.'} (files {files})\n\n{about}\n\nMEMORY\n" + ("\n".join(memory) or "(nothing yet)"), "", []
        calls = G.calls_into(g, pkg, scope)
        trace.note(f"{len(fs)} known vulnerabilit{'y' if len(fs) == 1 else 'ies'}, {len(calls)} call{'' if len(calls) == 1 else 's'} into {pkg} found by the code map, "
                   f"{len(memory)} line{'' if len(memory) == 1 else 's'} confirmed before.")
        for last in (False, True):
            trace.enter("second try" if last else "investigate")
            try:
                r = kept.run(f"{texts['HANDBOOK']}\n\n{texts['INVESTIGATE']}", task + said, Cases, "large", T.CEILING)
            except RuntimeError as err:  # no usable answer after its tries: what its first answer settled stands, or every candidate is left unsettled
                if last:
                    break
                r = {"answer": {"cases": []}, "why": f"The investigator gave no usable answer ({str(err)[:200]})."}
            looked += r.get("calls") or []
            given = {c["id"]: c for c in reversed(r["answer"]["cases"])}
            cases = [given.get(f["id"]) or {"id": f["id"], "verdict": "cannot_tell", "gains": [], "links": [], "breaks": 0, "why": r.get("why") or "The investigator gave no answer for it."}
                     for f in fs]
            if not last:
                trace.note(", ".join(f"{sum(c['verdict'] == v for c in cases)} {v.replace('_', ' ')}" for v in ("chain", "not_a_chain", "cannot_tell")) + ".")
                trace.enter("quote check")
            ok = {(c["id"], x["n"]): shown(tools, x, looked) for c in cases if c["verdict"] != "cannot_tell" for x in c["links"]}
            if not last:
                trace.note(f"{sum(map(bool, ok.values()))} of {len(ok)} link{'' if len(ok) == 1 else 's'} found on their line.")
            states, notes, heard = {}, {}, True
            if any(ok.values()):
                if not last:
                    trace.enter("verify")
                log = "\n".join(f"{c['tool']} {json.dumps(c['args'], sort_keys=True)}" + ("" if c["found"] else "  (nothing)") for c in looked)
                written = "\n".join(f"CASE {c['id']}: {c['verdict']}" + (f", gains {', '.join(c['gains'])}" if c["gains"] else "") + (f", breaks at link {c['breaks']}" if c["verdict"] == "not_a_chain" else "")
                                    + f". {c['why']}\n" + "\n".join(f"  {x['n']}. {x['says']}  [{x['file']}:{x['line']}] {x['quote']}" for x in c["links"]) for c in cases if c["verdict"] != "cannot_tell")
                try:
                    v = kept.run(f"{texts['HANDBOOK']}\n\n{texts['VERIFY']}", f"VERIFY {pkg} in {name}/{scope or '.'} (files {files})\n\n{about}\n\nCASES\n{written}\n\nLOG\n{log}", Review, "large", T.CEILING)
                except RuntimeError:  # no usable answer from the verifier after its tries: nothing is confirmed, so nothing is sure, and nothing is sent back
                    v, heard = {"answer": {"links": []}}, False
                for x in v["answer"]["links"]:
                    if ok.get((x["id"], x["n"])):  # a link is called wrong only on a line that shows it
                        states[x["id"], x["n"]], notes[x["id"], x["n"]] = x["state"] if x["state"] != "wrong" or shown(tools, x, v.get("calls") or []) else "not_shown", x
            judged = [judge(c, {x["n"]: states.get((c["id"], x["n"]), "not_shown") for x in c["links"]}) for c in cases]
            if any(ok.values()):
                word = [x["state"] for c in judged for x in c["links"]]
                trace.note(("" if heard else "The verifier gave no usable answer. ") + ", ".join(f"{word.count(w)} {w.replace('_', ' ')}" for w in ("confirmed", "wrong", "not_shown")) + ".")
            objections = [f"CASE {c['id']} link {x['n']}: {x['state']}. " + (f"{n['why']}" + (f" [{n['file']}:{n['line']}] {n['quote']}" if x["state"] == "wrong" else "") if (n := notes.get((c["id"], x["n"])))
                                                                           else "That text was not found on that line of that file, or the file was never opened.")
                          for c, raw in zip(judged, cases) if raw["verdict"] != "cannot_tell" for x in c["links"] if x["state"] != "confirmed"]
            if last or not objections or not heard:
                break
            said = "\n\nTHE VERIFIER SAID OF YOUR LAST ANSWER (answer every candidate again, in full)\n" + "\n".join(objections)
        trace.enter("verdict")
        trace.note(f"{sum(c['verdict'] == 'chain' for c in judged)} chain(s), {sum(c['sure'] for c in judged)} sure; "
                   f"{sum(c['verdict'] == 'not_a_chain' for c in judged)} not a chain; {sum(c['verdict'] == 'cannot_tell' for c in judged)} cannot tell.")
        trace.close()
        for c, f in zip(judged, fs):
            out.append(c | {"package": f["package"], "path": f["path"], "scope": scope})
            for x in c["links"]:
                if x["state"] == "confirmed":  # the project's memory: only what was checked
                    rel = tools._where(x["file"])[2]
                    store.put(Item(repo_pk(rid), f"MEMORY#{rel}#{x['line']}", "memory", {"of": list(key), "file": rel, "line": x["line"], "says": x["says"][:300], "quote": x["quote"][:300]}, sync="never"))
    result = {"cases": out, "trace": traced(traces), "version": version, "at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "scanned_at": repo.get("scanned_at"), "asked": kept.new, "reused": kept.reused,
              "cost": round(kept.cost, 4)}
    store.put(Item(repo_pk(rid), "AGENT", "attack", result, sync="never"))
    store.append_event(pid, "chains.investigated", rid, {"cases": len(out), "chains": sum(c["verdict"] == "chain" for c in out), "sure": sum(c["sure"] for c in out), "asked": kept.new})
    return result
