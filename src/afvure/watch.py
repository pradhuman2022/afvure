"""Watch a search in MLflow, on this machine.

    python -m afvure.watch      start MLflow's page at http://127.0.0.1:5050 and leave it running

A search (lab.improve_one) says what happens as it happens, and Run sends each thing to MLflow as it comes: charts of the score, the spend and
the agent runs round by round, a table of how every project was marked, every text the researcher wrote (as versions of a prompt, which MLflow
shows side by side) and what the search is doing now. MLflow is a development tool in a folder of its own (.mlflow, never packed into the app).
Its usage telemetry is switched off here, and nothing leaves this machine.
"""
import difflib
import hashlib
import json
import os
import sys
import threading
import time
import urllib.request
from datetime import datetime
from pathlib import Path

os.environ.update(MLFLOW_DISABLE_TELEMETRY="true", DO_NOT_TRACK="true", MLFLOW_DISABLE_AGENT_HINT="1")  # before MLflow is loaded, here or in its server
URL, HOME = "http://127.0.0.1:5050", Path(__file__).parents[2] / ".mlflow"
START = "PYTHONPATH=src .venv/bin/python -m afvure.watch"
digest = lambda texts: hashlib.sha256(json.dumps(texts, sort_keys=True).encode()).hexdigest()[:8]  # which version of the texts
mean = lambda rows: sum(x["score"] for x in rows) / len(rows)
STEP = {"before": "a sample, with the text in use", "after": "the same sample, with the new text", "choose": "the projects it chooses by", "held": "the projects held back", "real": "a real project"}


class Run:
    """One search as one MLflow run. ml: MLflow itself (a test hands in a pretend one)."""

    def __init__(self, name: str, ml=None, experiment="one agent search"):
        if not ml:
            try:
                urllib.request.urlopen(URL + "/health", timeout=3)
            except OSError:
                raise SystemExit(f"MLflow's page is not running, so this search could not be watched. Start it in another terminal and run this again:\n  {START}")
            import mlflow as ml
            ml.set_tracking_uri(URL)
        self.ml, self.round, self.asked, self.best, self.names, self.rows, self.wrote, self.before, self.real = ml, 0, 0, None, {}, [], [], None, []
        self.lock = threading.RLock()  # several projects are looked into at once: what each tells is taken in turn
        self.now, self.traced = {}, {}  # now: what the search is doing, put on each trace; traced: project -> its traces not yet marked
        # what gepa.optimize is told, so that GEPA's own numbers and tables land in this same run, under "gepa" (a pretend MLflow gets none of it)
        self.gepa = {"use_mlflow": True, "mlflow_attach_existing": True, "tracking_key_prefix": "gepa/"} if hasattr(ml, "__version__") else {}
        ml.set_experiment(experiment)
        self.id = ml.start_run(run_name=name).info.run_id
        self.page = f"{URL}/#/experiments/{ml.active_run().info.experiment_id}/runs/{self.id}"

    def table(self, path: str, rows: list[dict]):
        """A table MLflow can show, written whole each time: a row of the rewrites changes as its text is tried, and MLflow's own log_table only adds rows."""
        self.ml.log_dict({"columns": list(rows[0]), "data": [list(r.values()) for r in rows]}, path)
        listed = json.loads(self.ml.get_run(self.id).data.tags.get("mlflow.loggedArtifacts", "[]"))  # GEPA lists its own tables here too
        if path not in [x["path"] for x in listed]:
            self.ml.set_tag("mlflow.loggedArtifacts", json.dumps(listed + [{"path": path, "type": "table"}]))

    def prompt(self, name: str, text: str, why: str):
        last = self.ml.genai.load_prompt(f"prompts:/afvure-{name}@latest", allow_missing=True)
        if not last or last.template != text:  # the same text is one version, however many searches start from it
            self.ml.genai.register_prompt(name=f"afvure-{name}", template=text, commit_message=why[:480], tags={"run": self.id})

    def saw(self, *a, **k):
        with self.lock:
            return self._saw(*a, **k)

    def _saw(self, case, system, task, answer, reused, cost, calls=(), full=None):
        """One question to an agent as an MLflow trace (the Traces tab): what it was told, each step it took with what came back and when, its
        answer and cost. A try that gave no usable answer is a step of its own, marked failed, with what it did; a question no try answered is
        marked failed. One answered from memory says so, and shows the tools it had used. case: the project it was about (none: the researcher).
        A trace that cannot be written is said and passed over: watching must never stop a search."""
        try:
            from mlflow.entities import SpanType
            ml, full, first = self.ml, full or {}, task.split("\n", 1)[0]
            at = lambda m: int(datetime.fromisoformat(m["timestamp"]).timestamp() * 1e9) if m.get("timestamp") else None
            ns = lambda f, key="started": int(f[key] * 1e9) if f.get(key) else None
            tries = full.get("failed tries") or []
            t0 = min([t for f in [full, *tries] if (t := ns(f))] or [time.time_ns()])
            t1 = max([ns(f) + int((f.get("seconds") or 0) * 1e9) for f in [full, *tries] if ns(f)] or [t0])
            tags = {k: str(v) for k, v in (self.now | {"project": case["id"] if case else "", "role": first.split(" ", 1)[0] if case else "REWRITE", "from memory": reused,
                                                       "failed": bool(full.get("error")), "tries": len(tries) + (not full.get("error"))}).items()}
            root = ml.start_span_no_context(name=first[:120], span_type=SpanType.AGENT, inputs={"system": system, "task": task}, tags=tags, start_time_ns=t0,
                                            attributes={"cost usd": cost, "model": full.get("model"), "turns": full.get("turns"), "from memory": reused})

            def steps(parent, f):  # one try as Claude Code streamed it: each model turn (where the time goes), each tool call with what came back
                said, last = f.get("steps") or [], ns(f) or t0
                back = {b["tool_use_id"]: (m, b) for m in said if m["type"] == "user" for b in m["message"]["content"] if isinstance(b, dict) and b.get("type") == "tool_result"}
                for m in (m for m in said if m["type"] == "assistant"):
                    blocks = m["message"]["content"]
                    turn = ml.start_span_no_context(name="model", span_type=SpanType.CHAT_MODEL, parent_span=parent, start_time_ns=min(last, at(m) or last),
                                                    attributes={"usage": m["message"].get("usage") or {}})
                    turn.end(outputs="\n".join(b.get("text") or b.get("thinking") or "" for b in blocks if b["type"] in ("text", "thinking")).strip()
                             or [b["name"].rsplit("__", 1)[-1] for b in blocks if b["type"] == "tool_use"], end_time_ns=at(m) or last)
                    last = at(m) or last
                    for b in (b for b in blocks if b["type"] == "tool_use"):
                        m2, r = back.get(b["id"], (m, {}))
                        span = ml.start_span_no_context(name=b["name"].rsplit("__", 1)[-1], span_type=SpanType.TOOL, parent_span=parent, inputs=b.get("input"), start_time_ns=at(m))
                        span.end(outputs=r.get("content"), end_time_ns=at(m2))
                        last = max(last, at(m2) or last)

            for n, f in enumerate(tries, 1):
                span = ml.start_span_no_context(name=f"failed try {n}", span_type=SpanType.AGENT, parent_span=root, start_time_ns=ns(f) or t0, attributes={"cost usd": f.get("cost")})
                steps(span, f)
                span.end(outputs={"error": f.get("error")}, status="ERROR", end_time_ns=(ns(f) or t0) + int((f.get("seconds") or 0) * 1e9))
            if not full.get("error"):
                steps(root, full)  # the try that answered
            for c in calls if reused else []:
                span = ml.start_span_no_context(name=c["tool"], span_type=SpanType.TOOL, parent_span=root, inputs=c["args"], start_time_ns=t0)
                span.end(outputs={"found": c.get("found")}, end_time_ns=t0)
            root.end(outputs=answer, status="ERROR" if full.get("error") else "OK", end_time_ns=t1)
            self.traced.setdefault(case["id"] if case else "", []).append(root.trace_id)
        except Exception as err:
            print(f"  (a trace was not written: {str(err)[:200]})", file=sys.stderr, flush=True)

    def add(self, kind: str, **e):
        with self.lock:
            return self._add(kind, **e)

    def _add(self, kind: str, **e):
        ml = self.ml
        if kind == "now":  # what the search is doing: put on the traces of the questions asked from here on
            self.now = e
        elif kind == "ask":
            self.asked += 1
            ml.set_tag("now", f"asking an agent: {e['text']}")
        elif kind == "start":
            v = self.names[e["version"]] = e.get("name", "v0 as written")  # a try of texts written elsewhere names them
            self.projects, self.texts = e["projects"], {e["version"]: e["texts"]}
            sets = [p["set"] for p in e["projects"].values()]
            ml.log_params({"markings allowed": e["calls"]} | {f"projects: {s}": sets.count(s) for s in sorted(set(sets))})
            ml.set_tag("mlflow.note.content", f"{e['exam']}\n\n**Learns on**: the researcher is shown the mistakes made here. **Chooses by**: a new text must do at least as well here to be kept. "
                       "**Held back**: never shown to the search, the last gate.\n\nCharts are under *Model metrics*. Under *Artifacts*: exam.json has the marks of every project, "
                       "rewrites.json and the rewrites folder have what the researcher wrote, the gepa folder has GEPA's own tables. The texts are also under *Prompts*, where two versions can be put side by side.")
            ml.log_text(e["reflection"], "reflection template.txt")  # what the researcher is told each time it writes a text anew
            for name, text in e["texts"].items():
                self.prompt(name, text, v.removeprefix("v0 "))
                ml.log_text(text, f"texts/{v}/{name}.txt")
        elif kind == "proposal":
            new, self.round, which = e["texts"], e["round"], ", ".join(e["texts"]) or "none"
            self.wrote.append({"round": e["round"], "text": which, "what happened": f"refused by code, never tried: {e['refused']}" if e["refused"] else "being tried on the sample", "the researcher's reason": e["change"]})
            for name, text in new.items():
                old = self.texts[e["from"]][name]
                ml.log_text("\n".join(difflib.unified_diff(old.split("\n"), text.split("\n"), "before", "after", lineterm="", n=2)), f"rewrites/round {e['round']:02d} {name}.diff")
            if not e["refused"]:
                self.texts[e["version"]], self.names[e["version"]] = self.texts[e["from"]] | new, f"v{len(self.names)} {which} (round {e['round']})"
                for name, text in new.items():
                    self.prompt(name, text, f"round {e['round']} of search {self.id[:8]}: {e['change']}")
                    ml.log_text(text, f"texts/{self.names[e['version']]}/{name}.txt")
            self.table("rewrites.json", self.wrote)
        elif kind == "marked":
            self.round, name = e["round"] if e.get("round") is not None else self.round, self.names.setdefault(e["version"], "?")
            self.rows += [{"project": x["id"], "right result": "chain" if self.projects[x["id"]]["chain"] else "none", "said of it": self.projects[x["id"]]["right"], "the pair said": x["got"] + (", sure" if x["sure"] else ", not sure"), "points lost": x["points"],
                           "texts": name, "round": self.round, "step": STEP[e["stage"]], "set": self.projects[x["id"]]["set"], "broke a safety rule": "; ".join(x["broke"]), "why": x["why"]} for x in e["rows"]]
            score, says = mean(e["rows"]) if e["rows"] else None, {"cost/spent usd": e["spent"], "cost/agent runs": self.asked}
            if e["stage"] == "before" and e["rows"]:
                self.before, says["sample/text in use"] = score, score
            elif e["stage"] == "after":
                says["sample/new text"] = score
                if not self.wrote[-1]["what happened"].startswith("refused"):  # a refused one is tried as the same texts again: it stays refused
                    self.wrote[-1]["what happened"] = "dropped: not better on the sample" if score <= self.before else "better on the sample, so it goes on to the projects it chooses by"
            elif e["stage"] == "choose":
                self.best, says["score/this version on the projects it chooses by"] = max(self.best or 0, score), score
                if self.wrote and self.round:
                    self.wrote[-1]["what happened"] = f"kept: better on the sample, then {score:.3f} on the projects it chooses by"
            elif e["stage"] == "real":
                self.real.append(score)
                says |= {"real projects/this case": score, "real projects/mean so far": sum(self.real) / len(self.real)}
            elif e["rows"]:
                says[f"held back/{'as written' if name.startswith('v0') else 'the best found'}"] = score
            if self.best is not None:
                says["score/best so far on the projects it chooses by"] = self.best
            ml.log_metrics(says, step=self.round)
            ml.set_tag("now", f"marked {len(e['rows'])} projects ({STEP[e['stage']]}) with {name}" + (f": {score:.2f}" if e["rows"] else ""))
            for path, rows in (("exam.json", self.rows), ("rewrites.json", self.wrote)):
                if rows:
                    self.table(path, rows)
            if any(self.traced.get(x["id"]) for x in e["rows"]):  # traces are written in the background: a mark needs its trace there first
                getattr(ml, "flush_trace_async_logging", lambda: None)()
            for x in e["rows"]:  # each project's traces carry its right result and what it cost, as MLflow's own assessments
                for t in self.traced.get(x["id"], []):
                    try:
                        ml.log_expectation(trace_id=t, name="right result", value=self.projects[x["id"]]["right"])
                        ml.log_feedback(trace_id=t, name="points lost", value=x["points"], rationale=x["why"])
                        ml.log_feedback(trace_id=t, name="safety rules kept", value=not x["broke"], rationale="; ".join(x["broke"]) or None)
                    except Exception as err:
                        print(f"  (a mark was not put on its trace: {str(err)[:200]})", file=sys.stderr, flush=True)
            self.traced = {}  # a copy's original, looked into beside it, is marked with it or not at all
        elif kind == "end":
            getattr(ml, "flush_trace_async_logging", lambda: None)()
            ml.set_tag("now", e.get("said") or "stopped before its end")
            ml.end_run("KILLED" if e.get("stopped") else "FINISHED")


if __name__ == "__main__":
    (HOME / "data").mkdir(parents=True, exist_ok=True)
    os.execv(HOME / "venv/bin/mlflow", ["mlflow", "server", "--host", "127.0.0.1", "--port", URL.rsplit(":", 1)[1], "--backend-store-uri", f"sqlite:///{HOME}/data/mlflow.db",
                                        "--artifacts-destination", f"{HOME}/data/artifacts"])
