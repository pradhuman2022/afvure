import shutil
import subprocess
import asyncio
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from afvure import chain as C
from afvure import engine as E
from afvure import paths as PT
from afvure import projects as P
from afvure import scanner as S
from afvure import tools as T
from afvure.store.base import Item
from afvure.store.sqlite import SQLiteStore

FILES = {
    "web/.env": "ORDER_SVC_URL=http://secret-host.internal\n",
    "web/requirements.txt": "flask==1.0\n",
    "web/app.py": "import os, requests\nORDER = os.environ[\"ORDER_SVC_URL\"]\nAWS = \"AKIAIOSFODNN7EXAMPLE\"\n\ndef buy(i):\n    return requests.get(ORDER + \"/orders/\" + i)\n",
    "infra/main.tf": "resource \"aws_instance\" \"front\" {\n  associate_public_ip_address = true\n}\nresource \"aws_security_group\" \"sg\" {}\n\n\nresource \"aws_db_instance\" \"db\" {\n}\n"
}


class ToolsTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        tmp = Path(self.dir.name).resolve()
        for name, text in FILES.items():
            (tmp / "shop" / name).parent.mkdir(parents=True, exist_ok=True)
            (tmp / "shop" / name).write_text(text)
        self.store = SQLiteStore(str(tmp / "t.db"))
        self.pid = P.create_project(self.store, "p")
        self.rid = P.add_repo(self.store, self.pid, tmp / "shop")
        S.scan_repo(self.store, self.rid)
        finding = lambda path, kind, key, line: Item(f"REPO#{self.rid}", f"FINDING#{path}#{kind}#X#{key}", "finding",
                                                     {"kind": kind, "id": "X", "key": key, "path": path, "severity": "HIGH", "line": line, "title": "bad"})
        self.store.write(put=[finding("infra/main.tf", "misconfig", "aws_db_instance.db", 7), finding("web/app.py", "secret", "3", 3)])

    def tearDown(self):
        self.store.db.close()
        self.dir.cleanup()

    def test_tools_stay_inside_the_project_and_hide_what_must_not_leave(self):
        tools = T.Tools.of(self.store, self.pid, budget=7)
        self.assertEqual(tools.call("read_file", {"path": "shop/web/.env"}), "1: ORDER_SVC_URL=[value hidden]")
        self.assertIn("3: [hidden: a secret was found on this line]", tools.call("read_file", {"path": "shop/web/app.py"}))
        self.store.put(Item(f"REPO#{self.rid}", "FINDING#web/app.py#secret#X#5", "finding", {"kind": "secret", "id": "X", "key": "5", "path": "web/app.py", "severity": "HIGH", "line": 5, "end": 6, "title": "a key over two lines"}))
        self.assertEqual(T.Tools.of(self.store, self.pid).call("read_file", {"path": "shop/web/app.py"}).count("[hidden"), 3)  # every line of it, for agents with tools
        self.assertLessEqual({("web/app.py", 5), ("web/app.py", 6)}, PT.hidden_of(self.store, self.rid))  # and for agents that are handed text
        self.assertNotIn("AKIA", tools.call("search", {"text": "AKIA", "folder": "shop"}))
        self.assertIn("no such place", tools.call("read_file", {"path": "shop/../../etc/passwd"}))
        self.assertIn("no such place", tools.call("list_files", {"folder": "/etc"}))
        self.assertIn("shop/web/.env:1  uses env  ORDER_SVC_URL", tools.call("facts", {"folder": "shop/web"}))
        self.assertIn("HIGH misconfig X  bad  shop/infra/main.tf:7", tools.call("findings", {"folder": "shop/infra"}))
        self.assertEqual(tools.call("findings", {"folder": "shop/web"}).count("\n"), 0)
        self.assertIn("used up", tools.call("list_files", {"folder": "shop"}))  # the eighth call: the budget is spent
        ask = lambda id, method, params: json.dumps({"jsonrpc": "2.0", "id": id, "method": method, "params": params}) + "\n"
        out = io.StringIO()  # the same tools, as Claude Code reaches them
        T.serve(T.Tools.of(self.store, self.pid), io.StringIO(ask(1, "initialize", {}) + ask(2, "tools/list", {}) + ask(3, "tools/call", {"name": "list_files", "arguments": {"folder": "shop/web"}})), out)
        replies = [json.loads(line)["result"] for line in out.getvalue().splitlines()]
        self.assertEqual(({t["name"] for t in replies[1]["tools"]}, replies[2]["content"][0]["text"].split()[0]), (T.NAMES, ".env"))

    def test_an_agent_has_hands_that_only_read(self):
        """The guard rails, in one place: whatever an agent is told or talked into, it cannot run code, change a file or delete one."""
        self.assertEqual(T.NAMES, {"list_files", "read_file", "search", "facts", "findings", "callers", "calls"})  # every tool there is, and each one only reads
        tools = T.Tools.of(self.store, self.pid, budget=50)
        root = Path(self.dir.name).resolve() / "shop"
        before = {str(p): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}
        for name in ("run", "bash", "write_file", "delete_file", "exec"):
            self.assertEqual(tools.call(name, {"path": "shop/web/app.py", "command": "anything", "text": "x"}), f"no such tool: {name}")
        for name in sorted(T.NAMES):  # every tool, pointed where it should and should not go
            for place in ("shop", "shop/web/app.py", "shop/../..", "/etc/passwd", "shop/web/.env"):
                tools.call(name, {"function": place} if name in ("callers", "calls") else {"folder": place, "path": place, "text": "import"})
        self.assertEqual({str(p): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}, before)  # not a byte of the project changed
        source = Path(T.__file__).read_text()  # and the tools have nothing to run or remove with
        for word in ("subprocess", "os.system", "os.remove", "os.unlink", "rmtree", "write_text", "write_bytes", "exec(", "eval(", "import shutil"):
            self.assertNotIn(word, source)

    @unittest.skipUnless(importlib.util.find_spec("mcp"), "the standard MCP client is a development dependency")
    def test_any_mcp_client_can_use_the_tools(self):
        """The tool server speaks MCP, so an agent that is not ours can be given the same hands: here, the reference client."""
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        async def talk(wrap=()):
            argv = [*wrap, sys.executable, "-m", "afvure.tools", str(Path(self.dir.name).resolve() / "t.db"), self.pid]
            server = StdioServerParameters(command=argv[0], args=argv[1:], env={"PYTHONPATH": str(Path(T.__file__).parents[1])})
            async with stdio_client(server) as (read, write), ClientSession(read, write) as session:
                await session.initialize()
                names = {tool.name for tool in (await session.list_tools()).tools}
                text = lambda r: r.model_dump()["content"][0]["text"]
                return names, text(await session.call_tool("list_files", {"folder": "shop/web"})), text(await session.call_tool("run", {"command": "ls"}))
        names, listed, refused = asyncio.run(talk())
        self.assertEqual((names, listed.split()[0], refused), (T.NAMES, ".env", "no such tool: run"))
        if shutil.which("sandbox-exec"):  # the same hands inside the lab's sandbox, where no network can be reached: reading needs none
            from afvure import lab
            self.assertEqual(asyncio.run(talk(lab.SANDBOX)), (names, listed, refused))
            reach = "import socket\ntry:\n    socket.create_connection(('127.0.0.1', 9), 2)\nexcept OSError as e:\n    print(e.errno)"
            self.assertEqual(subprocess.run([*lab.SANDBOX, sys.executable, "-c", reach], capture_output=True, text=True).stdout.strip(), "1")  # not permitted, where outside it is refused

    def test_every_agent_is_started_with_running_and_writing_switched_off(self):
        seen = []

        def fake(cmd, **how):
            seen.append((cmd, how))
            if "--mcp-config" in cmd:  # the tool server would write down each call: here, one
                log = json.loads(cmd[cmd.index("--mcp-config") + 1])["mcpServers"]["afvure"]["args"][-1]
                Path(log).write_text(json.dumps({"tool": "read_file", "args": {"path": "shop/web/app.py"}, "found": True}) + "\n")
            return mock.Mock(stdout=json.dumps({"structured_output": {"conditions": []}, "total_cost_usd": 0.01}), stderr="")

        engine = E.ClaudeCode(str(Path(self.dir.name) / "t.db"), self.pid)
        with mock.patch("afvure.engine.call", fake):
            for budget, native in ((0, False), (25, False), (25, True)):
                r = engine.run("system", "task", C.Helds, "small", budget, native)
                cmd, how = seen[-1]
                flag = lambda name: cmd[cmd.index(name) + 1]
                self.assertEqual(flag("--disallowed-tools"), E.DENIED)  # always, whoever asks
                self.assertLessEqual({"Bash", "Edit", "Write", "NotebookEdit", "Read", "WebFetch", "WebSearch"}, set(E.DENIED.split(",")))
                self.assertEqual(flag("--tools"), E.NATIVE if native else "")  # none of Claude Code's own tools, or only its task list
                self.assertFalse(set(E.NATIVE.split(",")) & set(E.DENIED.split(",")))
                self.assertEqual((flag("--setting-sources"), "--strict-mcp-config" in cmd, "--disable-slash-commands" in cmd), ("", True, True))  # no settings, plugins or other servers
                self.assertEqual("--allowed-tools" in cmd, bool(budget))
                if budget:  # the only tools it is given are ours
                    self.assertEqual(set(flag("--allowed-tools").split(",")), {f"mcp__afvure__{n}" for n in T.NAMES})
                    self.assertEqual(list(json.loads(flag("--mcp-config"))["mcpServers"]), ["afvure"])
                self.assertFalse(Path(how["cwd"]).resolve().is_relative_to(Path(self.dir.name).resolve()))  # it does not start inside the project
                self.assertFalse([k for k in how["env"] if k.startswith("CLAUDE")])
                self.assertEqual([c["tool"] for c in r["calls"]], ["read_file"] if budget else [])  # and what it did comes back with its answer
        with mock.patch("afvure.engine.call", lambda cmd, **how: mock.Mock(stdout=json.dumps({"structured_output": {"conditions": [{"n": "x"}]}}), stderr="")):
            with self.assertRaisesRegex(RuntimeError, "not in the asked form"):  # an answer in another form is no answer
                engine.run("system", "task", C.Helds, "small", 0)

    def test_an_agent_streams_each_step_it_takes_and_its_answer_is_the_last_message(self):
        said = [{"type": "system", "subtype": "init"},
                {"type": "assistant", "timestamp": "2026-12-12T10:00:00.000Z", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "mcp__afvure__search", "input": {"text": "x"}}]}},
                {"type": "user", "timestamp": "2026-12-12T10:00:02.000Z", "message": {"content": [{"type": "tool_result", "tool_use_id": "t1", "content": "a.py:3"}]}},
                {"type": "result", "subtype": "success", "structured_output": {"conditions": []}, "total_cost_usd": 0.02, "num_turns": 2}]
        engine = E.ClaudeCode(str(Path(self.dir.name) / "t.db"), self.pid)
        with mock.patch("afvure.engine.call", lambda cmd, **how: mock.Mock(stdout="\n".join(map(json.dumps, said)) + "\n", stderr="", args=cmd)) as run:
            r = engine.run("system", "task", C.Helds, "small", 0)
        self.assertEqual((r["answer"], r["cost"], r["turns"]), ({"conditions": []}, 0.02, 2))
        self.assertEqual([m["type"] for m in r["steps"]], ["assistant", "user"])  # what it did, in order, each with its time
        self.assertGreaterEqual(r["seconds"], 0)

    def test_an_agent_with_no_usable_answer_is_asked_again_and_what_every_try_did_and_cost_comes_back(self):
        result = lambda **r: json.dumps({"type": "result", "total_cost_usd": 0.5, **r})
        good, bad = result(structured_output={"conditions": []}), result(is_error=True, subtype="error_max_structured_output_retries")
        engine = E.ClaudeCode(str(Path(self.dir.name) / "t.db"), self.pid)

        def asked(*outs):
            outs, seen = list(outs), []
            with mock.patch("afvure.engine.call", lambda cmd, **how: seen.append(1) or mock.Mock(stdout=outs.pop(0), stderr="it broke")), \
                    mock.patch("afvure.engine.time.sleep") as slept:
                try:
                    return engine.run("system", "task", C.Helds, "small", 0), len(seen), slept.call_count
                except (E.Failed, E.Down) as err:
                    return err, len(seen), slept.call_count

        r, n, _ = asked(bad, bad, good)
        self.assertEqual((r["answer"], r["cost"], n, [t["error"] for t in r["failed tries"]]), ({"conditions": []}, 1.5, 3, ["error_max_structured_output_retries"] * 2))
        err, n, slept = asked(bad, bad, bad)  # no try answered: the search goes on without it, and the money is still counted
        self.assertEqual((type(err), n, slept, err.full["cost"], len(err.full["failed tries"])), (E.Failed, 3, 0, 1.5, 3))
        err, n, slept = asked(result(is_error=True, result="API Error: 529 overloaded", api_error_status=529), "not json", "not json")
        self.assertEqual((type(err), n, slept), (E.Down, 3, 2))  # the service itself: waited for, then everything stops, so nothing is learned from it
        self.assertIn("it broke", str(err))
        err, n, _ = asked(result(is_error=True, subtype="error_max_budget_usd"), good)
        self.assertEqual((type(err), n), (E.Failed, 1))  # out of money: not asked again
        with mock.patch("afvure.engine.call", side_effect=subprocess.TimeoutExpired("claude", 1)) as run:
            with self.assertRaisesRegex(E.Failed, "no answer within"):
                engine.run("system", "task", C.Helds, "small", 0)
        self.assertEqual(run.call_count, 1)  # out of time: not asked again

    def test_the_agent_is_off_until_switched_on(self):
        self.assertFalse(E.enabled(self.store)["on"])
        E.set_enabled(self.store, True)
        self.assertTrue(E.enabled(self.store)["on"])
        E.set_enabled(self.store, False)
        self.assertFalse(E.enabled(self.store)["on"])


if __name__ == "__main__":
    unittest.main()


class StopTest(unittest.TestCase):
    def test_stop_ends_the_agent_at_work_with_what_it_started_and_no_agent_starts_after(self):
        import threading, time
        from pydantic import BaseModel
        with tempfile.TemporaryDirectory() as d:
            fake, mark = Path(d) / "claude", Path(d) / "child.pid"
            # a stand-in for Claude Code that starts a child, as it starts the tool server, and never answers
            fake.write_text(f"#!/bin/sh\nsleep 600 &\necho $! > {mark}\nsleep 600\n")
            fake.chmod(0o755)
            engine = E.ClaudeCode(str(Path(d) / "s.db"), "p", wait=600)
            engine.exe = str(fake)
            threading.Timer(1.5, engine.stop.set).start()
            began = time.time()
            with self.assertRaisesRegex(E.Stopped, "while an agent was at work"):
                engine.run("system", "task", type("Answer", (BaseModel,), {"__annotations__": {"x": int}}), budget=0)
            self.assertLess(time.time() - began, 10)
            time.sleep(0.3)
            child = int(mark.read_text())
            with self.assertRaises(ProcessLookupError):  # the child it started was ended with it
                __import__("os").kill(child, 0)
            with self.assertRaisesRegex(E.Stopped, "before this agent started"):
                engine.run("system", "task", type("Answer", (BaseModel,), {"__annotations__": {"x": int}}), budget=0)
