"""Readers: turn one file into facts (what it offers and uses), each with the line it came from.

No LLM, nothing executed. Lockfiles are left to the CVE scanner; these read what a person declared.
"""
import json
import posixpath
import re
import tomllib

VERSION = 2  # bump when readers change, so the next scan re-reads every file

REQ = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([^;#]*)")


def _line(text: str, needle: str) -> int:
    return next((i for i, line in enumerate(text.splitlines(), 1) if needle in line), 1)


def _fact(group: str, type: str, name: str, line: int, **extra) -> dict:
    return {"group": group, "type": type, "name": name, "line": line} | {k: v for k, v in extra.items() if v}


def _pypi(name: str) -> str:
    return "pypi:" + re.sub(r"[-_.]+", "-", name).lower()


def _requirement(spec: str, line: int, dev: bool = False) -> dict | None:
    m = REQ.match(spec.strip())
    return _fact("uses", "package", _pypi(m[1]), line, version=m[2].strip(), dev=dev) if m else None


def package_json(text: str) -> list:
    d, out = json.loads(text), []
    if isinstance(d.get("name"), str):
        out.append(_fact("offers", "package", "npm:" + d["name"], _line(text, '"name"')))
    for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        for name, spec in (d.get(key) or {}).items():
            out.append(_fact("uses", "package", "npm:" + name, _line(text, f'"{name}"'), version=str(spec),
                             dev=key == "devDependencies"))
    return out


def pyproject(text: str) -> list:
    d = tomllib.loads(text)
    project, poetry = d.get("project", {}), d.get("tool", {}).get("poetry", {})
    out = []
    if name := project.get("name") or poetry.get("name"):
        out.append(_fact("offers", "package", _pypi(name), _line(text, "name")))
    groups = [(project.get("dependencies", []), False)]
    groups += [(g, True) for g in project.get("optional-dependencies", {}).values()]
    groups += [(g, True) for g in d.get("dependency-groups", {}).values()]
    for specs, dev in groups:
        out += [_requirement(s, _line(text, REQ.match(s)[1]), dev) for s in specs if isinstance(s, str) and REQ.match(s)]
    tables = [(poetry.get("dependencies", {}), False)]
    tables += [(g.get("dependencies", {}), True) for g in poetry.get("group", {}).values()]
    for table, dev in tables:
        for name, v in table.items():
            if name != "python":
                version = v if isinstance(v, str) else v.get("version", "") if isinstance(v, dict) else ""
                out.append(_fact("uses", "package", _pypi(name), _line(text, name), version=version, dev=dev))
    return out


def requirements(text: str) -> list:
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if s and not s.startswith(("#", "-")) and "://" not in s:
            out.append(_requirement(s, i))
    return out


def go_mod(text: str) -> list:
    out, block = [], False
    for i, line in enumerate(text.splitlines(), 1):
        s = line.split("//")[0].strip()
        if s.startswith("module "):
            out.append(_fact("offers", "package", "go:" + s.split()[1], i))
        elif s.startswith("require ("):
            block = True
        elif s == ")":
            block = False
        elif block or s.startswith("require "):
            parts = s.removeprefix("require ").split()
            if len(parts) >= 2:
                out.append(_fact("uses", "package", "go:" + parts[0], i, version=parts[1], dev="// indirect" in line))
    return out


def dockerfile(text: str) -> list:
    out, stages = [], set()
    for i, line in enumerate(text.splitlines(), 1):
        if m := re.match(r"\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", line, re.I):
            image = m[1]
            if image.lower() not in stages and image != "scratch" and "$" not in image:
                ref, _, digest = image.partition("@")
                name, sep, tag = ref.rpartition(":")
                if not sep or "/" in tag:  # the colon belonged to a registry port, not a tag
                    name, tag = ref, ""
                out.append(_fact("uses", "image", name, i, version=digest or tag or "latest"))
            if m[2]:
                stages.add(m[2].lower())
        elif m := re.match(r"\s*EXPOSE\s+(.+)", line, re.I):
            out += [_fact("offers", "port", port, i) for port in m[1].split() if "$" not in port]
    return out


def workflow(text: str) -> list:
    # ponytail: line patterns, not a YAML parser; enough for `uses:` and `secrets.X`
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        if m := re.match(r"\s*-?\s*uses:\s*['\"]?([^\s'\"#]+)", line):
            name, _, ref = m[1].partition("@")
            out.append(_fact("uses", "action", name, i, version=ref))
        out += [_fact("uses", "secret", s, i) for s in re.findall(r"\bsecrets\.([A-Za-z_][A-Za-z0-9_]*)", line)]
    return out


def env_file(text: str) -> list:
    """Variable names only. Values may be secrets and are never kept."""
    return [_fact("uses", "env", m[1], i) for i, line in enumerate(text.splitlines(), 1)
            if (m := re.match(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", line))]


TF_BLOCK = re.compile(r'(resource|data|module)\s+"([^"]+)"(?:\s+"([^"]+)")?\s*\{')
TF_REF = re.compile(r"(?<![\w.])(module\.[\w-]+|(?:data\.)?[a-z][a-z0-9]*_[a-z0-9_]+\.[A-Za-z_][\w-]*)")
TF_PATH = re.compile(r'"((?:\$\{path\.module\}/|\.{1,2}/)[^"$]*)"')
TF_STRING = re.compile(r'"(?:\\.|[^"\\])*"')


def terraform(text: str, rel: str = "") -> list:
    """What a Terraform file declares, read as text: each resource, what it refers to, the local folders and files it
    names, and whether it lets the internet in. Nothing is run and no provider or module is fetched."""
    out, here, stack, heredoc, rule_at = [], None, [], None, None
    base = posixpath.dirname(rel)
    for i, raw in enumerate(text.splitlines(), 1):
        if heredoc:  # a script or document inside the file: its braces are not Terraform's
            heredoc = None if raw.strip() == heredoc else heredoc
            continue
        line = re.sub(r"\s(#|//).*$|^\s*(#|//).*$", "", raw)
        if not stack and (m := TF_BLOCK.match(line.strip())):
            here = ".".join(x for x in ((m[1] if m[1] != "resource" else None), m[2], m[3]) if x)
            out.append(_fact("offers", "resource", here, i))
            rule_at = None
        if here:
            for ref in TF_REF.findall(line):
                if ref != here:
                    out.append(_fact("links", "resource", f"{here}>{ref}", i, by=here, to=ref))
            for path in TF_PATH.findall(line):
                to = posixpath.normpath(posixpath.join(base, path.replace("${path.module}/", "./")))
                if not to.startswith(".."):
                    out.append(_fact("links", "path", f"{here}>{to}", i, by=here, to=to))
            open_rule = "ingress" in stack or "_ingress_rule" in here or (re.search(r'\btype\s*=\s*"ingress"', line) and (rule_at := i))
            if re.search(r'"(0\.0\.0\.0/0|::/0)"', line) and (open_rule or rule_at):
                out.append(_fact("offers", "exposure", here, i, how="lets in traffic from anywhere"))
            if re.search(r"\b(associate_public_ip_address|publicly_accessible)\s*=\s*true", line):
                out.append(_fact("offers", "exposure", here, i, how="has a public address"))
        bare = TF_STRING.sub('""', line)
        for brace in re.findall(r"[{}]", bare):
            if brace == "{":
                stack.append((re.match(r"\s*(\w+)\s*\{", bare) or [None, ""])[1] if len(stack) == 1 else "")
            elif stack:
                stack.pop()
        if not stack:
            here = None
        if m := re.search(r"<<[-~]?\s*\"?(\w+)\"?\s*$", line):
            heredoc = m[1]
    return out


def read(rel: str, name: str, text: str) -> list[dict]:
    """Facts for one file; an unreadable or malformed file gives none."""
    if name == "package.json":
        reader = package_json
    elif name == "pyproject.toml":
        reader = pyproject
    elif re.fullmatch(r"requirements.*\.txt", name):
        reader = requirements
    elif name == "go.mod":
        reader = go_mod
    elif name.startswith("Dockerfile"):
        reader = dockerfile
    elif "/.github/workflows/" in "/" + rel and name.endswith((".yml", ".yaml")):
        reader = workflow
    elif name.startswith(".env") or name.endswith(".env"):
        reader = env_file
    elif name.endswith(".tf"):
        reader = lambda text: terraform(text, rel)
    else:
        return []
    try:
        facts = [f for f in reader(text) if f]
    except (ValueError, TypeError, AttributeError):
        return []
    first = {}
    for f in facts:  # the same thing named twice in a file: keep where it first appears
        first.setdefault((f["group"], f["type"], f["name"]), f)
    return list(first.values())
