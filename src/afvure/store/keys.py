"""Keys and IDs for the single-table store.

IDs are computed from what a thing is, so they are the same on every machine.
"""
import hashlib


def make_id(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:20]


def project_pk(project: str) -> str:
    return f"PROJECT#{project}"


def repo_pk(repo: str) -> str:
    return f"REPO#{repo}"


def repo_sk(repo: str) -> str:
    return f"REPO#{repo}"


def node_sk(path: str) -> str:
    """path is relative to the repo root, '/'-separated; '' is the root."""
    return f"NODE#{path}"


def under(path: str) -> str:
    """sk prefix matching every node below a folder (not the folder itself)."""
    return f"NODE#{path}/" if path else "NODE#"


META = "META"
SETTINGS = "SETTINGS"


def device_pk(device: str) -> str:
    return f"DEVICE#{device}"
