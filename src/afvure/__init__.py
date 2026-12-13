import os
from pathlib import Path


def moved(home: Path) -> None:
    """The app was called chains: its folder ~/.chains and chains.db move to the new names once, and the old folder becomes a link to the new
    one, so paths saved before the rename (repos inside it, the benchmark snapshots) still open."""
    old, new = home / ".chains", home / ".afvure"
    if old.is_dir() and not old.is_symlink() and not new.exists():
        old.rename(new)
        old.symlink_to(new)
    if (new / "chains.db").is_file() and not (new / "afvure.db").exists():
        for end in ("-wal", "-shm", ""):  # SQLite keeps unsaved pages in files beside the database: they move with it
            if (new / f"chains.db{end}").is_file():
                (new / f"chains.db{end}").rename(new / f"afvure.db{end}")


def db_path() -> str:
    """Where this machine keeps its data."""
    if "AFVURE_DB" not in os.environ:
        moved(Path.home())
    db = Path(os.environ.get("AFVURE_DB", "~/.afvure/afvure.db")).expanduser()
    db.parent.mkdir(parents=True, exist_ok=True)
    return str(db)
