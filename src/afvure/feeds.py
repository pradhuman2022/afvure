"""How likely a CVE is to be used in an attack. Two public feeds, each downloaded whole once a day, so nobody
learns which CVEs you have:
  EPSS (FIRST): the chance, 0 to 1, that a CVE is exploited in the next 30 days.
  KEV (CISA):   CVEs that are already being exploited.
Neither feed is signed; they arrive over HTTPS and are read as data only.
"""
import csv
import gzip
import io
import json
import time
import urllib.request
from pathlib import Path

from . import db_path

EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MAX_AGE = 24 * 3600


def _cached(name: str, url: str) -> bytes:
    """Today's copy of a feed; when the download fails, yesterday's is better than none."""
    file = Path(db_path()).parent / "feeds" / name
    if not file.is_file() or time.time() - file.stat().st_mtime > MAX_AGE:
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "afvure"}), timeout=30) as r:
                data = r.read(50_000_000)
            file.parent.mkdir(parents=True, exist_ok=True)
            tmp = file.with_suffix(".part")
            tmp.write_bytes(data)
            tmp.replace(file)
        except OSError:
            if not file.is_file():
                raise
    return file.read_bytes()


def load() -> tuple[dict[str, float], set[str]]:
    rows = csv.reader(io.TextIOWrapper(gzip.open(io.BytesIO(_cached("epss.csv.gz", EPSS_URL))), encoding="utf-8"))
    epss = {r[0]: float(r[1]) for r in rows if len(r) > 1 and r[0].startswith("CVE-")}  # skips the comment and header lines
    kev = {v["cveID"] for v in json.loads(_cached("kev.json", KEV_URL))["vulnerabilities"]}
    return epss, kev
