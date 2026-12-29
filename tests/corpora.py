#!/usr/bin/env python3
"""The files from elsewhere that the tests read. tests/corpora.lock has the SHA-256, the URL and the place of each,
below ~/.cache/npkcompress/corpora. Run this script to download what is missing. No test uses the network.

`URL#member` is a member of an archive. A place that ends in `/` is a folder that a test driver
makes from a checkout of the repository at the URL, and its SHA-256 covers all files in it."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import os
from pathlib import Path
import sys
import tarfile
import urllib.request
import zipfile

LOCK = Path(__file__).resolve().with_name("corpora.lock")
CORPORA = Path.home() / ".cache/npkcompress/corpora"
MAKERS = {"brotli/upstream/": "wp16_brotli_dec.py", "zstd/": "wp20_zstd_seq.py"}


def lock() -> dict[str, tuple[str, str]]:
    """place -> SHA-256, URL"""
    rows = [line.split() for line in LOCK.read_text().splitlines() if line and line[0] != "#"]
    places = {place: (digest, url) for digest, url, place in rows}
    assert len(places) == len(rows), "corpora.lock names a place twice"
    return places


def folder_hash(folder: Path) -> str:
    total = hashlib.sha256()
    for path in sorted(p for p in folder.rglob("*") if p.is_file()):
        data = path.read_bytes()
        total.update(f"{path.relative_to(folder)} {len(data)}\n".encode() + data)
    return total.hexdigest()


def missing(*kinds: str) -> list[str]:
    """The places that are not in the cache as the lock has them. `kinds` are the first parts of the places to look at."""
    def bad(place: str) -> bool:
        path, digest = CORPORA / place, places[place][0]
        if place.endswith("/"):
            return not path.is_dir() or folder_hash(path) != digest
        return not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest

    places = lock()
    chosen = [place for place in places if not kinds or place.split("/")[0] in kinds]
    assert chosen, f"corpora.lock has nothing for {kinds}"
    with ThreadPoolExecutor(6) as jobs:
        return [place for place, wrong in zip(chosen, jobs.map(bad, chosen)) if wrong]


def fetch(places: list[str]) -> None:
    rows, sources = lock(), {}
    for place in places:
        url, _, member = rows[place][1].partition("#")
        sources.setdefault(url, []).append((member, place))

    def one(url: str) -> None:
        with urllib.request.urlopen(url, timeout=120) as answer:
            data = answer.read()
        for member, place in sources[url]:
            if not member:
                found = data
            elif zipfile.is_zipfile(io.BytesIO(data)):
                found = zipfile.ZipFile(io.BytesIO(data)).read(member)
            else:
                found = tarfile.open(fileobj=io.BytesIO(data)).extractfile(member).read()
            assert hashlib.sha256(found).hexdigest() == rows[place][0], f"{url} {member}: other bytes than corpora.lock names"
            path = CORPORA / place
            path.parent.mkdir(parents=True, exist_ok=True)
            part = path.with_name(path.name + ".part")
            part.write_bytes(found)
            os.replace(part, path)

    with ThreadPoolExecutor(6) as jobs:
        list(jobs.map(one, sources))


def main() -> None:
    gone = missing()
    made = [place for place in gone if place in MAKERS]
    fetch([place for place in gone if place not in made])
    print(f"{len(gone) - len(made)} files fetched, {len(lock()) - len(gone)} places were there already")
    for place in made:
        print(f"{place} is missing: run tests/{MAKERS[place]} --make-corpus with a checkout of {lock()[place][1]}")
    sys.exit(bool(made))


if __name__ == "__main__":
    main()
