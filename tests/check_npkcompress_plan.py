#!/usr/bin/env python3
"""AT-CMP-02. Compare the frozen ports (§3.2) with the work packages (§5.2)."""

import argparse
from pathlib import Path, PurePosixPath
import re
import sys

BLUEPRINT = Path(__file__).resolve().parents[1] / "research/NPKCOMPRESS-MASTER-BLUEPRINT.md"


def rows(text, prefix, numbers):
    """Read only the leading columns. Later Markdown cells can contain pipes."""
    missing = {f"{prefix}{number:02}" for number in numbers}
    for line in text.splitlines():
        if not re.match(rf"^\s*\|\s*`{prefix}", line):
            continue
        cells = [cell.strip() for cell in line.split("|", 6)[1:]]
        key = cells[0].strip("`")
        if key not in missing:
            raise ValueError(f"duplicate or unexpected {key}")
        if len(cells) != 6:
            raise ValueError(f"{key} has a malformed table row")
        missing.remove(key)
        yield key, cells
    if missing:
        raise ValueError(f"missing rows: {', '.join(sorted(missing))}")


def check(text):
    owners = {}
    for port, cells in rows(text, "PORT-CMP-", range(1, 12)):
        # The first WP owns the port. Notes can name earlier partial releases.
        owner = re.match(r"`(WP-\d{2})`", cells[2])
        if not owner:
            raise ValueError(f"{port} has no owner")
        owners[port] = owner[1]

    providers = {}
    writers = {}
    tracks = set()
    for wp, cells in rows(text, "WP-", range(26)):
        ports = re.fullmatch(r"`.+ -> (NONE|PORT-CMP-\d{2})`", cells[4])
        if not ports:
            raise ValueError(f"{wp} has a malformed Consumes -> Provides column")
        port = ports[1]
        if port != "NONE":
            if port in providers:
                raise ValueError(f"{port} provided by both {providers[port]} and {wp}")
            providers[port] = wp

        # Stages 0 and 4 are sequential. Within a track, the same writer may
        # own both parts of a file, including the deferred encoders.
        if cells[1] in ("`Stage 0`", "`Stage 4`"):
            continue
        stage = re.fullmatch(r"`Stage [1-3] / Track ([A-E])`(?: \(deferred\))?", cells[1])
        if not stage:
            raise ValueError(f"{wp} has an invalid stage or track: {cells[1]}")
        track = stage[1]
        tracks.add(track)
        paths = cells[3].partition(" (")[0]  # Exclude part numbers and WP references.
        if not re.fullmatch(r"`[^`]+`(?:,\s*`[^`]+`)*", paths):
            raise ValueError(f"{wp} has malformed owned paths: {cells[3]}")
        for name in re.findall(r"`([^`]+)`", paths):
            path = PurePosixPath(name)
            if path.is_absolute() or ".." in path.parts or not path.parts:
                raise ValueError(f"{wp} has an invalid owned path: {name}")
            for other, (other_track, other_wp) in writers.items():
                if track != other_track and (path.is_relative_to(other) or other.is_relative_to(path)):
                    raise ValueError(f"{wp} (track {track}) owns {path}, overlapping "
                                     f"{other_wp} (track {other_track}) at {other}")
            writers[path] = track, wp

    if tracks != set("ABCDE"):
        raise ValueError(f"missing tracks: {', '.join(sorted(set('ABCDE') - tracks))}")
    for port in sorted(owners.keys() | providers.keys()):
        if owners.get(port) != providers.get(port):
            raise ValueError(f"{port} owner {owners.get(port)} differs from provider {providers.get(port)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("blueprint", type=Path, nargs="?", default=BLUEPRINT)
    args = parser.parse_args()
    try:
        check(args.blueprint.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        sys.exit(f"AT-CMP-02 FAIL: {error}")
    print("AT-CMP-02 PASS: 26 work packages, 11 matching port owners, 0 file collisions across tracks A–E")
