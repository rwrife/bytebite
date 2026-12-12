"""Poll a directory and identify newly completed files."""

from __future__ import annotations

import math
import os
import sys
import time
from typing import Dict, Optional, Tuple

from .identify import Match, identify_path
from .render import result_dict, to_json

EXIT_OK = 0
EXIT_ERROR = 2

_FileState = Tuple[int, int]


def _file_state(path: str) -> _FileState:
    info = os.stat(path, follow_symlinks=False)
    return info.st_size, info.st_mtime_ns


def _snapshot(directory: str) -> Dict[str, _FileState]:
    files: Dict[str, _FileState] = {}
    with os.scandir(directory) as entries:
        for entry in entries:
            try:
                if entry.is_file(follow_symlinks=False):
                    info = entry.stat(follow_symlinks=False)
                    files[entry.path] = (info.st_size, info.st_mtime_ns)
            except FileNotFoundError:
                continue
            except OSError as exc:
                print(
                    f"bytebite watch: {entry.path}: {exc.strerror or exc}",
                    file=sys.stderr,
                )
    return files


def _identify_stable_file(
    path: str, expected: _FileState
) -> Tuple[bool, Optional[Match]]:
    try:
        if _file_state(path) != expected:
            return False, None
        matches = identify_path(path)
        if _file_state(path) != expected:
            return False, None
        return True, matches[0] if matches else None
    except FileNotFoundError:
        return False, None
    except OSError as exc:
        print(f"bytebite watch: {path}: {exc.strerror or exc}", file=sys.stderr)
        return False, None


def _announce(path: str, match: Optional[Match], *, json_out: bool) -> None:
    if json_out:
        print(to_json(result_dict(match, source=path)), flush=True)
    elif match is None:
        print(f"{path}: unidentified", flush=True)
    else:
        print(
            f"{path}: {match.name} (category: {match.category}, "
            f"confidence: {round(match.confidence * 100)}%)",
            flush=True,
        )


def watch_directory(directory: str, interval: float = 1.0, *, json_out: bool = False) -> int:
    """Announce files first seen after startup once their size stabilizes."""
    if not math.isfinite(interval) or interval <= 0:
        print("bytebite watch: --interval must be a positive finite number", file=sys.stderr)
        return EXIT_ERROR
    if not os.path.isdir(directory):
        print(f"bytebite watch: {directory}: not a directory", file=sys.stderr)
        return EXIT_ERROR

    try:
        observed = _snapshot(directory)
    except OSError as exc:
        print(f"bytebite watch: {directory}: {exc.strerror or exc}", file=sys.stderr)
        return EXIT_ERROR
    announced = set(observed)

    if not json_out:
        print(
            f"watching {directory} every {interval:g}s (polling; Ctrl-C to stop)",
            flush=True,
        )

    try:
        while True:
            time.sleep(interval)
            try:
                current = _snapshot(directory)
            except OSError as exc:
                print(
                    f"bytebite watch: {directory}: {exc.strerror or exc}",
                    file=sys.stderr,
                )
                return EXIT_ERROR

            for path in observed.keys() - current.keys():
                announced.discard(path)

            for path, state in current.items():
                previous = observed.get(path)
                if previous is None or previous != state:
                    observed[path] = state
                    continue
                if path in announced or state[0] == 0:
                    continue
                stable, match = _identify_stable_file(path, state)
                if stable:
                    _announce(path, match, json_out=json_out)
                    announced.add(path)

            observed = current
    except KeyboardInterrupt:
        return EXIT_OK
