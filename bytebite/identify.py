"""The bytebite identification engine.

Reads the leading bytes of a file (or an in-memory buffer), matches them
against the :mod:`bytebite.signatures` registry, and returns the best guess
with a confidence score and the exact matched byte range.

Confidence is derived from independent evidence: the strength of the matching
magic bytes and any trailer or minimum-size checks declared by the signature.
Scores stay conservative so a short or structurally implausible match does not
claim the same certainty as a complete, corroborated file.
"""

from __future__ import annotations

import os
import shutil
import stat
import tempfile
from dataclasses import dataclass
from typing import BinaryIO, List, Optional, Tuple

from .registry import effective_signatures
from .signatures import Signature

# How many bytes of the file we sniff. The longest seed magic is 8 bytes; we
# read generously so later milestones (offsets deeper into the header, field
# annotation) have data to work with without another disk read.
HEAD_SIZE = 4096


@dataclass(frozen=True)
class IdentificationContext:
    """The leading bytes, trailing bytes, and exact size of a source."""

    head: bytes
    file_size: int
    tail: bytes


def read_context(stream: BinaryIO, size: int = HEAD_SIZE) -> IdentificationContext:
    """Read an input's head and tail without holding large files in memory."""
    try:
        is_regular_file = stat.S_ISREG(os.fstat(stream.fileno()).st_mode)
    except (AttributeError, OSError, ValueError):
        is_regular_file = False

    if is_regular_file and stream.seekable():
        position = stream.tell()
        stream.seek(0, 2)
        file_size = stream.tell()
        stream.seek(0)
        head = stream.read(size)
        stream.seek(max(0, file_size - size))
        tail = stream.read(size)
        stream.seek(position)
        return IdentificationContext(head, file_size, tail)

    with tempfile.SpooledTemporaryFile(max_size=1024 * 1024) as spool:
        shutil.copyfileobj(stream, spool)
        file_size = spool.tell()
        spool.seek(0)
        head = spool.read(size)
        spool.seek(max(0, file_size - size))
        tail = spool.read(size)
    return IdentificationContext(head, file_size, tail)


@dataclass(frozen=True)
class Evidence:
    """One independent signal used to score a signature match."""

    signal: str
    matched: bool


@dataclass(frozen=True)
class Match:
    """A scored signature match against some data."""

    signature: Signature
    confidence: float  # 0.0 – 1.0
    matched_bytes: bytes = b""  # the actual bytes from the input at the range
    signals: Tuple[Evidence, ...] = ()

    @property
    def name(self) -> str:
        return self.signature.name

    @property
    def category(self) -> str:
        return self.signature.category

    @property
    def description(self) -> str:
        return self.signature.description

    @property
    def offset(self) -> int:
        return self.signature.offset

    @property
    def end(self) -> int:
        return self.signature.end


def read_head(path: str, size: int = HEAD_SIZE) -> bytes:
    """Read up to ``size`` leading bytes from ``path``.

    Kept tiny and separate so identification can be exercised against either a
    file path (:func:`identify_path`) or raw bytes (:func:`identify`).
    """
    with open(path, "rb") as fh:
        return fh.read(size)


def _magic_confidence(sig: Signature) -> float:
    """Score a signature by the strength of its evidence.

    Heuristic: more magic bytes ⇒ more confidence, saturating toward ~0.99.
    A masked byte counts as weaker evidence (half) since it only constrains
    some bits. Two solid bytes (PE's ``MZ``) land around 0.6; an 8-byte PNG
    run lands at the ceiling.
    """
    strength = 0.0
    for i in range(len(sig.magic)):
        if sig.mask is None or sig.mask[i] == 0xFF:
            strength += 1.0
        elif sig.mask[i] == 0x00:
            strength += 0.0  # pure wildcard byte: no evidence
        else:
            strength += 0.5  # partial mask
    # Map effective byte-count of evidence onto a confidence in (0, 0.99].
    # 1 byte → ~0.40, 2 → ~0.60, 4 → ~0.85, 8+ → ~0.99.
    score = 1.0 - 0.5 ** (strength / 2.0)
    return round(min(score, 0.99), 2)


def _score(
    sig: Signature, file_size: int, tail: bytes
) -> Tuple[float, Tuple[Evidence, ...]]:
    signals = [Evidence("magic", True)]
    score = _magic_confidence(sig)

    if sig.trailer is not None:
        start = len(tail) - sig.trailer_offset - len(sig.trailer)
        trailer_matches = start >= 0 and tail[start : start + len(sig.trailer)] == sig.trailer
        signals.append(Evidence("trailer", trailer_matches))
        score = min(0.99, score + 0.06) if trailer_matches else min(score, 0.45)

    if sig.min_size is not None:
        size_matches = file_size >= sig.min_size
        signals.append(Evidence("size", size_matches))
        score = min(0.99, score + 0.03) if size_matches else min(score, 0.30)

    return round(score, 2), tuple(signals)


def identify(
    head: bytes,
    *,
    file_size: Optional[int] = None,
    trailer_data: Optional[bytes] = None,
) -> List[Match]:
    """Match ``head`` against every signature, best (highest confidence) first.

    Returns an empty list when nothing matches. Ties are broken by the length
    of the matched range (longer wins) and then by registry order, so results
    are stable.
    """
    if file_size is None:
        file_size = len(head)
    if trailer_data is None:
        trailer_data = head

    matches: List[Match] = []
    for sig in effective_signatures():
        if sig.matches(head):
            actual = head[sig.offset : sig.end]
            confidence, signals = _score(sig, file_size, trailer_data)
            matches.append(
                Match(
                    signature=sig,
                    confidence=confidence,
                    matched_bytes=actual,
                    signals=signals,
                )
            )

    matches.sort(
        key=lambda m: (m.confidence, len(m.matched_bytes)),
        reverse=True,
    )
    return matches


def best_match(
    head: bytes,
    *,
    file_size: Optional[int] = None,
    trailer_data: Optional[bytes] = None,
) -> Optional[Match]:
    """Return the single strongest match for ``head``, or ``None`` if unknown."""
    matches = identify(head, file_size=file_size, trailer_data=trailer_data)
    return matches[0] if matches else None


def identify_path(path: str, size: int = HEAD_SIZE) -> List[Match]:
    """Convenience: read ``path``'s head and identify it."""
    with open(path, "rb") as stream:
        context = read_context(stream, size)
    return identify(
        context.head,
        file_size=context.file_size,
        trailer_data=context.tail,
    )
