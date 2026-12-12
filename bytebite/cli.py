"""Command-line entry point for bytebite.

M2 wires up the core identification path: ``bytebite <file>`` reads the file's
head, matches it against the signature registry, and prints the format name,
category, confidence and the matched magic-byte range. Unknown files print a
clear message and exit non-zero.

M3 adds the ``peek`` subcommand: ``bytebite peek <file>`` renders an annotated
hex view of the header with the recognised magic-byte range highlighted and
labelled (``--bytes N`` controls how much is shown). ``--json`` output lands in
M5; the plumbing here is kept deliberately small so it slots in cleanly.

M4 adds stdin support: ``bytebite -`` (and ``bytebite peek -``) read the blob
from standard input so bytebite composes in pipelines (``cat x | bytebite -``).

M5 makes bytebite a good pipeline citizen: ``--json`` emits one stable,
newline-terminated JSON line (schema versioned, see README) for both ``identify``
and ``peek``; ``--quiet`` prints just the format name (or nothing on an unknown)
for ``name=$(bytebite f -q)`` style use. Colour is never emitted in either mode.

The ``explain`` subcommand (issue #7) is the pocket-reference path: ``bytebite
explain <format>`` prints a *known format's* magic bytes and documented header
layout without needing a file. It reuses the signature registry and the M6
field layouts; ``--json`` emits the same reference as one stable line.

Exit codes (stabilised in M5):
    0  file identified
    1  file read but not identified
    2  usage / I/O error

``peek`` is a *viewer*: a successful render exits 0 even for an unknown blob,
while ``--quiet``/``--json`` on ``peek`` still surface identification via the
payload. Use bare ``bytebite <file>`` when you want the exit code to gate on
identification.
"""

from __future__ import annotations

import argparse
import sys
from typing import Optional, Sequence, Tuple

from . import __version__
from .completions import SHELLS, completion_script
from .container import ContainerKind, detect_container
from .diff import diff_result_dict, diff_sides, render_diff
from .entropy import (
    DEFAULT_BLOCK,
    entropy_result_dict,
    render_entropy,
    scan_entropy,
)
from .explain import explain as explain_format
from .explain import explain_dict, render_explain
from .find import (
    PredicateError,
    find_matches,
    find_result_dict,
    parse_predicate,
)
from .header import header_result_dict, render_header
from .identify import (
    IdentificationContext,
    identify,
    read_context,
)
from .peek import DEFAULT_BYTES, peek_result_dict, render_peek
from .render import (
    SCHEMA_VERSION,
    quiet_line,
    render_identification,
    result_dict,
    to_json,
)
from .registry import custom_report, effective_signatures as all_signatures
from .watch import watch_directory

PROG = "bytebite"
DESCRIPTION = "A pocket detective for mystery files: identify a binary and peek at its header."
EPILOG = "See PLAN.md for the roadmap. Use --json for scriptable output; exit 0=identified, 1=unknown, 2=error."

EXIT_OK = 0
EXIT_UNIDENTIFIED = 1
EXIT_ERROR = 2

STDIN_DISPLAY = "<stdin>"
STDIN_ARG = "-"
# Internal placeholder so argparse doesn't treat a lone ``-`` as an optional.
_STDIN_TOKEN = "\x00bytebite-stdin\x00"


def _is_stdin(path: str) -> bool:
    """Return ``True`` when ``path`` is the stdin sentinel (``-``)."""
    return path == STDIN_ARG


def _display_name(path: str) -> str:
    """Human label for a source path (``-`` becomes ``<stdin>``)."""
    return STDIN_DISPLAY if _is_stdin(path) else path


def _add_output_flags(parser: argparse.ArgumentParser) -> None:
    """Add the shared ``--json`` / ``--quiet`` scripting flags to ``parser``.

    Kept in one place so ``identify`` and ``peek`` expose an identical contract.
    ``--json`` and ``--quiet`` are mutually exclusive (JSON is already the
    machine format; asking for both is a usage error).
    """
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--json",
        action="store_true",
        help="emit one machine-readable JSON line (schema in README)",
    )
    group.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="machine-only: print just the format name (nothing if unknown)",
    )


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level argument parser.

    ``bytebite <file>`` identifies a file (the default action). ``bytebite peek
    <file>`` renders the annotated hex view. Subcommands are added via a
    subparser, but the bare ``<file>`` form is preserved for the common case by
    routing in :func:`main` before argparse sees a subcommand name.
    """
    parser = argparse.ArgumentParser(
        prog=PROG,
        description=DESCRIPTION,
        epilog=EPILOG,
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--list-formats",
        action="store_true",
        help="list every known format (and which have field-level header detail) and exit",
    )
    parser.add_argument(
        "file",
        nargs="?",
        help="path to the file to identify, or '-' for stdin (omit to show help)",
    )
    _add_output_flags(parser)
    return parser


def build_explain_parser() -> argparse.ArgumentParser:
    """Parser for the ``explain`` subcommand (the file-less reference)."""
    parser = argparse.ArgumentParser(
        prog=f"{PROG} explain",
        description="Print a known format's magic bytes and documented header layout (no file needed).",
    )
    parser.add_argument(
        "format",
        help="format to explain, e.g. 'png', 'elf', 'zip', 'wav' (also accepts '.png' or the full name)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit the reference as one machine-readable JSON line (schema in README)",
    )
    return parser


def build_completions_parser() -> argparse.ArgumentParser:
    """Parser for the static shell-completion generator."""
    parser = argparse.ArgumentParser(
        prog=f"{PROG} completions",
        description="Print a shell completion script to stdout.",
    )
    parser.add_argument("shell", choices=SHELLS, help="shell to generate for")
    return parser


def build_watch_parser() -> argparse.ArgumentParser:
    """Parser for the directory watcher."""
    parser = argparse.ArgumentParser(
        prog=f"{PROG} watch",
        description="Poll a directory and identify newly completed files.",
    )
    parser.add_argument("directory", help="directory to monitor")
    parser.add_argument(
        "--interval",
        type=float,
        default=1.0,
        metavar="SECONDS",
        help="polling interval in seconds (default: 1.0)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit one machine-readable JSON line per detected file",
    )
    return parser


def build_find_parser() -> argparse.ArgumentParser:
    """Parser for the ``find`` subcommand (fuzzy structured header search)."""
    parser = argparse.ArgumentParser(
        prog=f"{PROG} find",
        description=(
            "Search files for header fields matching a value, e.g. "
            "`bytebite find --field width=1920 *.bin`."
        ),
    )
    parser.add_argument(
        "--field",
        action="append",
        dest="fields",
        default=[],
        metavar="NAME=VALUE",
        help=(
            "field predicate; repeatable (all must match). Operators: "
            "= (exact, matches raw value or enum label), >=, <=, >, < (numeric)"
        ),
    )
    parser.add_argument(
        "files",
        nargs="+",
        metavar="FILE",
        help="one or more files to search (shell globs expand to these)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit matches as one machine-readable JSON line (schema in README)",
    )
    return parser


def build_doctor_parser() -> argparse.ArgumentParser:
    """Parser for the ``doctor`` subcommand (environment/registry self-check)."""
    parser = argparse.ArgumentParser(
        prog=f"{PROG} doctor",
        description=(
            "Report the signature registry and custom-signature loading: "
            "how many built-in vs custom signatures, the config dir, and any "
            "drop-in files that failed to load."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit the report as one machine-readable JSON line (schema in README)",
    )
    return parser


def build_header_parser() -> argparse.ArgumentParser:
    """Parser for the ``header`` subcommand (parsed-header, no hex art)."""
    parser = argparse.ArgumentParser(
        prog=f"{PROG} header",
        description=(
            "Print only the parsed header of a file as clean, machine-readable "
            "output (no hex art, no prose). JSON is ideal for tooling."
        ),
    )
    parser.add_argument(
        "file",
        help="path to the file to parse, or '-' for stdin",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--json",
        action="store_true",
        help="emit the parsed header as one machine-readable JSON line (schema in README)",
    )
    group.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="machine-only: print just the identified format name (nothing if unknown)",
    )
    return parser


def build_diff_parser() -> argparse.ArgumentParser:
    """Parser for the ``diff`` subcommand (structural comparison of two files)."""
    parser = argparse.ArgumentParser(
        prog=f"{PROG} diff",
        description=(
            "Compare two files' identified structure side by side: same format? "
            "same magic offset? which decoded header fields agree or differ?"
        ),
    )
    parser.add_argument(
        "file_a",
        help="first file to compare, or '-' for stdin",
    )
    parser.add_argument(
        "file_b",
        help="second file to compare, or '-' for stdin",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit the comparison as one machine-readable JSON line (schema in README)",
    )
    return parser


def build_entropy_parser() -> argparse.ArgumentParser:
    """Parser for the ``entropy`` subcommand (per-region entropy strip)."""
    parser = argparse.ArgumentParser(
        prog=f"{PROG} entropy",
        description=(
            "Per-region Shannon-entropy strip: spot compressed/encrypted "
            "(high-entropy) regions vs text/padding (low-entropy) at a glance."
        ),
    )
    parser.add_argument(
        "file",
        help="path to the file to scan, or '-' for stdin",
    )
    parser.add_argument(
        "--block",
        type=int,
        default=DEFAULT_BLOCK,
        metavar="N",
        help=f"bytes per entropy block (default: {DEFAULT_BLOCK})",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit the scan as one machine-readable JSON line (schema in README)",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="print only the overall entropy and verdict",
    )
    return parser


def build_peek_parser() -> argparse.ArgumentParser:
    """Parser for the ``peek`` subcommand."""
    parser = argparse.ArgumentParser(
        prog=f"{PROG} peek",
        description="Annotated hex view of a file's header, magic bytes labelled.",
    )
    parser.add_argument(
        "file",
        help="path to the file to peek at, or '-' for stdin",
    )
    parser.add_argument(
        "-n",
        "--bytes",
        type=int,
        default=DEFAULT_BYTES,
        metavar="N",
        help=f"how many leading bytes to show (default: {DEFAULT_BYTES})",
    )
    _add_output_flags(parser)
    return parser


def _read_identification_context(
    path: str,
) -> Tuple[Optional[IdentificationContext], int]:
    """Read head, tail, and size for confidence scoring."""
    try:
        if _is_stdin(path):
            return read_context(sys.stdin.buffer), EXIT_OK
        with open(path, "rb") as stream:
            return read_context(stream), EXIT_OK
    except FileNotFoundError:
        print(f"{PROG}: {path}: no such file", file=sys.stderr)
    except IsADirectoryError:
        print(f"{PROG}: {path}: is a directory", file=sys.stderr)
    except OSError as exc:
        label = STDIN_DISPLAY if _is_stdin(path) else path
        print(f"{PROG}: {label}: {exc.strerror or exc}", file=sys.stderr)
    return None, EXIT_ERROR


def _read_all(path: str) -> Tuple[Optional[bytes], int]:
    """Read a source in full, returning ``(data, exit_code)``.

    Unlike :func:`_read_head`, this reads the whole blob (entropy needs every
    byte). ``path`` may be ``-`` for standard input. On failure ``data`` is
    ``None`` and a message has already been printed to stderr.
    """
    if _is_stdin(path):
        try:
            return sys.stdin.buffer.read(), EXIT_OK
        except OSError as exc:  # pragma: no cover - stdin read errors are rare
            print(f"{PROG}: <stdin>: {exc.strerror or exc}", file=sys.stderr)
            return None, EXIT_ERROR
    try:
        with open(path, "rb") as fh:
            return fh.read(), EXIT_OK
    except FileNotFoundError:
        print(f"{PROG}: {path}: no such file", file=sys.stderr)
    except IsADirectoryError:
        print(f"{PROG}: {path}: is a directory", file=sys.stderr)
    except OSError as exc:
        print(f"{PROG}: {path}: {exc.strerror or exc}", file=sys.stderr)
    return None, EXIT_ERROR


def _container_for(match, source: str):
    """Return a :class:`ContainerKind` when ``match`` is a ZIP worth peeking into.

    Container detection needs random access to the archive's central directory,
    so it only runs for real files (not stdin) whose best match is the ZIP local
    file header. Any other match — or an unreadable/plain archive — yields
    ``None`` and the identification is reported unchanged.
    """
    if match is None or _is_stdin(source):
        return None
    if match.name != "ZIP archive":
        return None
    return detect_container(source)


def _identify_file(path: str, *, json_out: bool = False, quiet: bool = False) -> int:
    """Identify ``path`` (or stdin when ``-``) and print. Returns exit code.

    ``json_out`` emits one JSON line (schema in README); ``quiet`` prints just
    the format name (empty on unknown). Both suppress the human block and any
    colour. The exit code is the contract either way: 0 identified, 1 unknown,
    2 read/usage error.
    """
    context, code = _read_identification_context(path)
    if context is None:
        return code

    matches = identify(
        context.head,
        file_size=context.file_size,
        trailer_data=context.tail,
    )
    best = matches[0] if matches else None
    source = _display_name(path)
    container = _container_for(best, path)

    if json_out:
        print(to_json(result_dict(best, source=source, container=container)))
    elif quiet:
        line = quiet_line(best)
        if line:
            print(line)
    else:
        alternatives = matches[1:3] if len(matches) > 1 else None
        print(
            render_identification(
                best, source=source, alternatives=alternatives, container=container
            )
        )
    return EXIT_OK if best is not None else EXIT_UNIDENTIFIED


def _peek_file(argv: Sequence[str]) -> int:
    """Handle ``bytebite peek <file> [--bytes N] [--json|--quiet]``.

    ``<file>`` may be ``-`` (stdin). ``peek`` is a viewer: a successful render
    exits 0 even for an unknown blob. ``--json`` emits the peek payload (dump
    metadata + identification + labelled spans); ``--quiet`` prints just the
    identified format name (nothing if unknown).
    """
    # A bare ``-`` (stdin) at the end of the peek args would be misread by
    # argparse as an unknown optional; swap in a sentinel we translate back.
    normalized = [_STDIN_TOKEN if a == STDIN_ARG else a for a in argv]
    args = build_peek_parser().parse_args(normalized)
    source = STDIN_ARG if args.file == _STDIN_TOKEN else args.file

    context, code = _read_identification_context(source)
    if context is None:
        return code

    head = context.head
    matches = identify(
        head,
        file_size=context.file_size,
        trailer_data=context.tail,
    )
    best = matches[0] if matches else None
    display = _display_name(source)
    container = _container_for(best, source)

    if args.json:
        print(
            to_json(
                peek_result_dict(
                    head, best, bytes_shown=args.bytes, source=display,
                    container=container,
                )
            )
        )
    elif args.quiet:
        line = quiet_line(best)
        if line:
            print(line)
    else:
        print(
            render_peek(
                head,
                best,
                bytes_shown=args.bytes,
                source=display,
            )
        )
    # peek is a viewer: rendering succeeded, so exit 0 even for unknown blobs.
    return EXIT_OK


def _header_file(argv: Sequence[str]) -> int:
    """Handle ``bytebite header <file> [--json|--quiet]``. Returns an exit code.

    Prints only the parsed header (no hex art, no prose). ``<file>`` may be ``-``
    (stdin). Unlike ``peek`` (a viewer), ``header`` gates its exit code on
    identification so it composes in pipelines: 0 identified, 1 unknown, 2 error.
    An identified format with no field layout still exits 0 with an empty
    ``fields`` list. ``--quiet`` prints just the format name (nothing if unknown).
    """
    normalized = [_STDIN_TOKEN if a == STDIN_ARG else a for a in argv]
    args = build_header_parser().parse_args(normalized)
    source = STDIN_ARG if args.file == _STDIN_TOKEN else args.file

    context, code = _read_identification_context(source)
    if context is None:
        return code

    head = context.head
    matches = identify(
        head,
        file_size=context.file_size,
        trailer_data=context.tail,
    )
    best = matches[0] if matches else None
    display = _display_name(source)

    if args.json:
        print(to_json(header_result_dict(head, best, source=display)))
    elif args.quiet:
        line = quiet_line(best)
        if line:
            print(line)
    else:
        print(render_header(head, best, source=display))
    return EXIT_OK if best is not None else EXIT_UNIDENTIFIED


def _entropy_file(argv: Sequence[str]) -> int:
    """Handle ``bytebite entropy <file> [--block N] [--json|--quiet]``.

    ``<file>`` may be ``-`` (stdin). Reads the whole blob, scans it in blocks
    and reports per-region entropy plus a heuristic verdict. Exit codes: 0 ok,
    2 error (bad block size or unreadable source).
    """
    # A bare ``-`` (stdin) would be misread by argparse as an optional; swap in
    # the sentinel as the other subcommands do.
    normalized = [_STDIN_TOKEN if a == STDIN_ARG else a for a in argv]
    args = build_entropy_parser().parse_args(normalized)

    if args.block < 1:
        print(f"{PROG}: entropy: --block must be >= 1", file=sys.stderr)
        return EXIT_ERROR

    path = STDIN_ARG if args.file == _STDIN_TOKEN else args.file
    data, code = _read_all(path)
    if data is None:
        return code

    source = STDIN_DISPLAY if _is_stdin(path) else path
    report = scan_entropy(data, block_size=args.block, source=source)

    if args.json:
        print(to_json(entropy_result_dict(report)))
    elif args.quiet:
        print(f"{report.overall:.2f} {report.verdict}")
    else:
        print(render_entropy(report))
    return EXIT_OK


def _diff_files(argv: Sequence[str]) -> int:
    """Handle ``bytebite diff <fileA> <fileB> [--json]``. Returns an exit code.

    Identifies both files and diffs their decoded header fields. Exit codes:
    0 = both identified, 1 = at least one unknown, 2 = read/usage error. At most
    one side may be stdin (``-``); reading stdin twice is a usage error.
    """
    normalized = [_STDIN_TOKEN if a == STDIN_ARG else a for a in argv]
    args = build_diff_parser().parse_args(normalized)
    source_a = STDIN_ARG if args.file_a == _STDIN_TOKEN else args.file_a
    source_b = STDIN_ARG if args.file_b == _STDIN_TOKEN else args.file_b

    if _is_stdin(source_a) and _is_stdin(source_b):
        print(
            f"{PROG}: diff: cannot read stdin ('-') for both files",
            file=sys.stderr,
        )
        return EXIT_ERROR

    context_a, code = _read_identification_context(source_a)
    if context_a is None:
        return code
    context_b, code = _read_identification_context(source_b)
    if context_b is None:
        return code

    a, b, field_diffs = diff_sides(
        _display_name(source_a),
        context_a.head,
        _display_name(source_b),
        context_b.head,
        file_size_a=context_a.file_size,
        tail_a=context_a.tail,
        file_size_b=context_b.file_size,
        tail_b=context_b.tail,
    )

    if args.json:
        print(to_json(diff_result_dict(a, b, field_diffs)))
    else:
        print(render_diff(a, b, field_diffs))
    return EXIT_OK if (a.identified and b.identified) else EXIT_UNIDENTIFIED


def _explain_format(argv: Sequence[str]) -> int:
    """Handle ``bytebite explain <format> [--json]``. Returns an exit code.

    Resolves the format token forgivingly (``png`` / ``.png`` / ``PNG image``)
    and prints its magic bytes + documented header layout. An ambiguous or
    unknown token exits :data:`EXIT_ERROR` with a helpful hint on stderr, so
    ``explain`` fails loudly (unlike ``peek``, which is a viewer). ``--json``
    emits the reference payload; there is no field data to hide, so no
    ``--quiet`` here.
    """
    args = build_explain_parser().parse_args(argv)
    info, candidates, status = explain_format(args.format)

    if info is None:
        if status == "ambiguous":
            hint = ", ".join(candidates)
            print(
                f"{PROG}: explain: {args.format!r} is ambiguous. "
                f"Did you mean: {hint}?",
                file=sys.stderr,
            )
        elif candidates:
            hint = ", ".join(candidates)
            print(
                f"{PROG}: explain: unknown format {args.format!r}. "
                f"Did you mean: {hint}?",
                file=sys.stderr,
            )
        else:
            print(
                f"{PROG}: explain: unknown format {args.format!r}. "
                f"Try `{PROG} --list-formats` to see what's known.",
                file=sys.stderr,
            )
        return EXIT_ERROR

    if args.json:
        print(to_json(explain_dict(info)))
    else:
        print(render_explain(info))
    return EXIT_OK


def _find_files(argv: Sequence[str]) -> int:
    """Handle ``bytebite find --field NAME=VALUE ... FILE ...``. Returns a code.

    Identifies each file and keeps those whose decoded header fields satisfy
    every ``--field`` predicate (see :mod:`bytebite.find`). A malformed
    predicate is a usage error (exit 2); an empty result is exit 1 (nothing
    matched, like an unidentified file); at least one match is exit 0. ``--json``
    emits the matches as one stable line.
    """
    args = build_find_parser().parse_args(argv)

    try:
        predicates = [parse_predicate(clause) for clause in args.fields]
    except PredicateError as exc:
        print(f"{PROG}: find: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if not predicates:
        print(
            f"{PROG}: find: need at least one --field NAME=VALUE predicate",
            file=sys.stderr,
        )
        return EXIT_ERROR

    matches = find_matches(args.files, predicates)

    if args.json:
        print(to_json(find_result_dict(matches, predicates)))
    else:
        for match in matches:
            print(match.summary())
        if not matches:
            query = " ".join(p.describe() for p in predicates)
            print(
                f"{PROG}: find: no files matched {query!r}",
                file=sys.stderr,
            )
    return EXIT_OK if matches else EXIT_UNIDENTIFIED


def _doctor(argv: Sequence[str]) -> int:
    """Handle ``bytebite doctor [--json]``. Returns an exit code.

    Reports the effective registry: how many built-in vs custom signatures are
    loaded, where custom signatures are read from, and any drop-in files that
    failed to parse (issue #10). Exit is :data:`EXIT_OK` when everything loaded
    cleanly, else :data:`EXIT_UNIDENTIFIED` (1) to flag a problem to scripts
    without being a hard usage error.
    """
    args = build_doctor_parser().parse_args(argv)
    report = custom_report()
    total = len(all_signatures())
    custom_count = report.count
    builtin_count = total - custom_count

    if args.json:
        payload = {
            "schema_version": SCHEMA_VERSION,
            "tool": PROG,
            "version": __version__,
            "signatures": {
                "total": total,
                "builtin": builtin_count,
                "custom": custom_count,
            },
            "custom": {
                "directory": str(report.directory),
                "exists": report.directory.is_dir(),
                "files_scanned": report.files_scanned,
                "loaded": [s.name for s in report.signatures],
                "errors": [
                    {"source": src, "message": msg} for src, msg in report.errors
                ],
            },
            "ok": report.ok,
        }
        print(to_json(payload))
        return EXIT_OK if report.ok else EXIT_UNIDENTIFIED

    print(f"{PROG} {__version__} — registry check")
    print(
        f"  signatures : {total} total "
        f"({builtin_count} built-in, {custom_count} custom)"
    )
    print(f"  custom dir : {report.directory}")
    if not report.directory.is_dir():
        print("               (does not exist yet — drop *.json files here)")
    else:
        print(f"               ({report.files_scanned} *.json file(s) scanned)")
    if report.signatures:
        loaded = ", ".join(s.name for s in report.signatures)
        print(f"  loaded     : {loaded}")
    if report.errors:
        print(f"  errors     : {len(report.errors)} drop-in(s) failed to load:")
        for source, message in report.errors:
            print(f"    - {source}: {message}")
    print("\nOK" if report.ok else "\nCompleted with errors (see above).")
    return EXIT_OK if report.ok else EXIT_UNIDENTIFIED


def _list_formats(*, json_out: bool = False) -> int:
    """Print every known format and whether it has field-level detail (M6).

    Deduplicates by format name (several signatures can share a name, e.g. the
    two GIF versions), sorts by category then name for a stable, skimmable list,
    and marks the formats that decode individual header fields. ``--json`` emits
    one machine-readable line for tooling/completions. Always exits 0.
    """
    # Collapse duplicate names; a name has field detail if any of its signatures
    # declares a field layout.
    by_name: dict = {}
    for sig in all_signatures():
        entry = by_name.setdefault(
            sig.name,
            {"name": sig.name, "category": sig.category, "fields": False},
        )
        if sig.has_fields:
            entry["fields"] = True
    formats = sorted(by_name.values(), key=lambda e: (e["category"], e["name"]))

    if json_out:
        payload = {
            "schema_version": SCHEMA_VERSION,
            "tool": PROG,
            "formats": formats,
        }
        print(to_json(payload))
        return EXIT_OK

    with_detail = sum(1 for e in formats if e["fields"])
    print(
        f"{PROG} knows {len(formats)} formats "
        f"({with_detail} with field-level header detail):"
    )
    name_w = max(len(e["name"]) for e in formats)
    for e in formats:
        mark = "• fields" if e["fields"] else ""
        print(f"  {e['name']:<{name_w}}  {e['category']:<10} {mark}".rstrip())
    print("\n'• fields' formats decode individual header fields in `bytebite peek`.")
    return EXIT_OK


def _completions(argv: Sequence[str]) -> int:
    """Print a generated shell-completion script."""
    args = build_completions_parser().parse_args(argv)
    print(completion_script(args.shell), end="")
    return EXIT_OK


def _watch_directory(argv: Sequence[str]) -> int:
    """Handle ``bytebite watch <dir>``."""
    args = build_watch_parser().parse_args(argv)
    return watch_directory(args.directory, args.interval, json_out=args.json)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run the CLI. Returns a process exit code."""
    if argv is None:
        argv = sys.argv[1:]

    # Route the ``peek`` subcommand before the top-level parser runs, so the
    # bare ``bytebite <file>`` identify form stays the zero-ceremony default.
    if argv and argv[0] == "peek":
        return _peek_file(argv[1:])

    # ``header`` prints only the parsed header (no hex art) — the tooling seam.
    if argv and argv[0] == "header":
        return _header_file(argv[1:])

    # ``diff`` compares two files' identified structure side by side (issue #22).
    if argv and argv[0] == "diff":
        return _diff_files(argv[1:])

    # ``entropy`` prints a per-region Shannon-entropy strip (issue #21).
    if argv and argv[0] == "entropy":
        return _entropy_file(argv[1:])

    # ``explain`` is the file-less reference path; route it the same way.
    if argv and argv[0] == "explain":
        return _explain_format(argv[1:])

    # ``find`` is the fuzzy structured header search (issue #9).
    if argv and argv[0] == "find":
        return _find_files(argv[1:])

    # ``doctor`` is the registry/custom-signature self-check (issue #10).
    if argv and argv[0] == "doctor":
        return _doctor(argv[1:])

    # Shell completion scripts are generated from the current registries.
    if argv and argv[0] == "completions":
        return _completions(argv[1:])

    # ``watch`` polls for new files and announces stable results (issue #29).
    if argv and argv[0] == "watch":
        return _watch_directory(argv[1:])

    # ``bytebite -`` reads from stdin. A lone ``-`` would be misread by argparse
    # as an optional, so swap in the sentinel (as peek does) and let the parser
    # collect any ``--json`` / ``--quiet`` flags alongside it.
    normalized = [_STDIN_TOKEN if a == STDIN_ARG else a for a in argv]
    parser = build_parser()
    args = parser.parse_args(normalized)

    if args.list_formats:
        # A registry listing, independent of any input file.
        return _list_formats(json_out=args.json)

    if args.file is None:
        # A bare invocation stays friendly: print help, exit 0.
        parser.print_help()
        return EXIT_OK

    path = STDIN_ARG if args.file == _STDIN_TOKEN else args.file
    return _identify_file(path, json_out=args.json, quiet=args.quiet)


if __name__ == "__main__":  # pragma: no cover - exercised via python -m
    raise SystemExit(main())
