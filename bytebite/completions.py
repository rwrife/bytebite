"""Generate static shell-completion scripts for bytebite."""

from __future__ import annotations

import shlex
from typing import Callable, Dict, Iterable

from .registry import effective_signatures

COMMANDS = (
    "peek",
    "explain",
    "find",
    "doctor",
    "header",
    "diff",
    "entropy",
    "watch",
    "completions",
)
SHELLS = ("bash", "zsh", "fish")


def _format_tokens() -> list[str]:
    """Return unique explain mnemonics from the effective signature registry."""
    return sorted(
        {
            signature.name.split()[0].lower()
            for signature in effective_signatures()
            if signature.name.split()
        }
    )


def _bash_quote(value: str) -> str:
    return "'" + value.replace("'", "'\\''") + "'"


def _fish_quote(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _bash_script(formats: Iterable[str]) -> str:
    command_words = " ".join(COMMANDS)
    format_words = " ".join(formats)
    return f"""# bytebite bash completion; regenerate with `bytebite completions bash`.
_bytebite() {{
    local cur="${{COMP_WORDS[COMP_CWORD]}}"
    local commands={_bash_quote(command_words)}
    local flags='--json -q --list-formats --version -V --help -h'
    if (( COMP_CWORD == 1 )); then
        COMPREPLY=( $(compgen -W "$commands $flags" -- "$cur") )
    elif [[ ${{COMP_WORDS[1]}} == explain && COMP_CWORD == 2 ]]; then
        COMPREPLY=( $(compgen -W {_bash_quote(format_words)} -- "$cur") )
    elif [[ ${{COMP_WORDS[1]}} == completions && COMP_CWORD == 2 ]]; then
        COMPREPLY=( $(compgen -W 'bash zsh fish' -- "$cur") )
    fi
    if (( ${{#COMPREPLY[@]}} == 0 )); then
        compopt -o default
    fi
}}
complete -F _bytebite bytebite
"""


def _zsh_words(values: Iterable[str]) -> str:
    return " ".join(shlex.quote(value) for value in values)


def _zsh_script(formats: Iterable[str]) -> str:
    commands = _zsh_words(COMMANDS)
    format_words = _zsh_words(formats)
    return f"""#compdef bytebite
# Regenerate with `bytebite completions zsh`.
_bytebite() {{
    local -a commands formats shells flags
    commands=({commands})
    formats=({format_words})
    shells=(bash zsh fish)
    flags=(--json -q --list-formats --version -V --help -h)
    if (( CURRENT == 2 )); then
        compadd -- $commands $flags
        _files
        return
    fi
    case $words[2] in
        explain)
            (( CURRENT == 3 )) && compadd -- $formats
            ;;
        completions)
            (( CURRENT == 3 )) && compadd -- $shells
            ;;
        *)
            _files
            ;;
    esac
}}
compdef _bytebite bytebite
"""


def _fish_script(formats: Iterable[str]) -> str:
    lines = [
        "# bytebite fish completion; regenerate with `bytebite completions fish`.",
        "complete -c bytebite -n '__fish_use_subcommand' -a "
        + _fish_quote(" ".join((*COMMANDS, *SHELLS))),
        "complete -c bytebite -n '__fish_use_subcommand' -l json -d 'Emit JSON'",
        "complete -c bytebite -n '__fish_use_subcommand' -s q -d 'Quiet output'",
        "complete -c bytebite -n '__fish_use_subcommand' -l list-formats -d 'List formats'",
        "complete -c bytebite -n '__fish_use_subcommand' -s V -l version -d 'Show version'",
        "complete -c bytebite -n '__fish_use_subcommand' -s h -l help -d 'Show help'",
    ]
    lines.extend(
        "complete -c bytebite -f -n '__fish_seen_subcommand_from explain' -a "
        + _fish_quote(token)
        for token in formats
    )
    lines.append(
        "complete -c bytebite -f -n '__fish_seen_subcommand_from completions' "
        "-a 'bash zsh fish'"
    )
    return "\n".join(lines) + "\n"


def completion_script(shell: str) -> str:
    """Build the completion script for one supported shell."""
    formats = _format_tokens()
    builders: Dict[str, Callable[[Iterable[str]], str]] = {
        "bash": _bash_script,
        "zsh": _zsh_script,
        "fish": _fish_script,
    }
    try:
        builder = builders[shell]
    except KeyError as exc:
        raise ValueError(f"unsupported shell: {shell}") from exc
    return builder(formats)
