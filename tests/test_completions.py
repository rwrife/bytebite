"""Tests for generated shell-completion scripts."""

from __future__ import annotations

import pytest

from bytebite import cli, completions
from bytebite.signatures import SIGNATURES, Signature


@pytest.mark.parametrize("shell", completions.SHELLS)
def test_completions_emits_a_script_for_each_shell(shell: str, capsys) -> None:
    assert cli.main(["completions", shell]) == cli.EXIT_OK
    script = capsys.readouterr().out
    assert script.strip()
    assert shell in script


@pytest.mark.parametrize("shell", completions.SHELLS)
def test_scripts_cover_commands_flags_and_registry_formats(shell: str) -> None:
    script = completions.completion_script(shell)
    for command in completions.COMMANDS:
        assert command in script
    flags = (
        ("-l json", "-s q", "-l list-formats")
        if shell == "fish"
        else ("--json", "-q", "--list-formats")
    )
    for flag in flags:
        assert flag in script
    assert "png" in script


def test_explain_completions_follow_the_effective_registry(monkeypatch) -> None:
    monkeypatch.setattr(
        completions,
        "effective_signatures",
        lambda: [*SIGNATURES, Signature("Acme Widget", "custom", b"ACME")],
    )
    assert "acme" in completions.completion_script("bash")
    assert "acme" in completions.completion_script("zsh")
    assert "acme" in completions.completion_script("fish")


@pytest.mark.parametrize("args", [[], ["perl"]])
def test_missing_or_unknown_shell_is_usage_error(args: list[str], capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["completions", *args])
    assert excinfo.value.code == cli.EXIT_ERROR
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "usage:" in captured.err.lower()
