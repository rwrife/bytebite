"""Tests for the polling directory watcher."""

from __future__ import annotations

import json

from bytebite import cli, watch


def test_watch_announces_only_stable_new_files(monkeypatch, tmp_path, capsys) -> None:
    (tmp_path / "existing.gif").write_bytes(b"GIF89a" + b"\x00" * 8 + b";")
    new_file = tmp_path / "new.gif"
    polls = 0

    def sleep(interval: float) -> None:
        nonlocal polls
        assert interval == 0.25
        polls += 1
        if polls == 1:
            new_file.write_bytes(b"")
        elif polls == 2:
            new_file.write_bytes(b"GIF89a")
        elif polls == 3:
            new_file.write_bytes(b"GIF89a" + b"\x00" * 8 + b";")
        elif polls == 5:
            raise KeyboardInterrupt

    monkeypatch.setattr(watch.time, "sleep", sleep)
    rc = cli.main(["watch", str(tmp_path), "--interval", "0.25"])
    assert rc == cli.EXIT_OK
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("watching ")
    assert len(lines) == 2
    assert lines[1].startswith(f"{new_file}: GIF image")
    assert "category: image" in lines[1]
    assert "confidence:" in lines[1]


def test_watch_json_emits_one_identification_line_and_stops_cleanly(
    monkeypatch, tmp_path, capsys
) -> None:
    new_file = tmp_path / "photo.jpg"
    polls = 0

    def sleep(_interval: float) -> None:
        nonlocal polls
        polls += 1
        if polls == 1:
            new_file.write_bytes(b"\xff\xd8\xff\xe0" + b"\x00" * 10 + b"\xff\xd9")
        elif polls == 3:
            raise KeyboardInterrupt

    monkeypatch.setattr(watch.time, "sleep", sleep)
    rc = cli.main(["watch", str(tmp_path), "--json"])
    assert rc == cli.EXIT_OK
    captured = capsys.readouterr()
    lines = captured.out.splitlines()
    assert len(lines) == 1
    assert captured.err == ""
    payload = json.loads(lines[0])
    assert payload["source"] == str(new_file)
    assert payload["match"]["name"] == "JPEG image"
    assert payload["match"]["signals"] == [
        {"signal": "magic", "matched": True},
        {"signal": "trailer", "matched": True},
        {"signal": "size", "matched": True},
    ]


def test_watch_rejects_missing_directory_and_invalid_interval(tmp_path, capsys) -> None:
    rc = cli.main(["watch", str(tmp_path / "missing")])
    assert rc == cli.EXIT_ERROR
    assert "not a directory" in capsys.readouterr().err

    rc = cli.main(["watch", str(tmp_path), "--interval", "0"])
    assert rc == cli.EXIT_ERROR
    assert "positive finite" in capsys.readouterr().err
