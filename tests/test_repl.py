"""Unit tests for the interactive REPL parser."""

from jud.ui.repl import parse_repl_line


def test_parse_bare_path_maps_to_open() -> None:
    cmd, args = parse_repl_line("challenges/flag.png")
    assert cmd == "open"
    assert args == ["challenges/flag.png"]


def test_parse_slash_command_with_args() -> None:
    cmd, args = parse_repl_line('/open "my dir/reto 1.png"')
    assert cmd == "open"
    assert args == ["my dir/reto 1.png"]


def test_parse_simple_slash_command() -> None:
    cmd, args = parse_repl_line("/carve")
    assert cmd == "carve"
    assert args == []

