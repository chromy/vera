"""The fuzz targets must be pure functions of their input bytes.

``fuzz/vera_targets.py`` runs tens of thousands of times a minute on
fuzzer-authored input, so its whole safety story is that it touches nothing:
no file opened, no process spawned, no generated code executed.  That is a
property of *which* pipeline stages the targets call, and nothing in the
targets themselves enforces it — a future maintainer wiring in import
resolution or codegen would silently hand a fuzzer arbitrary filesystem
reads.  These tests are the enforcement.
"""

from __future__ import annotations

import io
import pathlib
import subprocess
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from fuzz import vera_targets  # noqa: E402

TARGETS = [
    vera_targets.parse,
    vera_targets.check,
    vera_targets.fmt,
    vera_targets.fmt_roundtrip,
]

_CORPUS_DIR = pathlib.Path(__file__).resolve().parent.parent / "fuzz" / "corpus"

# Read at import time, not inside a test: `sealed` below bans Path.read_bytes,
# so a lazy read would trip the test's own sentinel before the target runs.
CORPUS = {p.name: p.read_bytes() for p in sorted(_CORPUS_DIR.glob("*.vera"))}

# A program whose `import` declaration names a module that does not exist.
# Under `vera check` this is a filesystem read (ModuleResolver opens the path
# the import names, relative to the importing file); under the fuzz targets it
# must not be.  The module path is deliberately absent from the repo so that a
# regression shows up as an *attempted* open, caught by the sentinel below,
# rather than as a successful read of a real file.
IMPORTING_PROGRAM = b"""\
import lib.helpers;

public fn main(@Unit -> @Int)
  requires(true)
  ensures(true)
  effects(pure)
{
  0
}
"""


class Trespass(AssertionError):
    """Raised when a target reaches for the world outside its input bytes."""


@pytest.fixture
def sealed(monkeypatch: pytest.MonkeyPatch):
    """Make every I/O door the targets could open raise instead."""

    def forbid(name):
        def _forbid(*args, **kwargs):
            raise Trespass(f"fuzz target called {name}{args!r}")

        return _forbid

    monkeypatch.setattr(io, "open", forbid("io.open"))
    monkeypatch.setattr(pathlib.Path, "read_text", forbid("Path.read_text"))
    monkeypatch.setattr(pathlib.Path, "read_bytes", forbid("Path.read_bytes"))
    monkeypatch.setattr(pathlib.Path, "write_text", forbid("Path.write_text"))
    monkeypatch.setattr(pathlib.Path, "open", forbid("Path.open"))
    monkeypatch.setattr(subprocess, "Popen", forbid("subprocess.Popen"))
    monkeypatch.setattr(subprocess, "run", forbid("subprocess.run"))


def test_sentinel_catches_a_real_read(sealed) -> None:
    """The seal is not vacuous: the stage the targets skip does trip it.

    Without this, every assertion below could pass because the sentinel
    doesn't work rather than because the targets are clean.  ``ModuleResolver``
    is exactly the excluded stage, so running it under the same seal must
    raise — proving the seal covers the door the targets are avoiding.
    """
    from vera.parser import parse as parse_source
    from vera.resolver import ModuleResolver
    from vera.transform import transform

    program = transform(parse_source(IMPORTING_PROGRAM.decode(), file="<t>"))
    resolver = ModuleResolver(_root=pathlib.Path.cwd())
    with pytest.raises(Trespass):
        resolver.resolve_imports(program, pathlib.Path.cwd() / "app.vera")


@pytest.mark.parametrize("target", TARGETS, ids=lambda t: t.__name__)
def test_targets_touch_nothing(target, sealed) -> None:
    """No corpus program — including one with an `import` — reaches the world."""
    for data in CORPUS.values():
        target(data)
    target(IMPORTING_PROGRAM)


@pytest.mark.parametrize("target", TARGETS, ids=lambda t: t.__name__)
def test_targets_survive_hostile_bytes(target) -> None:
    """Degenerate input is handled, not crashed on.

    These are the shapes a mutator produces in its first second: empty, NUL,
    invalid UTF-8, a truncated declaration, deep nesting, an out-of-range slot
    index.  A target that raises on all of them wastes a whole fuzz budget.
    """
    for data in [
        b"",
        b"\x00",
        b"\xff\xfe\xff",
        b"fn f(",
        b"(" * 200,
        b"fn f(@Int -> @Int) { @Int.9 }",
        b"module " + b"a" * 5000 + b";",
    ]:
        target(data)


@pytest.mark.parametrize("target", TARGETS, ids=lambda t: t.__name__)
def test_targets_accept_the_whole_corpus(target) -> None:
    """Every seed runs clean — a seed that crashes is a bug, not a seed."""
    assert CORPUS, f"no seeds in {_CORPUS_DIR}"
    for data in CORPUS.values():
        target(data)


def test_oversized_input_is_truncated_not_rejected() -> None:
    """Input past MAX_INPUT is truncated, so large cases stay live test cases.

    Returning early instead would make every oversized input a coverage dead
    end, and AFL would keep generating them.  Asserted through ``_source``
    because the targets discard their results by design.
    """
    blob = b"a" * (vera_targets.MAX_INPUT + 100)
    truncated = vera_targets._source(blob)
    assert truncated is not None
    assert len(truncated) == vera_targets.MAX_INPUT


def test_non_utf8_is_not_a_finding() -> None:
    """Bad UTF-8 is harness noise, not a compiler bug.

    The CLI reads sources with ``encoding="utf-8"``, so these bytes never
    reach the parser in production either.
    """
    assert vera_targets._source(b"\xff\xfe") is None
