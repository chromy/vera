"""killer_rabbit fuzz targets for the Vera compiler front end.

Run from the repo root with the project venv active (Python 3.14 — required
by killer_rabbit's ``sys.monitoring`` branch events) and killer_rabbit on
``PYTHONPATH``::

    export PYTHONPATH=/Users/chromy/scratch/2026-07-19-fuzz/src:.
    AFL_BENCH_UNTIL_CRASH=1 python -m killer_rabbit fuzz \\
        -m fuzz.vera_targets:check -i fuzz/corpus -o out/ -n 1 -- -V 60 \\
        > out/fuzz.log 2>&1

See ``fuzz/README.md`` for the full cookbook.

What these targets deliberately do NOT do
-----------------------------------------
Every target here is a pure, in-memory function of ``data``.  The stages of
the pipeline that touch the world are excluded on purpose, because a fuzzer
generates *hostile* input and these targets run tens of thousands of times a
minute:

- **No import resolution.**  ``vera.resolver.ModuleResolver`` reads whatever
  path an ``import a.b.c`` names, relative to the importing file's directory.
  A fuzzed ``import`` declaration is an arbitrary filesystem read, so
  ``typecheck`` is called with ``resolved_modules=None`` and import decls are
  type-checked as unresolved.  This costs cross-module checking coverage and
  buys the guarantee that the target never opens a file.
- **No verification.**  ``vera verify`` drives Z3, whose results are
  wall-clock-timeout-dependent — the same input can verify on one run and time
  out on the next.  AFL treats that as new coverage and chases phantom edges
  (killer_rabbit's "unstable coverage" failure mode).  Z3 is also orders of
  magnitude slower than the front end, which would collapse exec/s.
- **No codegen, no execution.**  ``vera run`` compiles to WASM and hands it to
  wasmtime, i.e. it *executes fuzzer-authored code*.  Never in a fuzz loop.
- **No output.**  Nothing here writes a file, spawns a process, opens a
  socket, or prints.

Determinism
-----------
The front end is pure Python over an immutable AST, and the two pieces of
module-level state it does keep are safe under killer_rabbit's persistent
mode (one forked child reused for up to 1000 inputs):

- ``vera.parser._parser`` — the Lark parser, built once and thereafter
  read-only.  ``_warm()`` below builds it at import time, before the
  forkserver starts forking, so every child inherits the parse tables via
  copy-on-write instead of rebuilding them per input.
- ``vera.transform._transformer`` — a stateless ``lark.Transformer``
  instance.

``vera.prelude.inject_prelude`` *does* mutate a ``Program`` in place, but only
the verifier and codegen call it, and neither is reachable from here.  No
target shares an AST with another call: each one re-parses from ``data``.

Measured rather than assumed: ``showmap -n 10`` over a corpus seed reports
0 unstable edges out of ~4550, with and without ``PYTHONHASHSEED=0``.  That
last part is worth stating explicitly, because CPython randomises ``str``
hashing per process and a front end that iterated a ``set`` of names would
emit diagnostics in a process-dependent order — coverage AFL would chase as
new.  It doesn't.  If that ever changes, ``showmap -n`` is the check that
catches it, and ``PYTHONHASHSEED=0`` is the workaround.
"""

from __future__ import annotations

from vera.errors import VeraError

# Cap the input the pipeline sees.  Cost through the front end is superlinear
# in a couple of places, and a 10 MB blob of nested parens teaches the fuzzer
# nothing that 64 KB doesn't while destroying exec/s.  Truncate rather than
# return: a truncated prefix is still a valid test case, whereas an early
# return would make every large input a coverage dead end.
MAX_INPUT = 64 * 1024


def _source(data: bytes) -> str | None:
    """Decode *data* as the UTF-8 source text the CLI would have read.

    Returns ``None`` for input that isn't source at all — the caller should
    return, not raise.  ``vera check`` reads files with
    ``encoding="utf-8"``, so non-UTF-8 bytes never reach the parser in
    production either; a ``UnicodeDecodeError`` here would be an artefact of
    the harness, not a compiler bug.
    """
    try:
        return data[:MAX_INPUT].decode("utf-8")
    except UnicodeDecodeError:
        return None


def _warm() -> None:
    """Build the Lark parser at import time, before the forkserver forks."""
    from vera.parser import _get_parser

    _get_parser()


_warm()


def parse(data: bytes) -> None:
    """Stage 1 only: source -> parse tree.

    The narrowest target — everything it finds is a grammar or lexer bug.
    Useful as a control: if ``check`` is drowning in one parser crash, run
    this to confirm the crash is upstream of the checker.
    """
    source = _source(data)
    if source is None:
        return
    from vera.parser import parse as parse_source

    try:
        parse_source(source, file="<fuzz>")
    except VeraError:
        # A rejected program.  This is the front end's job, not a bug: every
        # diagnostic Vera raises for bad syntax is a VeraError subclass
        # (ParseError, TransformError, ...).  Anything else escaping the
        # parser — RecursionError, IndexError, AttributeError, a raw
        # lark exception — is the bug we are hunting.
        return


def check(data: bytes) -> None:
    """The main target: source -> parse -> transform -> typecheck.

    Mirrors ``vera check`` minus import resolution.  ``typecheck`` reports by
    *returning* diagnostics rather than raising, so a program that fails to
    type-check is an ordinary, non-crashing outcome — the diagnostics are
    discarded here.  What this hunts is the checker falling over on a program
    the parser accepted: an unhandled exception on well-formed-but-weird
    input, which is the shape of every "raw traceback on a check-green
    program" bug in the issue tracker.
    """
    source = _source(data)
    if source is None:
        return
    from vera.checker import typecheck
    from vera.parser import parse as parse_source
    from vera.transform import transform

    try:
        tree = parse_source(source, file="<fuzz>")
        program = transform(tree)
    except VeraError:
        return
    typecheck(program, source, file="<fuzz>", resolved_modules=None)


def fmt(data: bytes) -> None:
    """``vera fmt``: source -> parse -> transform -> render.

    The formatter has to reproduce every construct the grammar accepts,
    including comment attachment, so it exercises AST corners the checker
    skips.
    """
    source = _source(data)
    if source is None:
        return
    from vera.formatter import format_source

    try:
        # file=None deliberately: format_source(source, file=...) *re-reads
        # `file` from disk* and formats that instead of `source` (formatter.py
        # format_source), which would make this target a filesystem read.
        format_source(source)
    except VeraError:
        return


def fmt_roundtrip(data: bytes) -> None:
    """Differential target: formatting must be idempotent and parse-preserving.

    ``vera fmt`` is documented as producing *canonical* form, which implies
    two properties this asserts:

    1. The formatter's own output must still parse.  If it doesn't, ``vera fmt
       --write`` corrupts the file it was pointed at.
    2. Formatting is idempotent — ``fmt(fmt(x)) == fmt(x)``.  Otherwise
       ``fmt --check`` is unstable and there is no canonical form.

    Unlike the crash-hunting targets, the oracle here is an assertion, so this
    can find *wrong* behaviour rather than only *fatal* behaviour.
    """
    source = _source(data)
    if source is None:
        return
    from vera.formatter import format_source

    try:
        once = format_source(source)  # file=None — see fmt() above
    except VeraError:
        return
    # Past this point the input was accepted, so a rejection of the
    # formatter's own output is a formatter bug, not invalid input — hence no
    # try/except around the second pass.
    twice = format_source(once)
    if once != twice:
        raise AssertionError(f"fmt not idempotent:\n{once!r}\n{twice!r}")
