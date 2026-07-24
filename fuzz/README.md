# Fuzzing the Vera front end

Coverage-guided fuzzing of the compiler with `killer_rabbit` — AFL++ driven by
CPython 3.14 `sys.monitoring` branch coverage, so mutation is guided by real
edges rather than blind. Targets live in [`vera_targets.py`](vera_targets.py);
read its module docstring for *why* each pipeline stage is in or out.

## Setup

Needs Python ≥ 3.14 (the project venv is 3.14.6) and AFL++ (`afl-fuzz`,
`afl-showmap`, `afl-tmin`) on `PATH` — `brew install afl++` on macOS.

`killer_rabbit` is not a project dependency; it is a zero-dependency pure
Python package, so put it on `PYTHONPATH` rather than installing it into the
venv (an install would be wiped by the next `uv sync`):

```bash
source .venv/bin/activate
export PYTHONPATH=/path/to/killer_rabbit/src:$PWD
```

## Targets

| Target | Pipeline | Oracle |
| --- | --- | --- |
| `parse` | source → parse tree | unhandled exception |
| `check` | source → parse → transform → typecheck | unhandled exception |
| `fmt` | source → parse → transform → render | unhandled exception |
| `fmt_roundtrip` | `fmt` twice | output must reparse **and** be idempotent |

`check` is the default hunt. `fmt_roundtrip` is the only one with a
correctness oracle, so it can find *wrong* output rather than only *fatal*
output. `parse` is the control: if `check` drowns in a single crash, run
`parse` to see whether the crash is upstream of the checker.

Verification (Z3), codegen, and `run` (wasmtime) are deliberately excluded —
see the module docstring. These targets never open a file, spawn a process,
or execute generated code.

## Running

Never invoke a bare `killer_rabbit fuzz` from a script or an agent turn: it
runs until killed and paints a full-screen TUI. Always bound it and redirect:

```bash
mkdir -p out
AFL_BENCH_UNTIL_CRASH=1 \
  python -m killer_rabbit fuzz -m fuzz.vera_targets:check \
    -i fuzz/corpus -o out/ -n 1 -- -V 60 \
    > out/fuzz.log 2>&1
```

`-- -V 60` hard-stops afl-fuzz after 60s; `AFL_BENCH_UNTIL_CRASH=1` also stops
at the first crash, making `-V` a ceiling rather than the expected duration.
Drop it to keep hunting past the first find. **The exit code is 0 whether or
not a bug was found** — judge by the output directory:

```bash
ls out/*/crashes/id:*                    # any crashes?
jq .totals out/killer_rabbit_stats.json  # execs_done, edges_found, saved_crashes
```

For a real hunt, drop `AFL_BENCH_UNTIL_CRASH`, raise `-V` to hours, and drop
`-n 1` to use one instance per core.

## Corpus

`fuzz/corpus/` is 39 small (20–900 byte) programs sampled from
`tests/conformance/` and `examples/`, ≤3 per chapter — small seeds mutate
better than large ones, and the sample spans every language chapter including
the negative fixtures. Rebuild or extend it with any `.vera` file.

A previous run's `out/*/queue/` is a strictly better corpus than the seeds:
pass it as `-i` to resume progress instead of restarting from scratch.

## Triaging a crash

```bash
# 1. Reproduce as a plain traceback (quote the path — it contains : and ,).
python -m killer_rabbit repro -m fuzz.vera_targets:check \
  'out/default/crashes/id:000000,sig:06,...'
#    exit 1 + traceback = real; exit 0 = flaky or already fixed.

# 2. Minimize (AFL_SKIP_BIN_CHECK=1 because CPython isn't afl-cc instrumented).
AFL_SKIP_BIN_CHECK=1 afl-tmin -i 'out/default/crashes/id:000000,...' -o min.vera \
  -- "$(which python)" -m killer_rabbit run-target \
     -m fuzz.vera_targets:check --persistent 0

# 3. Re-reproduce the minimized input, then file it with bytes + traceback.
python -m killer_rabbit repro -m fuzz.vera_targets:check min.vera
```

AFL saves one file per unique crash *trace*, so N files are usually fewer than
N bugs — group by exception type and top frame, minimize one per group.

## Baseline

Measured on this corpus, 90s single-instance runs (macOS, Python 3.14.6):

| Target | execs | exec/s | edges | corpus | crashes |
| --- | --- | --- | --- | --- | --- |
| `check` | 29 996 | 333 | 5 628 | 39 → 185 | 0 |
| `fmt_roundtrip` | 25 708 | 286 | 2 859 | 39 → 138 | 0 |

One seed alone reaches ~4 500 edges through `check` (`showmap -m
fuzz.vera_targets:check fuzz/corpus/ch06_requires.vera | wc -l`), so coverage
is well past the front door — for scale, killer_rabbit's `tomlkit` example
reaches ~1 050. `showmap -n 10` reports 0 unstable edges with or without
`PYTHONHASHSEED=0`, so the front end is deterministic across processes.

A 90s run is a smoke test, not a hunt; treat the numbers above as the "harness
is healthy" baseline to compare a suspicious run against.
