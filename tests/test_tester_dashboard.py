"""Tests for the live `vera test --serve` dashboard (fuzzing web UI).

Two halves:

1. ``vera.tester.test(..., on_event=...)`` must stream progress events
   *while* the trials run — the property the dashboard depends on.  A
   test that only inspected the final ``TestResult`` would pass even if
   the callback fired once at the end, so the callback here records the
   engine's own trial counter and the assertions pin down ordering.
2. ``vera.dashboard`` must fold those events into a snapshot and serve
   it over HTTP.
"""

from __future__ import annotations

import json
import threading
import urllib.request
from typing import Any

from vera.checker import typecheck
from vera.dashboard import DashboardState, make_dashboard_server
from vera.parser import parse
from vera.tester import test as run_test
from vera.transform import transform

# ``decreases(0)`` forces Tier 3 classification (the same trick
# tests/test_tester.py uses), so the engine actually generates inputs
# and runs trials — the run the dashboard is there to display.
SOURCE = """\
public fn double(@Int -> @Int)
  requires(@Int.0 > 0)
  ensures(true)
  decreases(0)
  effects(pure)
{
  @Int.0 * 2
}
"""


def _events(source: str = SOURCE, trials: int = 5) -> list[dict[str, Any]]:
    """Run the engine, collecting the streamed events."""
    tree = parse(source, file="<test>")
    program = transform(tree)
    errors = typecheck(program, source=source, file="<test>")
    assert not errors, f"Type errors: {errors[0].description}"

    collected: list[dict[str, Any]] = []
    run_test(
        program, source=source, file="<test>", trials=trials,
        on_event=collected.append,
    )
    return collected


# =====================================================================
# Event stream
# =====================================================================

def test_engine_streams_events() -> None:
    kinds = [e["type"] for e in _events()]
    assert kinds[0] == "run_start"
    assert kinds[-1] == "run_end"
    assert "targets" in kinds
    assert "trial" in kinds, "no per-trial events — the UI cannot be live"


def test_trial_events_precede_the_function_result() -> None:
    """Live means *during*: trials must arrive before the fn's summary.

    If the engine only reported at the end, every trial event would sit
    after ``fn_result`` (or not exist at all) and this fails.
    """
    events = _events()
    trial_idx = [i for i, e in enumerate(events) if e["type"] == "trial"]
    result_idx = [i for i, e in enumerate(events) if e["type"] == "fn_result"]
    assert trial_idx and result_idx
    assert max(trial_idx) < max(result_idx)


def test_trial_events_carry_args_and_status() -> None:
    trials = [e for e in _events() if e["type"] == "trial"]
    assert trials
    for t in trials:
        assert t["fn"] == "double"
        assert t["status"] in ("pass", "fail", "error")
        assert isinstance(t["args"], dict)
    assert [t["index"] for t in trials] == list(range(len(trials)))


def test_run_end_carries_the_summary() -> None:
    end = _events()[-1]
    assert end["type"] == "run_end"
    assert end["summary"]["tested"] >= 1


# =====================================================================
# Dashboard state folding
# =====================================================================

def test_state_folds_events_into_a_snapshot() -> None:
    state = DashboardState()
    for event in _events():
        state.handle_event(event)

    snap = state.snapshot()
    assert snap["status"] == "done"
    assert snap["file"] == "<test>"
    fn = next(f for f in snap["functions"] if f["name"] == "double")
    assert fn["trials_run"] > 0
    assert fn["trials_passed"] == fn["trials_run"]
    assert snap["summary"]["tested"] == 1


def test_state_is_live_before_the_run_ends() -> None:
    """A snapshot taken mid-run shows partial counts, not zero."""
    state = DashboardState()
    events = _events()
    upto = events.index(
        next(e for e in events if e["type"] == "fn_result"),
    )
    for event in events[:upto]:
        state.handle_event(event)

    snap = state.snapshot()
    assert snap["status"] == "running"
    fn = next(f for f in snap["functions"] if f["name"] == "double")
    assert fn["trials_run"] > 0, "mid-run snapshot must show trials so far"


# =====================================================================
# HTTP surface
# =====================================================================

def _get(url: str) -> tuple[int, str, str]:
    with urllib.request.urlopen(url, timeout=5) as resp:  # noqa: S310
        body = resp.read().decode("utf-8")
        return resp.status, resp.headers.get("Content-Type", ""), body


def test_dashboard_server_serves_page_and_state() -> None:
    state = DashboardState()
    for event in _events():
        state.handle_event(event)

    httpd = make_dashboard_server(state, host="127.0.0.1", port=0)
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        status, ctype, body = _get(f"{base}/")
        assert status == 200
        assert "text/html" in ctype
        assert "vera" in body.lower()

        status, ctype, body = _get(f"{base}/api/state")
        assert status == 200
        assert "application/json" in ctype
        payload = json.loads(body)
        assert payload["status"] == "done"
        assert payload["functions"][0]["name"] == "double"
    finally:
        httpd.shutdown()
        thread.join(timeout=5)
        httpd.server_close()


def test_cli_serve_flag_starts_a_server_and_reports_the_url(
    tmp_path: Any, monkeypatch: Any, capsys: Any,
) -> None:
    """`vera test --serve` binds a server and serves the live state.

    ``finish()`` would otherwise block forever waiting for Ctrl-C, so
    the wait is patched to poll the dashboard and then return — which
    doubles as the assertion that the server is up *at that point*.
    """
    from vera import cli

    src = tmp_path / "prog.vera"
    src.write_text(SOURCE, encoding="utf-8")

    from vera import dashboard as dashboard_mod

    seen: dict[str, Any] = {}
    real_make = dashboard_mod.make_dashboard_server

    def _spy(state: Any, host: str = "127.0.0.1", port: int = 8000) -> Any:
        httpd = real_make(state, host=host, port=port)
        seen["port"] = httpd.server_address[1]
        return httpd

    def _probe() -> None:
        """Stand in for the Ctrl-C wait: hit the live endpoint, return."""
        url = f"http://127.0.0.1:{seen['port']}/api/state"
        seen["payload"] = json.loads(_get(url)[2])

    monkeypatch.setattr(dashboard_mod, "make_dashboard_server", _spy)
    monkeypatch.setattr(cli, "_block_until_interrupt", _probe)

    code = cli.cmd_test(str(src), trials=3, serve=True, port=0)
    out = capsys.readouterr().out

    assert code == 0
    assert f"http://127.0.0.1:{seen['port']}" in out
    payload = seen["payload"]
    assert payload["status"] == "done"
    assert payload["functions"][0]["name"] == "double"
    assert payload["trials_run"] > 0


def test_dashboard_server_404s_unknown_paths() -> None:
    httpd = make_dashboard_server(DashboardState(), host="127.0.0.1", port=0)
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        try:
            _get(f"{base}/nope")
        except urllib.error.HTTPError as err:  # type: ignore[attr-defined]
            assert err.code == 404
        else:  # pragma: no cover — a 200 here is the bug
            raise AssertionError("unknown path should 404")
    finally:
        httpd.shutdown()
        thread.join(timeout=5)
        httpd.server_close()
