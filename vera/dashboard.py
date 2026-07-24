"""The ``vera test --serve`` live dashboard.

``vera test`` is Vera's fuzzer: Z3 synthesises inputs from each
function's ``requires`` and the compiled WASM is run against its
``ensures``.  On a large program that loop takes long enough that a
terminal summary printed at the end is a poor view of it, so this
module turns the engine's progress events (``vera.tester.EventSink``)
into a page that updates while the trials run.

Two pieces, deliberately separable so both are testable without a
browser:

* :class:`DashboardState` — a thread-safe fold of the event stream into
  a JSON snapshot.  The engine thread writes; HTTP threads read.
* :func:`make_dashboard_server` — a ``ThreadingHTTPServer`` serving the
  page at ``/`` and the snapshot at ``/api/state``.  Threading (not the
  plain ``HTTPServer`` used by ``vera serve``) is required: the browser
  polls while the engine is busy on another thread.

The page polls ``/api/state``; it deliberately holds no state of its
own, so a reload mid-run loses nothing.
"""

from __future__ import annotations

import http.server
import json
import threading
from typing import Any

# Most recent trials kept for the live feed.  Bounded because a big run
# is hundreds of thousands of trials and the snapshot is re-serialised
# on every poll — the feed is a window, not a log.
_FEED_LIMIT = 100

# Per-function cap on retained failing trials.  Failures are the
# valuable output, so this is generous, but still bounded.
_FAILURE_LIMIT = 20


class DashboardState:
    """Thread-safe fold of ``vera.tester`` events into a snapshot.

    ``handle_event`` is called from the engine thread;
    ``snapshot`` from the HTTP threads.  One lock covers both — the
    events are small and the poll interval is ~300 ms, so contention
    is irrelevant next to Z3 and WASM execution.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._file: str | None = None
        self._trials = 0
        self._fn_filter: str | None = None
        self._status = "starting"
        # name -> row.  Insertion-ordered, which is the order the
        # engine reports targets in, which is source order.
        self._functions: dict[str, dict[str, Any]] = {}
        self._feed: list[dict[str, Any]] = []
        self._summary: dict[str, Any] = {}
        self._diagnostics: list[dict[str, Any]] = []
        self._trials_run = 0
        self._seq = 0

    # -- writer side (engine thread) ----------------------------------

    def handle_event(self, event: dict[str, Any]) -> None:
        """Fold one engine event into the state."""
        kind = event.get("type")
        with self._lock:
            self._seq += 1
            if kind == "run_start":
                self._file = event.get("file")
                self._trials = event.get("trials", 0)
                self._fn_filter = event.get("fn")
                self._status = "running"
            elif kind == "targets":
                for fn in event.get("functions", []):
                    self._functions[fn["name"]] = {
                        "name": fn["name"],
                        "category": fn["category"],
                        "reason": fn["reason"],
                        "trials_run": 0,
                        "trials_passed": 0,
                        "trials_failed": 0,
                        "planned_trials": 0,
                        "running": False,
                        "failures": [],
                    }
            elif kind == "fn_start":
                row = self._row(event["fn"])
                row["planned_trials"] = event.get("trials", 0)
                row["running"] = True
            elif kind == "trial":
                self._fold_trial(event)
            elif kind == "fn_result":
                self._fold_fn_result(event)
            elif kind == "run_end":
                self._summary = event.get("summary", {})
                self._diagnostics = event.get("diagnostics", [])
                self._status = "done"
                for row in self._functions.values():
                    row["running"] = False

    def _row(self, name: str) -> dict[str, Any]:
        """Return the row for ``name``, creating it if unseen.

        Rows normally arrive with the ``targets`` event; this keeps a
        stray event (or a caller replaying a partial stream) from
        raising on the engine thread.
        """
        row = self._functions.get(name)
        if row is None:
            row = {
                "name": name, "category": "tested", "reason": "",
                "trials_run": 0, "trials_passed": 0, "trials_failed": 0,
                "planned_trials": 0, "running": True, "failures": [],
            }
            self._functions[name] = row
        return row

    def _fold_trial(self, event: dict[str, Any]) -> None:
        row = self._row(event["fn"])
        row["trials_run"] += 1
        self._trials_run += 1
        if event["status"] == "pass":
            row["trials_passed"] += 1
        else:
            row["trials_failed"] += 1
            if len(row["failures"]) < _FAILURE_LIMIT:
                row["failures"].append({
                    "args": event.get("args", {}),
                    "status": event["status"],
                    "message": event.get("message", ""),
                })
        self._feed.append({
            "fn": event["fn"],
            "index": event.get("index", 0),
            "status": event["status"],
            "args": event.get("args", {}),
            "message": event.get("message", ""),
        })
        del self._feed[:-_FEED_LIMIT]

    def _fold_fn_result(self, event: dict[str, Any]) -> None:
        row = self._row(event["fn_name"])
        row["category"] = event.get("category", row["category"])
        row["reason"] = event.get("reason", row["reason"])
        row["running"] = False
        # The engine's own counts win over the ones accumulated from
        # trial events — identical in practice, but the result event is
        # authoritative and also covers categories that ran no trials.
        row["trials_run"] = event.get("trials_run", row["trials_run"])
        row["trials_passed"] = event.get("trials_passed", row["trials_passed"])
        row["trials_failed"] = event.get("trials_failed", row["trials_failed"])

    # -- reader side (HTTP threads) -----------------------------------

    def snapshot(self) -> dict[str, Any]:
        """Return a JSON-serialisable copy of the current state."""
        with self._lock:
            return json.loads(json.dumps({
                "status": self._status,
                "file": self._file,
                "trials": self._trials,
                "fn_filter": self._fn_filter,
                "functions": list(self._functions.values()),
                "feed": list(reversed(self._feed)),
                "summary": self._summary,
                "diagnostics": self._diagnostics,
                "trials_run": self._trials_run,
                "seq": self._seq,
            }))


def make_dashboard_server(
    state: DashboardState,
    host: str = "127.0.0.1",
    port: int = 8000,
) -> http.server.ThreadingHTTPServer:
    """Bind (but do not start) the dashboard server for ``state``.

    Callers drive it with ``serve_forever()`` — usually on a daemon
    thread while the engine runs on the main one — and stop it with
    ``shutdown()``.  ``port=0`` binds an ephemeral port; tests read
    ``server_address[1]``.
    """

    class _Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:  # noqa: N802 — BaseHTTPRequestHandler API
            path = self.path.split("?", 1)[0]
            if path == "/":
                self._respond(200, "text/html; charset=utf-8", _PAGE)
            elif path == "/api/state":
                self._respond(
                    200, "application/json",
                    json.dumps(state.snapshot()),
                )
            else:
                self._respond(
                    404, "application/json",
                    json.dumps({"error": f"not found: {path}"}),
                )

        def _respond(self, status: int, ctype: str, body: str) -> None:
            payload = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 — BaseHTTPRequestHandler API
            """Silence the per-request access log.

            The console belongs to the test run's own output; a poll
            every 300 ms would bury it.
            """

    return http.server.ThreadingHTTPServer((host, port), _Handler)


# The page is intentionally one self-contained string: no build step,
# no assets to install alongside the wheel, and it works offline.
_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>vera test — live</title>
<style>
  :root { color-scheme: light dark; --ok: #1a7f37; --bad: #cf222e; --dim: #656d76; }
  body { margin: 0; font: 14px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace; }
  header { padding: 1rem 1.25rem; border-bottom: 1px solid #8884; display: flex;
           gap: 1rem; align-items: baseline; flex-wrap: wrap; }
  h1 { font-size: 1rem; margin: 0; font-weight: 600; }
  .file { color: var(--dim); }
  .pill { padding: .1rem .5rem; border-radius: 999px; border: 1px solid #8884; }
  .pill.running { color: var(--ok); }
  .pill.done { color: var(--dim); }
  main { display: grid; grid-template-columns: minmax(0, 3fr) minmax(0, 2fr); gap: 1.25rem;
         padding: 1.25rem; align-items: start; }
  @media (max-width: 820px) { main { grid-template-columns: 1fr; } }
  h2 { font-size: .8rem; text-transform: uppercase; letter-spacing: .06em;
       color: var(--dim); margin: 0 0 .5rem; }
  table { border-collapse: collapse; width: 100%; }
  th, td { text-align: left; padding: .3rem .5rem; border-bottom: 1px solid #8882; }
  th { color: var(--dim); font-weight: 500; }
  td.num { text-align: right; font-variant-numeric: tabular-nums; }
  .bar { height: 6px; background: #8883; border-radius: 3px; overflow: hidden; min-width: 80px; }
  .bar span { display: block; height: 100%; background: var(--ok); }
  .bar span.bad { background: var(--bad); }
  .pass { color: var(--ok); }
  .fail { color: var(--bad); }
  .feed { max-height: 70vh; overflow-y: auto; }
  .feed div { padding: .15rem 0; border-bottom: 1px solid #8881; overflow-wrap: anywhere; }
  .muted { color: var(--dim); }
</style>
</head>
<body>
<header>
  <h1>vera test</h1>
  <span class="file" id="file"></span>
  <span class="pill" id="status">connecting</span>
  <span class="muted" id="totals"></span>
</header>
<main>
  <section>
    <h2>Functions</h2>
    <table>
      <thead><tr><th>function</th><th>state</th><th></th>
        <th class="num">pass</th><th class="num">fail</th></tr></thead>
      <tbody id="fns"></tbody>
    </table>
    <div id="diags"></div>
  </section>
  <section>
    <h2>Live trials</h2>
    <div class="feed" id="feed"></div>
  </section>
</main>
<script>
const esc = s => String(s).replace(/[&<>]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
const args = a => Object.entries(a).map(([k, v]) => k + ' = ' + JSON.stringify(v)).join(', ');

function render(s) {
  document.getElementById('file').textContent = s.file || '';
  const status = document.getElementById('status');
  status.textContent = s.status;
  status.className = 'pill ' + s.status;
  document.getElementById('totals').textContent =
    s.trials_run + ' trials run' + (s.trials ? ' \\u00b7 up to ' + s.trials + ' per function' : '');

  document.getElementById('fns').innerHTML = s.functions.map(f => {
    const total = f.trials_run || 0;
    const planned = Math.max(f.planned_trials || 0, total, 1);
    const pct = Math.round(100 * total / planned);
    const bad = f.trials_failed > 0;
    const state = f.running ? 'running' : f.category;
    return '<tr><td>' + esc(f.name) + '</td>' +
      '<td class="' + (bad ? 'fail' : '') + '">' + esc(state) +
      (f.reason && !f.running ? ' <span class="muted">(' + esc(f.reason) + ')</span>' : '') + '</td>' +
      '<td><div class="bar"><span class="' + (bad ? 'bad' : '') +
      '" style="width:' + pct + '%"></span></div></td>' +
      '<td class="num pass">' + f.trials_passed + '</td>' +
      '<td class="num ' + (bad ? 'fail' : 'muted') + '">' + f.trials_failed + '</td></tr>' +
      f.failures.slice(0, 3).map(t =>
        '<tr><td colspan="5" class="fail">&nbsp;&nbsp;' + esc(args(t.args)) +
        ' \\u2192 ' + esc(t.message) + '</td></tr>').join('');
  }).join('');

  document.getElementById('feed').innerHTML = s.feed.map(t =>
    '<div><span class="' + (t.status === 'pass' ? 'pass' : 'fail') + '">' +
    (t.status === 'pass' ? '\\u2713' : '\\u2717') + '</span> ' +
    esc(t.fn) + '(' + esc(args(t.args)) + ')' +
    (t.message ? ' <span class="fail">' + esc(t.message) + '</span>' : '') + '</div>').join('');
}

async function poll() {
  try {
    const r = await fetch('/api/state');
    render(await r.json());
  } catch (e) {
    document.getElementById('status').textContent = 'disconnected';
  }
  setTimeout(poll, 300);
}
poll();
</script>
</body>
</html>
"""
