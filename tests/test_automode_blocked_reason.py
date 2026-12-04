"""Tests: a preflight refusal names its cause on the EVENT stream.

The CLI reads `notifier`, so it always saw the reason. The Electron panel
only reads events, so it showed "blocked before start (prerequisite missing)"
with an empty `missing` list and no remedy to act on.
"""
from __future__ import annotations

from phantom.core.automode import _blocked_preflight


def test_blocked_preflight_emits_the_reason_and_the_remedy():
    events = []
    out = _blocked_preflight(
        "deliver", ["http://127.0.0.1:8765/"],
        "no engagement scope and 1 network target(s)",
        "declare the authorized range with `scope add <cidr>`",
        lambda kind, data: events.append((kind, data)),
    )

    assert out["outcome"] == "blocked_preflight"
    errors = [d for k, d in events if k == "error"]
    assert errors, "no error event: the UI still cannot see the cause"
    detail = errors[0]["detail"]
    assert "no engagement scope" in detail
    assert "scope add <cidr>" in detail
    assert errors[0]["outcome"] == "blocked_preflight"


def test_an_error_event_without_a_capability_does_not_print_none():
    from phantom.core.stream_contract import render_event
    rendered = render_event("error", {"detail": "no engagement scope"})
    text = "\n".join(rendered.lines)
    assert "None" not in text
    assert "no engagement scope" in text


def test_blocked_preflight_still_announces_the_outcome():
    events = []
    _blocked_preflight("deliver", ["10.0.0.5"], "no scope", "add scope",
                       lambda kind, data: events.append((kind, data)))
    kinds = [k for k, _ in events]
    assert "outcome" in kinds
    assert kinds.count("outcome") == 1
