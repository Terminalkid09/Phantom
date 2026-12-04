"""Tests: installing a tool validates the name and honours every manager hint.

The installer builds a shell LINE from the tool name, so the name is an input
to the shell — not just a lookup key. A path fragment reached apt
(`apt-get install ../definitely-not-a-tool`) and a name with `;` would have
been executed. The Windows registry emits `winget install …`, which the
installer used to ignore and then fall back to `pip install nmap`.
"""
from __future__ import annotations

import asyncio
import json

import pytest

from phantom.core import executor


class _Req:
    def __init__(self, body=None):
        self._body = body if body is not None else {}

    async def json(self):
        return self._body


class _Proc:
    returncode = 0
    stdout = "Setting up tool..."
    stderr = ""


@pytest.mark.parametrize("tool", [
    "../definitely-not-a-tool",
    "nmap; calc",
    "nmap && whoami",
    "$(id)",
    "-y nmap",
    "nmap|cat /etc/passwd",
    "nmap\nwhoami",
])
def test_dangerous_tool_names_never_reach_the_shell(tool, monkeypatch):
    calls = []
    monkeypatch.setattr(executor.subprocess, "run", lambda *a, **k: calls.append(a) or _Proc())
    res = executor.install_tool(tool)
    assert res["ok"] is False
    assert "invalid tool name" in res["output"]
    assert calls == []


def test_a_plain_package_name_is_still_accepted():
    assert executor.is_valid_tool_name("nmap")
    assert executor.is_valid_tool_name("python3-pip")
    assert executor.is_valid_tool_name("Insecure.Nmap")


def test_windows_winget_hint_is_executed_not_replaced_by_pip(monkeypatch):
    calls = []

    def _spy(cmd, **kwargs):
        calls.append(cmd)
        return _Proc()

    monkeypatch.setattr(executor.sys, "platform", "win32")
    monkeypatch.setattr(executor, "tool_install_hint",
                        lambda tool: "winget install --silent Insecure.Nmap")
    monkeypatch.setattr(executor.subprocess, "run", _spy)

    res = executor.install_tool("nmap")

    assert res["ok"] is True
    assert len(calls) == 1
    assert calls[0].startswith("winget install")
    assert "pip install" not in calls[0]


def test_windows_scoop_hint_is_executed(monkeypatch):
    calls = []

    def _spy(cmd, **kwargs):
        calls.append(cmd)
        return _Proc()

    monkeypatch.setattr(executor.sys, "platform", "win32")
    monkeypatch.setattr(executor, "tool_install_hint",
                        lambda tool: "scoop install nmap")
    monkeypatch.setattr(executor.subprocess, "run", _spy)

    res = executor.install_tool("nmap")

    assert res["ok"] is True
    assert calls[0] == "scoop install nmap"


def test_the_install_endpoint_refuses_an_invalid_name():
    from phantom.api import server

    resp = asyncio.run(server.backend_install_tool(
        _Req({"tool": "../definitely-not-a-tool"})))
    body = json.loads(resp.body.decode("utf-8"))
    assert resp.status == 400
    assert "invalid tool name" in body["error"]


def test_the_toolchain_endpoint_refuses_an_invalid_name():
    from phantom.api import server

    resp = asyncio.run(server.toolchain_post(
        _Req({"tool": "nmap; calc", "confirm": True})))
    body = json.loads(resp.body.decode("utf-8"))
    assert resp.status == 400
    assert body["ok"] is False
