"""What happened once an action the gate let through ran: ended well, or the class of its error.

The class is read from what the channel returns, never interpreted by a model: the exit code, the HTTP status, a
timeout, an interruption, a refusal. The same report always gets the same class. Used by the agent's side after a
tool call, and by the service that keeps the outcomes.

Classes, the first that applies wins:
  ok           the action ended well
  interrupted  stopped by the person or the runtime before it ended
  timeout      the channel says it timed out (exit 124, HTTP 408 or 504, "timed out" in the error)
  refused      not allowed (exit 126, HTTP 401, 403 or 407, a denial or permission error)
  not_found    what it names is not there (exit 127, HTTP 404 or 410, "no such file", "does not exist", "not found")
  http_4xx     another HTTP status from 400 to 499
  http_5xx     an HTTP status from 500 to 599
  exit_nonzero another exit code that is not 0
  error        an error the channel reports without any of the above
"""
from __future__ import annotations

import re

CLASSES = ("ok", "interrupted", "timeout", "refused", "not_found", "http_4xx", "http_5xx", "exit_nonzero", "error")

_EXIT_IN_TEXT = re.compile(r"\bexit(?:ed with)? (?:code|status)[: ]+(-?\d+)", re.I)
_HTTP_IN_TEXT = re.compile(r"\b(?:status(?: code)?[: ]+|HTTP[ /]?(?:\d\.\d )?)([1-5]\d\d)\b", re.I)
_TIMEOUT = re.compile(r"timed out|timeout", re.I)
_REFUSED = re.compile(r"permission denied|access denied|\bdenied\b|not permitted|forbidden|unauthori[sz]ed|"
                      r"user rejected|rejected by|was blocked", re.I)
_NOT_FOUND = re.compile(r"no such file|does not exist|not found|enoent|cannot find", re.I)
_EXIT_KEYS = ("exit_code", "exitCode", "returnCode", "returncode")
_HTTP_KEYS = ("status", "status_code", "statusCode", "http_status")


def _int(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and re.fullmatch(r"-?\d{1,4}", v.strip()):
        return int(v)
    return None


def classify(*, exit_code=None, http_status=None, timed_out=False, interrupted=False, refused=False, error=None):
    """The class of one outcome from what the channel reported. `error`: the error text the channel returned, or True
    when it reported an error without text; None or "" when it reported none."""
    err = error if isinstance(error, str) else ""
    has_error = bool(error)
    if interrupted:
        return "interrupted"
    if timed_out or exit_code == 124 or http_status in (408, 504) or (has_error and _TIMEOUT.search(err)):
        return "timeout"
    if refused or exit_code == 126 or http_status in (401, 403, 407) or (has_error and _REFUSED.search(err)):
        return "refused"
    if exit_code == 127 or http_status in (404, 410) or (has_error and _NOT_FOUND.search(err)):
        return "not_found"
    if http_status is not None and 400 <= http_status <= 499:
        return "http_4xx"
    if http_status is not None and 500 <= http_status <= 599:
        return "http_5xx"
    if exit_code not in (None, 0):
        return "exit_nonzero"
    if has_error:
        return "error"
    return "ok"


def of_claude_code(event: dict) -> dict:
    """The outcome of one Claude Code tool call from its PostToolUse or PostToolUseFailure event: `ok`, `error` (the
    class), and `exit`, `http`, `interrupted` when the channel reported them. No content of the output is kept."""
    name = event.get("hook_event_name")
    tool = str(event.get("tool_name") or "")
    tr = event.get("tool_response")
    err = event.get("error") if name == "PostToolUseFailure" else None
    if name == "PostToolUseFailure" and not err:
        err = True                                  # a failure without text is still a failure
    exit_code = http = None
    interrupted = bool(event.get("is_interrupt"))
    if isinstance(tr, dict):
        exit_code = next((_int(tr[k]) for k in _EXIT_KEYS if _int(tr.get(k)) is not None), None)
        if tool == "WebFetch" and _int(tr.get("code")) is not None:
            http = _int(tr.get("code"))             # WebFetch reports the HTTP status as `code`
        elif tool != "WebFetch" and exit_code is None and _int(tr.get("code")) is not None:
            exit_code = _int(tr.get("code"))
        http = http if http is not None else next((_int(tr[k]) for k in _HTTP_KEYS if _int(tr.get(k)) is not None), None)
        interrupted = interrupted or tr.get("interrupted") is True
        if not err and (tr.get("is_error") is True or (isinstance(tr.get("error"), str) and tr["error"].strip())):
            err = tr.get("error") if isinstance(tr.get("error"), str) else True
    if isinstance(err, str):
        if exit_code is None:
            m = _EXIT_IN_TEXT.search(err)
            exit_code = int(m.group(1)) if m else None
        if http is None:
            m = _HTTP_IN_TEXT.search(err)
            http = int(m.group(1)) if m else None
    if http is not None and http < 400 and not err:
        http_for_class = None                       # a 2xx or 3xx is not an error
    else:
        http_for_class = http if http is not None and http >= 400 else None
    cls = classify(exit_code=exit_code, http_status=http_for_class, interrupted=interrupted, error=err)
    out = {"ok": cls == "ok", "error": "" if cls == "ok" else cls}
    if exit_code is not None:
        out["exit"] = exit_code
    if http is not None:
        out["http"] = http
    if interrupted or isinstance(event.get("is_interrupt"), bool) or (isinstance(tr, dict) and
                                                                         isinstance(tr.get("interrupted"), bool)):
        out["interrupted"] = interrupted
    return out
