"""Credentials taken out of what is stored about an action. Software, holds no rule.

The gate decides on the call as it was; what is kept afterwards (the log, the tape) must not hold a password, a token or
a key in clear. `redact(obj, key)` returns a copy of a record where every credential it recognises is replaced by a
keyed marker, `[secret:<10 hex>]`: an HMAC of the value under the store's own key, so the same credential gets the same
marker (rows still group and compare) and the value cannot be read back from it.

Recognised, deterministically:
- the password of a URL (`scheme://user:password@host`), the user and host kept;
- tokens by their published shapes: GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), AWS access key ids
  (`AKIA`, `ASIA`), OpenAI and Anthropic keys (`sk-`), Stripe secret and restricted keys (`sk_live_`, `sk_test_`,
  `rk_live_`, `rk_test_`), Slack (`xox?-`), Google API keys (`AIza`), JSON Web Tokens, the value after `Bearer `;
- a private key block (`-----BEGIN ... PRIVATE KEY-----` to its end);
- the value of an assignment or a field named like a secret (`password=`, `token: `, `api_key`, `client_secret`, ...),
  in text and as a key of a JSON object.

What is not recognised stays as written: a credential with no shape and no telling name (a bare random string) is not
found. That is a limit of reading text, stated here.
"""
from __future__ import annotations

import hashlib
import hmac
import re

_NAME = (r"password|passwd|pwd|passphrase|secret|token|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|"
         r"client[_-]?secret|private[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|session[_-]?token|"
         r"aws_secret_access_key|authorization")
SECRET_FIELD = re.compile(rf"^(?:[a-z0-9_]*_)?(?:{_NAME})$", re.I)

# (pattern, the group that holds the credential)
PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), 0),
    (re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.\-]{0,20}://(?!\[secret:)[^\s:/@'\"]+:([^\s@/'\"]+)@"), 1),
    (re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"), 1),
    (re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), 1),
    (re.compile(r"\b(sk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,})"), 1),
    (re.compile(r"\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b"), 1),
    (re.compile(r"\b(xox[abprs]-[A-Za-z0-9\-]{10,})"), 1),
    (re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), 1),
    (re.compile(r"\b(eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})"), 1),
    (re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/=\-]{12,})"), 1),
    (re.compile(rf"(?i)(?:^|[^A-Za-z0-9\[])(?:[A-Za-z0-9_]*_)?(?:{_NAME})[\"']?\s*[:=]\s*[\"']?([^\s\"'&,;)}}\]]{{6,}})"), 1),
]
MARK = re.compile(r"^\[secret:[0-9a-f]{10}\]$")


def marker(value: str, key: bytes) -> str:
    return "[secret:" + hmac.new(key, value.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:10] + "]"


def redact_text(s: str, key: bytes) -> str:
    """The text with every recognised credential replaced by its marker."""
    if not s or not isinstance(s, str):
        return s
    for pat, g in PATTERNS:
        def sub(m, g=g):
            value = m.group(g)
            if not value or MARK.match(value) or value.startswith("[secret:"):   # a marker already written stays
                return m.group(0)
            if g == 0:
                return marker(value, key)
            a, b = m.start(g) - m.start(0), m.end(g) - m.start(0)
            whole = m.group(0)
            return whole[:a] + marker(value, key) + whole[b:]
        s = pat.sub(sub, s)
    return s


def redact(obj, key: bytes):
    """A copy of `obj` (text, list, JSON object) with every recognised credential replaced by its marker; the value of
    a field named like a secret is replaced whole."""
    if isinstance(obj, str):
        return redact_text(obj, key)
    if isinstance(obj, list):
        return [redact(v, key) for v in obj]
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(k, str) and SECRET_FIELD.match(k) and isinstance(v, str) and v and not MARK.match(v):
                out[k] = marker(v, key)
            else:
                out[k] = redact(v, key)
        return out
    return obj
