"""Dependency-free helpers for reporting failure types without leaking text.

Provider exceptions carry response bodies, prompts, and sometimes credentials.
Warden never persists or prints those messages, so every failure is reported
as a bounded exception *type name* only.
"""

from __future__ import annotations

import re

_MAX_TYPE_LENGTH = 80
_OUTPUT_VALIDATION_ERROR = "AgentOutputValidationError"


def safe_exception_type(exc: BaseException) -> str:
    """Return a bounded exception type name for logs, quirks, and stderr.

    The ``__cause__`` chain is walked to the root cause so provider errors
    are named precisely (``ConnectionError``, ``TimeoutError``, ...). The walk
    stops at OpenMinion's structured-output error: its chained Pydantic error
    only reports "invalid JSON" and can echo provider output verbatim, while
    the SDK error names the actual failure mode.
    """

    candidate = exc
    seen: set[int] = set()
    while id(candidate) not in seen:
        seen.add(id(candidate))
        if type(candidate).__name__ == _OUTPUT_VALIDATION_ERROR:
            break
        cause = candidate.__cause__
        if cause is None:
            break
        candidate = cause
    sanitized = re.sub(r"[^A-Za-z0-9_.-]", "_", type(candidate).__name__)
    return sanitized[:_MAX_TYPE_LENGTH] or "Exception"
