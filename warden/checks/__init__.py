"""Deterministic, pure-Python security & policy checks.

Nothing in this package imports OpenMinion, pydantic, or any third-party
package, and nothing here touches the network or reads secrets. That makes the
whole check layer reproducible with a bare ``python3`` interpreter.
"""

from .compose import run_checks

__all__ = ["run_checks"]