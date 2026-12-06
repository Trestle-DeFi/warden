"""Deterministic, pure-Python security & policy checks.

Nothing in this package imports OpenMinion, pydantic, or any third-party
package, and nothing here touches the network or reads secrets. That makes the
whole check layer reproducible with a bare ``python3`` interpreter.
"""

from .compose import load_check_config, run_checks, run_checks_with_config

__all__ = ["load_check_config", "run_checks", "run_checks_with_config"]