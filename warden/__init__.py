"""Warden — deterministic security & policy checks with an OpenMinion verdict agent.

The deterministic layer (``warden.checks``) is pure Python with zero third-party
dependencies and no network or secrets. The agent layer (``warden.agent``) uses the
OpenMinion 0.1 Python SDK for tool-calling, structured output, sessions and run
inspection.
"""

__version__ = "0.1.0"