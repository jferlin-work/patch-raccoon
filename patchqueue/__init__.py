"""Offline package vulnerability remediation triage."""

from typing import TYPE_CHECKING

__version__ = "0.6.0"

if TYPE_CHECKING:
    from .api import diagnose as diagnose
    from .inputs import InputError as InputError
    from .pages import Capture as Capture
    from .triage import Policy as Policy

__all__ = ["Capture", "InputError", "Policy", "diagnose"]


def __getattr__(name: str):
    if name == "Capture":
        from .pages import Capture
        globals()[name] = Capture
        return Capture
    if name == "InputError":
        from .inputs import InputError
        globals()[name] = InputError
        return InputError
    if name == "Policy":
        from .triage import Policy
        globals()[name] = Policy
        return Policy
    if name == "diagnose":
        from .api import diagnose
        globals()[name] = diagnose
        return diagnose
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
    return sorted({*globals(), *__all__})
