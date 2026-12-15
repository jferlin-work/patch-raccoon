"""Grouped ticket workflow: plan locally, preview exact fields, then explicitly apply.

The per-action workflow in observations uses a different plan and ledger rules.
The two commands must not accept each other's approvals.
"""

from importlib import import_module

# Preserve the original per-action injection point for offline provider fakes.
from .providers.api import IssueAPI as IssueAPI

__all__ = ("plan", "preview", "apply")

# One-release bridge for callers of the original contrib.tickets module.
_OBSERVATIONS = {
    "STEPS", "FORMAT", "EVIDENCE_FORMAT", "DeliveryError", "SetupError", "uses_evidence",
    "make_plan", "validate_plan", "choose_targets", "digest", "observation", "receipt_lines",
    "ledger", "check_prior_github_ledger", "pin_github_locator", "enterprise_origin",
    "pin_enterprise_locator", "bind_project", "deliver_action", "sync", "reconcile", "main",
}


def __getattr__(name):
    # Setup imports the provider definitions. Defer commands that import setup
    # until the requested workflow is selected, avoiding a circular import.
    if name in __all__:
        return import_module("." + name, __name__)
    if name in _OBSERVATIONS:
        return getattr(import_module(".observations", __name__), name)
    raise AttributeError(name)
