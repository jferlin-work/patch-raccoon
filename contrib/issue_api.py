"""One-release compatibility alias for the tickets.providers.api module."""

import sys
from .tickets.providers import api as _impl

sys.modules[__name__] = _impl
