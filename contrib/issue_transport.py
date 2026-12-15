"""One-release compatibility alias for the tickets.providers.transport module."""

import sys
from .tickets.providers import transport as _impl

sys.modules[__name__] = _impl
