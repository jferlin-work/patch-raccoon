"""One-release compatibility alias for the tickets.apply_io module."""

import sys
from .tickets import apply_io as _impl

sys.modules[__name__] = _impl
