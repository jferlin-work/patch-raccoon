"""One-release compatibility alias for the tickets.lifecycle module."""

import sys
from .tickets import lifecycle as _impl

sys.modules[__name__] = _impl
