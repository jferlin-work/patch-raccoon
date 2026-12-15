"""One-release compatibility alias for the tickets.privacy module."""

import sys
from .tickets import privacy as _impl

sys.modules[__name__] = _impl
