"""One-release compatibility alias for the tickets.remediation module."""

import sys
from .tickets import remediation as _impl

sys.modules[__name__] = _impl
