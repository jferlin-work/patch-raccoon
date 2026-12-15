"""One-release compatibility alias for the tickets.plan module."""

import sys
from .tickets import plan as _impl

if __name__ == "__main__":
    raise SystemExit(_impl.main())

sys.modules[__name__] = _impl
