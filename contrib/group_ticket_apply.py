"""One-release compatibility alias for the tickets.apply module."""

import sys
from .tickets import apply as _impl

if __name__ == "__main__":
    raise SystemExit(_impl.main())

sys.modules[__name__] = _impl
