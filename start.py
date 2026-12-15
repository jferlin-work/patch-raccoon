"""Checkout compatibility entry point. Installed operators use patch-raccoon."""

import sys

if __name__ == "__main__":
    sys.dont_write_bytecode = True  # Keep a fresh checkout clean across demos, plans and runs.

from contrib.starter import main

if __name__ == "__main__":
    raise SystemExit(main())
