"""Allow ``python -m driftfix_check``."""

from __future__ import annotations

import sys

from driftfix_check.cli import main

if __name__ == "__main__":
    sys.exit(main())
