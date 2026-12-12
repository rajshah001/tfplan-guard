"""Allow running tfplan-guard via `python -m tfplan_guard`."""

import sys

from tfplan_guard.cli import main

if __name__ == "__main__":
    sys.exit(main())
