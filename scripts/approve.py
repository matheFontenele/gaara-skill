#!/usr/bin/env python3
"""approve.py — the command a human types to approve one action.

The implementation lives in `approval.py`, which `f2b_guard.py` imports as a
module. This file is only the entry point, so the documented command is short,
memorable and identical on every platform:

    python3 scripts/approve.py /tmp/action.json

It refuses to run when stdin is not an interactive terminal: an agent must not
be able to approve its own action.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import approval  # noqa: E402

if __name__ == "__main__":
    sys.exit(approval.main())
