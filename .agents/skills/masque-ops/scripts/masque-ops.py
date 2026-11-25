#!/usr/bin/env python3
"""Safe, deterministic fleet operations for masque-server.

The script deliberately keeps inventory and credentials outside its own files.
Mutating commands require both an exact release tag and an explicit --apply.
"""

from __future__ import annotations

import dataclasses  # noqa: F401
import getpass  # noqa: F401
import os  # noqa: F401
import secrets  # noqa: F401
import subprocess  # noqa: F401
import sys
import time  # noqa: F401
from pathlib import Path

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))
__path__ = [str(_SCRIPTS_DIR / "masque_ops")]

import masque_ops.common as _common  # noqa: E402

_common._FACADE_MODULE = sys.modules[__name__]

from masque_ops.common import *  # noqa: E402,F403
from masque_ops.inventory import *  # noqa: E402,F403
from masque_ops.ssh import *  # noqa: E402,F403
from masque_ops.remote_scripts import *  # noqa: E402,F403
from masque_ops.releases import *  # noqa: E402,F403
from masque_ops.probe import *  # noqa: E402,F403
from masque_ops.state import *  # noqa: E402,F403
from masque_ops.operator import *  # noqa: E402,F403
from masque_ops.cli import *  # noqa: E402,F403


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except OpsError as error:
        print(f"error: {error}", file=sys.stderr)
        raise SystemExit(1)
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        raise SystemExit(130)
