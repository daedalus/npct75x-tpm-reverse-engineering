#!/usr/bin/env python3
"""Recover a wedged NPCT75x TPM with one S3 suspend/resume cycle.

Thin shim: the implementation lives in ``tpm_re/recover.py`` (see also
``python3 -m tpm_re recover``).  This file only bootstraps ``sys.path`` so
the historical invocation keeps working::

    sudo python3 tools/tpm_recover.py              # probe, then S3 if wedged
    python3 tools/tpm_recover.py --check-only      # probe only, no root needed
    sudo python3 tools/tpm_recover.py --force      # S3 even if currently healthy
    sudo python3 tools/tpm_recover.py --dry-run    # show steps, do not suspend
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tpm_re.recover import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
