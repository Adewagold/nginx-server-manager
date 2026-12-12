"""Test configuration.

app.main loads its config at import time, so this must run before any test
imports it. We build a throwaway config from config.yaml.example with a
test-only password and a temporary data directory, and point NSM_CONFIG at it.
"""
import os
import tempfile
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent

_tmp = Path(tempfile.mkdtemp(prefix="nsm-test-"))
_cfg = yaml.safe_load((REPO_ROOT / "config.yaml.example").read_text())
_cfg["admin"]["password"] = "Test-Only-Passw0rd!x9#Q"
_cfg["app"]["secret_key"] = "test-only-secret-key-" + "x" * 32
_cfg["paths"]["data_dir"] = str(_tmp / "data")
(_tmp / "config.yaml").write_text(yaml.safe_dump(_cfg))

os.environ.setdefault("NSM_CONFIG", str(_tmp / "config.yaml"))
