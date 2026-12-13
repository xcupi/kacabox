"""Pytest bootstrap: configure isolated temp SQLite/storage & test admin credentials before app import."""

import os
import tempfile

_tmp = tempfile.mkdtemp(prefix="kacabox_pytest_")
os.environ.setdefault("DATABASE_URL", f"sqlite:///{_tmp}/test.db")
os.environ.setdefault("STORAGE_BACKEND", "local")
os.environ.setdefault("LOCAL_STORAGE_DIR", f"{_tmp}/storage")
os.environ.setdefault("BOOTSTRAP_ADMIN_EMAIL", "admin@soc.local")
os.environ.setdefault("BOOTSTRAP_ADMIN_PASSWORD", "TestAdminPass123!")
