"""KacaBox Modular Static & Deep Reverse-Engineering Analyzers."""

import os


def ctf_solvers_enabled() -> bool:
    """Return True only when legacy CTF-specific challenge solvers are explicitly opted in.

    In default production SOC mode this returns False so scans remain fast,
    deterministic, and strictly focused on real-world malware intelligence.
    """
    return os.getenv("KACABOX_ENABLE_CTF_SOLVERS", "").strip().lower() in ("1", "true", "yes")
