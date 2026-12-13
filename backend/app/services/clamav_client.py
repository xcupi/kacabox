import socket
import struct
from typing import Any

from app.core.config import get_settings


def scan_bytes_clamav(
    data: bytes,
    host: str | None = None,
    port: int | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Pure-Python TCP INSTREAM client for local clamd container (no external binary dependency)."""
    settings = get_settings()
    if not settings.CLAMAV_ENABLED and host is None:
        return {"enabled": False, "infected": False, "signature": None}

    target_host = host or settings.CLAMAV_HOST
    target_port = port or settings.CLAMAV_PORT

    try:
        with socket.create_connection((target_host, target_port), timeout=timeout) as sock:
            sock.sendall(b"zINSTREAM\x00")
            chunk_size = 65536
            mv = memoryview(data)
            for offset in range(0, len(data), chunk_size):
                chunk = mv[offset : offset + chunk_size]
                sock.sendall(struct.pack("!I", len(chunk)))
                sock.sendall(chunk)
            sock.sendall(struct.pack("!I", 0))

            response = b""
            while True:
                part = sock.recv(4096)
                if not part:
                    break
                response += part
                if b"\x00" in part or b"\n" in part:
                    break

        text = response.decode("utf-8", errors="replace").strip("\x00\r\n ")
        if "FOUND" in text:
            # Format: "stream: Win.Trojan.Agent-1234 FOUND"
            sig = text.split(":", 1)[-1].replace("FOUND", "").strip()
            return {"enabled": True, "infected": True, "signature": sig, "raw": text}
        return {"enabled": True, "infected": False, "signature": None, "raw": text}
    except Exception as exc:
        return {"enabled": True, "infected": False, "signature": None, "error": str(exc)}


def ping_clamav(host: str | None = None, port: int | None = None, timeout: float = 2.0) -> dict[str, Any]:
    settings = get_settings()
    if not settings.CLAMAV_ENABLED and host is None:
        return {"enabled": False, "ok": False, "status": "disabled"}

    target_host = host or settings.CLAMAV_HOST
    target_port = port or settings.CLAMAV_PORT
    try:
        with socket.create_connection((target_host, target_port), timeout=timeout) as sock:
            sock.sendall(b"zPING\x00")
            resp = sock.recv(64).decode("utf-8", errors="replace").strip("\x00\r\n ")
            return {"enabled": True, "ok": resp == "PONG", "status": resp}
    except Exception as exc:
        return {"enabled": True, "ok": False, "status": str(exc)}
