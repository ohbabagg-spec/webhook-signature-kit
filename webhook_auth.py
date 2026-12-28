"""Zero-dependency HMAC-SHA256 webhook signer and verifier with replay protection."""

from __future__ import annotations

import hashlib
import hmac
import time


def _to_bytes(value: bytes | str) -> bytes:
    return value if isinstance(value, bytes) else value.encode("utf-8")


def sign_webhook(
    payload: bytes | str,
    secret: str,
    *,
    timestamp: int | None = None,
) -> str:
    """Create a signature header formatted as `t=<unix>,v1=<hex_hmac>`."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    signed_payload = f"{ts}.".encode("utf-8") + _to_bytes(payload)
    digest = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return f"t={ts},v1={digest}"


def parse_signature_header(header: str) -> tuple[int, list[str]]:
    """Parse timestamp and one or more v1 signatures from header value."""
    timestamp: int | None = None
    signatures: list[str] = []
    for part in header.split(","):
        if "=" not in part:
            continue
        key, val = part.split("=", 1)
        key = key.strip()
        val = val.strip()
        if key == "t" and val.isdigit():
            timestamp = int(val)
        elif key == "v1" and val:
            signatures.append(val)
    if timestamp is None or not signatures:
        raise ValueError("Invalid webhook signature header format.")
    return timestamp, signatures


def verify_webhook(
    payload: bytes | str,
    header: str,
    secret: str,
    *,
    tolerance_seconds: int = 300,
    now: int | None = None,
) -> bool:
    """Verify HMAC-SHA256 signature and timestamp freshness in constant time."""
    try:
        ts, candidate_sigs = parse_signature_header(header)
    except ValueError:
        return False

    current = int(time.time()) if now is None else int(now)
    if tolerance_seconds >= 0 and abs(current - ts) > tolerance_seconds:
        return False

    expected_header = sign_webhook(payload, secret, timestamp=ts)
    expected_sig = expected_header.split("v1=", 1)[1]
    return any(hmac.compare_digest(expected_sig, sig) for sig in candidate_sigs)


def _selftest() -> None:
    body = b'{"event":"invoice.paid","id":"evt_123"}'
    secret = "whsec_demo_secret"
    now = 1735390000
    sig = sign_webhook(body, secret, timestamp=now)
    assert verify_webhook(body, sig, secret, tolerance_seconds=300, now=now + 30)
    assert not verify_webhook(body + b" ", sig, secret, now=now)
    assert not verify_webhook(body, sig, "wrong_secret", now=now)
    assert not verify_webhook(body, sig, secret, tolerance_seconds=300, now=now + 999)
    print("OK: Python webhook signature self-tests passed.")


if __name__ == "__main__":
    _selftest()
