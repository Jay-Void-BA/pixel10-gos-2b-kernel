#!/usr/bin/env python3
"""Verify keys/grapheneos_allowed_signers against pinned official GrapheneOS keys.

GrapheneOS rotated its official OpenSSH signing key from Ed25519 to ECDSA P-521
starting with release 2026120600, publishing a cryptographic rotation proof at
https://grapheneos.org/allowed_signers.ed25519.sig signed by the legacy Ed25519
key under namespace "allowed signers".

Retaining both official lines lets `git tag -v` verify new ECDSA P-521 tags
(>= 2026120600) and legacy Ed25519 tags (<= 2026120400) while failing closed on
any tampering, extra lines, or unexpected principals.
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path

OFFICIAL_ALLOWED_SIGNERS = (
    "contact@grapheneos.org ecdsa-sha2-nistp521 "
    "AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAAFnz739xXfxQWo8zmk"
    "Thz7ZTDoVm+tVR+6CVzeB1Z4WyFNgShqgOyOejb+UqXvfs8XgCteyy3qVKRxeMY4MCMhrgHK"
    "m9da+uK5dw6Vvdu8jgTIObdwYHs2oc1+RWnzIKsg+XlCGdIHwkJ4jIvUWXyFd/oFDtxRbbUS"
    "VTCyg1QtcQyhkw==\n"
    "contact@grapheneos.org ssh-ed25519 "
    "AAAAC3NzaC1lZDI1NTE5AAAAIIUg/m5CoP83b0rfSCzYSVA4cw4ir49io5GPoxbgxdJE\n"
)

EXPECTED_SHA256 = "e961fb1f44a4c069ca44d311a98ebecf2dc7fee39d5485629b8d66ec8bec98b3"
EXPECTED_PRINCIPAL = "contact@grapheneos.org"
EXPECTED_FINGERPRINTS = (
    "SHA256:76bgcCAUVFSZK6VuQm/f1VyzoXGATL7R9ib+b8RIzDc",  # ECDSA P-521 (>= 2026120600)
    "SHA256:AhgHif0mei+9aNyKLfMZBh2yptHdw/aN7Tlh/j2eFwM",  # Ed25519 (<= 2026120400)
)


def verify_allowed_signers(path: str | Path) -> dict:
    file_path = Path(path)
    if not file_path.is_file():
        raise RuntimeError(f"allowed_signers file not found: {file_path}")

    raw_bytes = file_path.read_bytes()
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()

    try:
        decoded = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RuntimeError(f"Non-UTF-8 content in {file_path}: {exc}") from exc

    lines = [ln for ln in decoded.splitlines() if ln.strip()]
    if len(lines) != len(EXPECTED_FINGERPRINTS):
        raise RuntimeError(
            f"Expected {len(EXPECTED_FINGERPRINTS)} key lines in {file_path}, got {len(lines)}"
        )

    for lineno, line in enumerate(lines, 1):
        parts = line.split()
        if len(parts) != 3 or parts[0] != EXPECTED_PRINCIPAL:
            raise RuntimeError(
                f"Unexpected allowed_signers entry on line {lineno} (expected principal {EXPECTED_PRINCIPAL})"
            )

    try:
        proc = subprocess.run(
            ["ssh-keygen", "-lf", str(file_path)],
            check=False,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as exc:
        raise RuntimeError(f"ssh-keygen not found in PATH: {exc}") from exc
    if proc.returncode != 0:
        raise RuntimeError(f"ssh-keygen -lf failed on {file_path}: {proc.stderr.strip()}")

    fingerprints: list[str] = []
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) < 3:
            raise RuntimeError(f"Unexpected ssh-keygen -lf output line: {line!r}")
        fingerprints.append(parts[1])

    if sorted(fingerprints) != sorted(EXPECTED_FINGERPRINTS):
        raise RuntimeError(
            f"Unexpected allowed_signers fingerprints: actual={sorted(fingerprints)} "
            f"expected={sorted(EXPECTED_FINGERPRINTS)}"
        )

    if actual_sha != EXPECTED_SHA256:
        raise RuntimeError(
            f"allowed_signers SHA-256 mismatch: actual={actual_sha} expected={EXPECTED_SHA256}"
        )

    return {
        "sha256": actual_sha,
        "fingerprints": fingerprints,
        "ssh_keygen_output": proc.stdout.strip(),
    }


def main(argv: list[str]) -> int:
    target = argv[1] if len(argv) > 1 else "keys/grapheneos_allowed_signers"
    try:
        res = verify_allowed_signers(target)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(f"[OK] Verified {target} (sha256={res['sha256']})")
    for line in res["ssh_keygen_output"].splitlines():
        print(f"  {line}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
