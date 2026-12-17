"""Local PGP/GPG signature verification helper (uses system gpg binary)."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class GpgVerificationResult:
    """Parsed outcome of `gpg --verify`."""

    valid: bool
    status: str  # "GOOD_SIG", "BAD_SIG", "NO_PUBKEY", "EXPIRED_KEY", "REVOKED_KEY", "NO_GPG", "ERROR"
    summary: str
    key_id: str = ""
    signer: str = ""
    fingerprint: str = ""


def is_gpg_available() -> bool:
    """Return True if a `gpg` executable is available on PATH."""
    return shutil.which("gpg") is not None


def parse_gpg_status(status_output: str, returncode: int) -> GpgVerificationResult:
    """Parse machine-readable `gpg --status-fd=1` output lines."""
    good_sig = False
    bad_sig = False
    no_pubkey = False
    expired_key = False
    revoked_key = False
    err_sig = False
    key_id = ""
    signer = ""
    fingerprint = ""

    for line in status_output.splitlines():
        if not line.startswith("[GNUPG:] "):
            continue
        parts = line[len("[GNUPG:] ") :].split(" ", 2)
        tag = parts[0]
        if tag == "GOODSIG" and len(parts) >= 2:
            good_sig = True
            key_id = parts[1]
            signer = parts[2].strip() if len(parts) > 2 else ""
        elif tag == "BADSIG" and len(parts) >= 2:
            bad_sig = True
            key_id = parts[1]
            signer = parts[2].strip() if len(parts) > 2 else ""
        elif tag == "EXPKEYSIG" and len(parts) >= 2:
            expired_key = True
            key_id = parts[1]
            signer = parts[2].strip() if len(parts) > 2 else ""
        elif tag == "REVKEYSIG" and len(parts) >= 2:
            revoked_key = True
            key_id = parts[1]
            signer = parts[2].strip() if len(parts) > 2 else ""
        elif tag == "NO_PUBKEY" and len(parts) >= 2:
            no_pubkey = True
            key_id = parts[1]
        elif tag == "ERRSIG" and len(parts) >= 2:
            err_sig = True
            if not key_id:
                key_id = parts[1]
        elif tag == "VALIDSIG" and len(parts) >= 2:
            fingerprint = parts[1]

    if revoked_key:
        return GpgVerificationResult(
            valid=False,
            status="REVOKED_KEY",
            summary=f"Signature made by REVOKED key {key_id} ({signer})".strip(),
            key_id=key_id,
            signer=signer,
            fingerprint=fingerprint,
        )
    if expired_key:
        return GpgVerificationResult(
            valid=False,
            status="EXPIRED_KEY",
            summary=f"Signature valid cryptographically, but signing key {key_id} is EXPIRED ({signer})".strip(),
            key_id=key_id,
            signer=signer,
            fingerprint=fingerprint,
        )
    if bad_sig:
        return GpgVerificationResult(
            valid=False,
            status="BAD_SIG",
            summary=f"BAD signature (tampered or mismatched file) for key {key_id}".strip(),
            key_id=key_id,
            signer=signer,
            fingerprint=fingerprint,
        )
    if no_pubkey:
        return GpgVerificationResult(
            valid=False,
            status="NO_PUBKEY",
            summary=f"Public key {key_id} not found in local keyring (import signer key first)",
            key_id=key_id,
        )
    if good_sig and returncode == 0 and not err_sig:
        label = signer or key_id
        return GpgVerificationResult(
            valid=True,
            status="GOOD_SIG",
            summary=f"GOOD GPG signature from {label}",
            key_id=key_id,
            signer=signer,
            fingerprint=fingerprint,
        )
    return GpgVerificationResult(
        valid=False,
        status="ERROR",
        summary=f"GPG verification failed (exit code {returncode})",
        key_id=key_id,
        signer=signer,
        fingerprint=fingerprint,
    )


def verify_gpg_signature(
    signature_path: str | Path,
    target_path: str | Path | None = None,
    timeout: float = 15.0,
) -> GpgVerificationResult:
    """Verify a detached (.sig/.asc) or inline-signed file using local `gpg`."""
    gpg_bin = shutil.which("gpg")
    if not gpg_bin:
        return GpgVerificationResult(
            valid=False,
            status="NO_GPG",
            summary="`gpg` executable not found. Install GnuPG (Linux: gnupg, Windows: Gpg4win).",
        )

    sig = Path(signature_path)
    if not sig.is_file():
        raise FileNotFoundError(f"Signature file not found: {sig}")

    cmd = [gpg_bin, "--batch", "--status-fd=1", "--verify", "--", str(sig)]
    if target_path is not None:
        target = Path(target_path)
        if not target.is_file():
            raise FileNotFoundError(f"Target file not found: {target}")
        cmd.append(str(target))

    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    return parse_gpg_status(proc.stdout, proc.returncode)
