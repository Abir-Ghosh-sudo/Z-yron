"""Create local Docker secret files for the isolated evidence verifier.

Run once on the deployment host. Generated files are never printed or committed.
"""
from __future__ import annotations

import os
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SECRET_DIR = ROOT / "secrets"


def write_secret(path: Path, value: str) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(value + "\n")


def main() -> None:
    SECRET_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    key_path = SECRET_DIR / "evidence-hmac-key"
    token_path = SECRET_DIR / "evidence-verifier-service-token"
    write_secret(key_path, secrets.token_urlsafe(48))
    try:
        write_secret(token_path, secrets.token_urlsafe(48))
    except FileExistsError:
        key_path.unlink(missing_ok=True)
        raise
    print("Created verifier secret files with owner-only permissions.")
    print("Set ZYRON_EVIDENCE_VERIFIER_IDS=staging-verifier-1 in the deployment environment.")
    print("Keep both files out of Git and back them up only in your secret manager.")


if __name__ == "__main__":
    main()
