"""Operator-only account provisioning command.

Run from the repository root:
    uv run --env-file .env python -m zyron_api.persistence.provision_user \
        --email admin@example.com --display-name "Z-yron Admin" --role owner

There is deliberately no public self-registration endpoint. The password is read
interactively and never accepted as a command-line argument or written to logs.
"""
from __future__ import annotations

import argparse
import asyncio
from getpass import getpass

from zyron_api.auth.rbac import Role
from zyron_api.persistence.users import DuplicateUserError, create_user


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Provision a Z-yron account (operator only)")
    parser.add_argument("--email", required=True)
    parser.add_argument("--display-name", required=True)
    parser.add_argument("--role", choices=[role.value for role in Role], default=Role.VIEWER.value)
    return parser


async def _run() -> None:
    args = _parser().parse_args()
    password = getpass("New account password (minimum 12 characters): ")
    confirmation = getpass("Confirm password: ")
    if password != confirmation:
        raise SystemExit("Passwords do not match.")
    try:
        user_id = await create_user(
            email=args.email,
            display_name=args.display_name,
            password=password,
            role=Role(args.role),
        )
    except DuplicateUserError as exc:
        raise SystemExit(str(exc)) from None
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    print(f"Created {args.role} account: {user_id}")


if __name__ == "__main__":
    asyncio.run(_run())
