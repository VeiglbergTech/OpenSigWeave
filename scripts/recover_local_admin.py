"""Emergency local administrator password recovery inside the application container.

This is NOT a network endpoint, browser reset token or host installer step.
Requires interactive access to the already-running OpenSigWeave container.
Do not pass passwords in CLI arguments, environment variables or logs.
"""
from __future__ import annotations

import argparse
import getpass
import hmac
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(1, str(ROOT / "src"))


def reset_local_admin(session_factory, password: str, confirmation: str) -> str:
    """Rotate only a previously provisioned web administrator, never create one."""
    from auth_config import hash_local_admin_password
    from models import LocalAdminDB

    if not isinstance(password, str) or not hmac.compare_digest(
            password.encode("utf-8"), confirmation.encode("utf-8")):
        raise ValueError("Administrator passwords differ")
    new_hash = hash_local_admin_password(password)
    with session_factory() as session:
        try:
            account = session.get(LocalAdminDB, 1, with_for_update=True)
            if account is None:
                raise ValueError("No web-provisioned administrator to recover")
            account.password_hash = new_hash
            session.commit()
            return account.email
        except BaseException:
            session.rollback()
            raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline web administrator password recovery")
    parser.add_argument("--confirm-offline", action="store_true",
                        help="Acknowledge this is a privileged, interactive Docker console operation")
    args = parser.parse_args(argv)
    if not args.confirm_offline:
        parser.error("Use --confirm-offline only on an authorized, isolated host console")
    if not sys.stdin.isatty():
        parser.error("Interactive terminal required; never pass passwords via pipe or shell history")
    try:
        # Import database only after the terminal checks. No default administrator
        # may be created by this command, and no existing .env secrets change.
        from database import SessionLocal
        password = getpass.getpass("New local administrator password: ")
        confirmation = getpass.getpass("Confirm new password: ")
        email = reset_local_admin(SessionLocal, password, confirmation)
    except (ValueError, OSError) as exc:
        # Do not log account input, passwords, SQL parameters or tracebacks.
        print("Local administrator recovery refused: " + type(exc).__name__,
              file=sys.stderr)
        return 1
    print("Web administrator password updated for " + email +
          ". Existing signed browser sessions may remain valid until expiry.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
