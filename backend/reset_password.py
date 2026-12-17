"""
Set or reset the dashboard login from inside the container.

    python3 -m backend.reset_password               new random password, printed
    python3 -m backend.reset_password --password X  that password
    python3 -m backend.reset_password --if-unset    only if no login exists yet
                                                    (used by update.sh)

Run it through reset-password.sh, which also restarts the service. From the
Proxmox host: pct exec <CTID> -- bash /opt/gwless/reset-password.sh
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import yaml

from . import auth, paths


def _config_file() -> Path:
    where = [paths.data_file("config.yaml")] if paths.DATA_DIR else [paths.data_file("config.yaml"), Path("config.yaml")]
    for path in where:
        if path.exists():
            return path
    sys.exit(f"No config.yaml found (looked in {' and '.join(str(p.parent) for p in where)}).")


def _save(path: Path, cfg: dict) -> None:
    tmp = path.with_suffix(".yaml.tmp")
    with open(tmp, "w") as f:
        yaml.dump(cfg, f, default_flow_style=False, allow_unicode=True)
    tmp.chmod(0o600)
    tmp.replace(path)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Set or reset the Gwless dashboard login.")
    ap.add_argument("--password", help=f"the new password (at least {auth.MIN_PASSWORD_LENGTH} characters); "
                                       "a random one is made if left out")
    ap.add_argument("--username", help="also change the username")
    ap.add_argument("--if-unset", action="store_true",
                    help="only create a login if there is none yet; otherwise change nothing")
    args = ap.parse_args(argv)

    if os.environ.get("GWLESS_PASSWORD", "").strip() and not args.if_unset:
        sys.exit("The login password is set by GWLESS_PASSWORD (installed by Ansible): change the "
                 "GitHub secret GWLESS_PASSWORD and run the proxmox workflow with Apply instead.")

    path = _config_file()
    with open(path) as f:
        cfg = yaml.safe_load(f) or {}

    if args.if_unset:
        changed, created = auth.ensure_credentials(cfg)
        if changed:
            _save(path, cfg)
        if created:
            user = cfg["app"]["auth_username"]
            auth.write_initial_password(path.parent, user, created)
            print("Gwless now requires a login:")
            print(f"  username: {user}")
            print(f"  password: {created}")
            print(f"(also saved in {path.parent / auth.INITIAL_PASSWORD_FILE})")
        return 0

    if args.password is not None and len(args.password) < auth.MIN_PASSWORD_LENGTH:
        sys.exit(f"The password must be at least {auth.MIN_PASSWORD_LENGTH} characters.")
    password = args.password or auth.new_password()

    auth.ensure_credentials(cfg)
    if args.username:
        cfg["app"]["auth_username"] = args.username.strip()
    auth.set_password(cfg, password)
    _save(path, cfg)
    auth.remove_initial_password(path.parent)

    print("Gwless login reset (all sessions signed out):")
    print(f"  username: {cfg['app']['auth_username']}")
    if args.password is None:
        print(f"  password: {password}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
