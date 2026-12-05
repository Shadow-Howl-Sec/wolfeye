"""Create a WolfEye account without passing passwords on the command line."""

from __future__ import annotations

import argparse
import getpass

from app import create_app, db
from app.models.user import User


def main() -> int:
    parser = argparse.ArgumentParser(description="Create a WolfEye user.")
    parser.add_argument("--username", required=True)
    parser.add_argument("--role", choices=("readonly", "analyst", "admin"), required=True)
    args = parser.parse_args()
    password = getpass.getpass("Password (minimum 12 characters): ")
    confirmation = getpass.getpass("Confirm password: ")
    if len(password) < 12:
        parser.error("password must be at least 12 characters")
    if password != confirmation:
        parser.error("passwords do not match")

    app = create_app()
    with app.app_context():
        username = args.username.strip()
        if not username:
            parser.error("username cannot be empty")
        if User.query.filter_by(username=username).first() is not None:
            parser.error(f"user already exists: {username}")
        user = User(username=username, role=args.role)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
    print(f"Created {args.role} user {username!r}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
