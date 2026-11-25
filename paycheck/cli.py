"""``paycheck`` command-line interface (entry point ``paycheck = paycheck.cli:main``).

Commands
--------
``db bootstrap-roles``            create the cluster roles (admin DSN from ``PAYCHECK_ADMIN_DSN[_FILE]``)
``db migrate``                    apply migrations + sync reference data as ``paycheck_owner`` (admin DSN)
``db set-role-password``          set the password of ``paycheck_app`` / ``paycheck_auditor`` (admin DSN)
``user create``                   create a user (e.g. the first SYSTEM_ADMIN); password via ``--password-file``
                                  or an interactive prompt (never a command-line argument: it would leak through
                                  the process list and shell history). The user must change it at first login.
``user reset-password``           break-glass reset to a temporary password the user must change at next login
                                  (sessions and the approval signing key are revoked; the authenticator is kept)
``audit verify``                  full chain/checkpoint/witness verification; exit status 3 on any problem
``audit checkpoint``              sign the committed head now (schedule it to bound the window of vulnerability)
``keys generate-root``            new root key entry ``<id>:<base64>`` for ``PAYCHECK_ROOT_KEYS``
``keys generate-model-signing``   Ed25519 model-signing key pair: PKCS#8 PEM private key written 0600 (never
                                  overwrites), base64 raw public key printed for ``PAYCHECK_MODEL_PUBLIC_KEY``

Exit status: 0 success, 1 operational error, 2 usage error (argparse), 3 integrity problem found.

Extending
---------
Other components register commands without editing this module's internals: add the module to
:data:`EXTENSION_MODULES` (one line) and give it a ``register(registry)`` function::

    # paycheck/ledger/cli.py
    from paycheck.cli import CommandRegistry

    def register(registry: CommandRegistry) -> None:
        registry.group("retention", "Retention schedule")

        @registry.command("retention", "run", help="apply the retention schedule",
                          configure=lambda p: p.add_argument("--dry-run", action="store_true"))
        def retention_run(args, ctx) -> int:
            settings = ctx.settings()     # Settings from the environment
            ...
            return 0

The same pattern serves ``seed`` (``registry.command("seed", help=...)``) and ``replay``.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import importlib
import json
import os
import secrets
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

from paycheck.config import Settings, settings_from_env
from paycheck.contracts import Role
from paycheck.errors import PayCheckError

EXTENSION_MODULES: tuple[str, ...] = ("paycheck.retention.cli", "paycheck.replay.cli")

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_INTEGRITY = 3

Handler = Callable[[argparse.Namespace, "CliContext"], int]
Configure = Callable[[argparse.ArgumentParser], None]


@dataclass
class CliContext:
    """Lazily built shared resources for a command run (settings, database, security core)."""

    settings_factory: Callable[[], Settings] = settings_from_env
    stdout: TextIO = field(default_factory=lambda: sys.stdout)
    stderr: TextIO = field(default_factory=lambda: sys.stderr)
    _settings: Settings | None = None
    _core: Any = None

    def settings(self) -> Settings:
        if self._settings is None:
            self._settings = self.settings_factory()
        return self._settings

    def core(self) -> Any:
        """The :class:`~paycheck.auth.core.SecurityCore` over the application database role."""
        if self._core is None:
            from paycheck.auth.core import SecurityCore
            from paycheck.db import Database

            settings = self.settings()
            self._core = SecurityCore.build(settings, Database(settings.database_url, min_size=1, max_size=2))
        return self._core

    def close(self) -> None:
        if self._core is not None:
            self._core.database.close()
            self._core = None

    def out(self, text: str) -> None:
        print(text, file=self.stdout)

    def err(self, text: str) -> None:
        print(text, file=self.stderr)


@dataclass(frozen=True)
class Command:
    path: tuple[str, ...]
    help: str
    handler: Handler
    configure: Configure | None = None


class CommandRegistry:
    """Holds commands keyed by their path (``("audit", "verify")``) and builds the argparse tree."""

    def __init__(self) -> None:
        self._commands: dict[tuple[str, ...], Command] = {}
        self._groups: dict[str, str] = {}

    def group(self, name: str, help: str) -> None:
        self._groups.setdefault(name, help)

    def command(self, *path: str, help: str, configure: Configure | None = None) -> Callable[[Handler], Handler]:
        if not 1 <= len(path) <= 2:
            raise ValueError("commands are 'name' or 'group name'")

        def decorator(handler: Handler) -> Handler:
            if path in self._commands:
                raise ValueError(f"command {' '.join(path)!r} registered twice")
            if len(path) == 2:
                self.group(path[0], f"{path[0]} commands")
            self._commands[path] = Command(path, help, handler, configure)
            return handler

        return decorator

    def build_parser(self) -> argparse.ArgumentParser:
        parser = argparse.ArgumentParser(prog="paycheck", description="PayCheck operations CLI")
        top = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
        groups: dict[str, Any] = {}
        for path, command in sorted(self._commands.items()):
            if len(path) == 1:
                sub = top.add_parser(path[0], help=command.help)
            else:
                if path[0] not in groups:
                    group_parser = top.add_parser(path[0], help=self._groups.get(path[0], ""))
                    groups[path[0]] = group_parser.add_subparsers(dest="subcommand", required=True, metavar="SUBCOMMAND")
                sub = groups[path[0]].add_parser(path[1], help=command.help)
            if command.configure is not None:
                command.configure(sub)
            sub.set_defaults(_handler=command.handler)
        return parser


# ===================================================================================== helpers
def _admin_dsn() -> str:
    path = os.environ.get("PAYCHECK_ADMIN_DSN_FILE")
    if path:
        return Path(path).read_text(encoding="utf-8").strip()
    dsn = os.environ.get("PAYCHECK_ADMIN_DSN")
    if not dsn:
        raise PayCheckError("Set PAYCHECK_ADMIN_DSN (or PAYCHECK_ADMIN_DSN_FILE) to a superuser / CREATEROLE DSN.")
    return dsn


def _read_secret_file(path: Path, ctx: CliContext) -> str:
    mode = path.stat().st_mode
    if mode & 0o077:
        ctx.err(f"warning: {path} is readable by group/others; restrict it with chmod 600")
    value = path.read_text(encoding="utf-8").rstrip("\r\n")
    if not value:
        raise PayCheckError("The password file is empty.")
    return value


def _prompt_secret(label: str) -> str:
    first = getpass.getpass(f"{label}: ")
    second = getpass.getpass(f"Repeat {label.lower()}: ")
    if first != second:
        raise PayCheckError("The two entries do not match.")
    return first


def _write_private_file(path: Path, data: bytes) -> None:
    """Create ``path`` with mode 0600; refuse to overwrite (O_EXCL) or follow a planted symlink."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags, 0o600)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)


# ===================================================================================== commands
def register_core_commands(registry: CommandRegistry) -> None:
    registry.group("db", "database administration (admin DSN from PAYCHECK_ADMIN_DSN)")
    registry.group("user", "user administration")
    registry.group("audit", "audit chain verification and checkpoints")
    registry.group("keys", "key material generation")

    @registry.command("db", "bootstrap-roles", help="create the paycheck_owner/app/auditor cluster roles")
    def db_bootstrap_roles(args: argparse.Namespace, ctx: CliContext) -> int:
        import psycopg

        from paycheck.db.migrate import bootstrap_roles

        with psycopg.connect(_admin_dsn(), autocommit=True) as conn:
            bootstrap_roles(conn)
        ctx.out("roles ok")
        return EXIT_OK

    @registry.command("db", "migrate", help="apply pending migrations and synchronise reference data")
    def db_migrate(args: argparse.Namespace, ctx: CliContext) -> int:
        import psycopg

        from paycheck.db.migrate import migrate

        with psycopg.connect(_admin_dsn(), autocommit=True) as conn:
            applied = migrate(conn)
        ctx.out("applied: " + (", ".join(applied) if applied else "nothing (schema up to date)"))
        return EXIT_OK

    def _configure_role_password(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--role", required=True, choices=["paycheck_app", "paycheck_auditor"])
        parser.add_argument("--password-file", type=Path)

    @registry.command("db", "set-role-password", help="set a login role's password", configure=_configure_role_password)
    def db_set_role_password(args: argparse.Namespace, ctx: CliContext) -> int:
        import psycopg

        from paycheck.db.migrate import set_role_password

        secret = _read_secret_file(args.password_file, ctx) if args.password_file else _prompt_secret("Password")
        with psycopg.connect(_admin_dsn(), autocommit=True) as conn:
            set_role_password(conn, args.role, secret)
        ctx.out(f"password set for {args.role}")
        return EXIT_OK

    def _configure_user_create(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--username", required=True)
        parser.add_argument("--display-name", required=True)
        parser.add_argument("--role", required=True, action="append", choices=[r.value for r in Role], dest="roles")
        parser.add_argument("--password-file", type=Path, help="file whose first line is the initial password")

    @registry.command("user", "create", help="create a user with one or two roles", configure=_configure_user_create)
    def user_create(args: argparse.Namespace, ctx: CliContext) -> int:
        password = _read_secret_file(args.password_file, ctx) if args.password_file else _prompt_secret("Password")
        core = ctx.core()
        with core.database.transaction() as conn:
            user = core.users.create_user(
                conn, actor_user_id=None, username=args.username.strip().lower(), display_name=args.display_name,
                password=password, roles=[Role(r) for r in args.roles], via="cli",
            )
        ctx.out(json.dumps({"id": user.public_id, "username": user.username,
                            "roles": sorted(r.value for r in user.roles)}))
        return EXIT_OK

    def _configure_user_reset(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--username", required=True)
        parser.add_argument("--password-file", type=Path, help="file whose first line is the temporary password")

    @registry.command("user", "reset-password", help="set a temporary password the user must change at next login",
                      configure=_configure_user_reset)
    def user_reset_password(args: argparse.Namespace, ctx: CliContext) -> int:
        from paycheck.db.repositories import users as users_repo

        password = _read_secret_file(args.password_file, ctx) if args.password_file else _prompt_secret("Temporary password")
        core = ctx.core()
        with core.database.transaction() as conn:
            target = users_repo.get_by_username(conn, args.username.strip().lower())
            if target is None:
                raise PayCheckError("No such user.")
            users_repo.lock_row(conn, target.user_id)
            user = core.users.reset_password(conn, actor_user_id=None, target=target, password=password, via="cli")
        ctx.out(json.dumps({"id": user.public_id, "username": user.username, "forced_change": True}))
        return EXIT_OK

    @registry.command("audit", "verify", help="verify the audit chain, checkpoints and witness file")
    def audit_verify(args: argparse.Namespace, ctx: CliContext) -> int:
        from paycheck.audit.verify import verify_chain

        core = ctx.core()
        with core.database.connection() as conn:
            report = verify_chain(conn, core.keyring, witness_path=core.audit.witness_path)
        with core.database.transaction() as conn:
            core.audit.append(conn, action="audit.verified", actor_user_id=None,
                              details={"ok": report.ok, "events_checked": report.events_checked,
                                       "problems": report.problems_total, "head_seq": report.head_seq, "via": "cli"})
        ctx.out(report.to_view().model_dump_json(indent=2))
        return EXIT_OK if report.ok else EXIT_INTEGRITY

    @registry.command("audit", "checkpoint", help="sign the committed chain head now")
    def audit_checkpoint(args: argparse.Namespace, ctx: CliContext) -> int:
        core = ctx.core()
        with core.database.transaction() as conn:
            checkpoint, created = core.audit.create_checkpoint(conn)
            core.audit.append(conn, action="audit.checkpoint.created", actor_user_id=None,
                              details={"seq": checkpoint.seq, "key_id": checkpoint.key_id, "created": created,
                                       "via": "cli"})
        ctx.out(json.dumps({"seq": checkpoint.seq, "head_hash": checkpoint.head_hash.hex(),
                            "key_fingerprint": checkpoint.key_fingerprint, "created": created}))
        return EXIT_OK

    def _configure_root(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--key-id", default=None, help="alphanumeric, at most 16 characters (default kYYYYMMDD)")
        parser.add_argument("--out", type=Path, help="write the entry to this new 0600 file instead of stdout")

    @registry.command("keys", "generate-root", help="generate a 256-bit root key entry", configure=_configure_root)
    def keys_generate_root(args: argparse.Namespace, ctx: CliContext) -> int:
        key_id = args.key_id or "k" + datetime.now(UTC).strftime("%Y%m%d")
        if not key_id.isalnum() or len(key_id) > 16:
            raise PayCheckError("The key id must be alphanumeric and at most 16 characters.")
        entry = f"{key_id}:{base64.b64encode(secrets.token_bytes(32)).decode('ascii')}"
        if args.out:
            _write_private_file(args.out, (entry + "\n").encode("ascii"))
            ctx.out(f"root key {key_id} written to {args.out} (mode 0600)")
        else:
            ctx.err("warning: secret key material follows on stdout; store it in your secret manager")
            ctx.out(entry)
        return EXIT_OK

    def _configure_model_signing(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--out", type=Path, required=True, help="new file for the PKCS#8 PEM private key")

    @registry.command("keys", "generate-model-signing", help="generate the Ed25519 model-signing key pair",
                      configure=_configure_model_signing)
    def keys_generate_model_signing(args: argparse.Namespace, ctx: CliContext) -> int:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from paycheck.crypto.signing import key_fingerprint, public_key_bytes

        private_key = Ed25519PrivateKey.generate()
        pem = private_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        _write_private_file(args.out, pem)
        public = public_key_bytes(private_key)
        ctx.out(json.dumps({"private_key_file": str(args.out), "public_key_b64": base64.b64encode(public).decode("ascii"),
                            "fingerprint": key_fingerprint(public)}))
        return EXIT_OK


def build_registry(extensions: Sequence[str] = EXTENSION_MODULES) -> CommandRegistry:
    registry = CommandRegistry()
    register_core_commands(registry)
    for name in extensions:
        module = importlib.import_module(name)
        register = getattr(module, "register", None)
        if not callable(register):
            raise RuntimeError(f"CLI extension {name!r} has no register(registry) function")
        register(registry)
    return registry


def main(argv: Sequence[str] | None = None, *, context: CliContext | None = None) -> int:
    parser = build_registry().build_parser()
    args = parser.parse_args(argv)
    ctx = context or CliContext()
    try:
        handler: Handler = args._handler
        return handler(args, ctx)
    except PayCheckError as exc:
        ctx.err(f"error: {exc.public_message}" + (f" ({exc.detail})" if exc.detail else ""))
        return EXIT_ERROR
    except (OSError, ValueError) as exc:
        ctx.err(f"error: {exc}")
        return EXIT_ERROR
    except Exception as exc:  # database errors etc.: no traceback (it may carry connection details)
        first_line = str(exc).splitlines()[0] if str(exc) else ""
        ctx.err(f"error: {type(exc).__name__}: {first_line}")
        return EXIT_ERROR
    finally:
        ctx.close()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
