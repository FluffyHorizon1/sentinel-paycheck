"""``paycheck`` command-line interface (entry point ``paycheck = paycheck.cli:main``).

Commands
--------
``db bootstrap-roles``            create the cluster roles (admin DSN from ``PAYCHECK_ADMIN_DSN[_FILE]``)
``db migrate``                    apply migrations + sync reference data as ``paycheck_owner`` (admin DSN)
``db set-role-password``          set the password of ``paycheck_app`` / ``paycheck_auditor`` / ``paycheck_migrator``
                                  (admin DSN; only a client-side SCRAM-SHA-256 verifier is sent)
``user create``                   create a user (e.g. the first SYSTEM_ADMIN); password via ``--password-file``
                                  or an interactive prompt (never a command-line argument: it would leak through
                                  the process list and shell history). The user must change it at first login.
``user reset-password``           break-glass reset: the password is replaced by a one-time **recovery code**,
                                  printed once on stdout (never logged, never audited) for out-of-band delivery. It
                                  opens one sign-in, expires after ``temporary_credential_ttl_hours`` and must be
                                  replaced by the user's own password (TOTP first: the authenticator is kept);
                                  sessions, failure budgets and the approval signing key are revoked/cleared, and
                                  what that key signed on unpaid invoices is invalidated in the same transaction
                                  (``CliContext.workflow``)
``audit verify``                  full chain/checkpoint/witness verification: exit status 0 intact, 4 when the only
                                  problems are forged/altered events already recorded by signed checkpoints (known
                                  anomalies), 3 for any chain-structural problem or any problem not yet recorded
``audit checkpoint``              sign the committed head now (schedule it to bound the window of vulnerability;
                                  it re-verifies the segment itself - do not gate it on ``audit verify``)
``audit witness-rotate``          archive a witness file that contradicts the database (after a deliberate reset or
                                  a recorded restore); refuses while the witness agrees with the chain
``keys generate-root``            new root key entry ``<id>:<base64>`` for ``PAYCHECK_ROOT_KEYS``
``keys generate-model-signing``   Ed25519 model-signing key pair: PKCS#8 PEM private key written 0600 (never
                                  overwrites), base64 raw public key printed for ``PAYCHECK_MODEL_PUBLIC_KEY``

Exit status: 0 success, 1 operational error, 2 usage error (argparse), 3 integrity problem found, 4 only known
anomalies (``audit verify``: every problem is an event anomaly an authentic checkpoint recorded - alert on 3, not 4).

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

A command that can revoke an approval signing key (password or MFA reset, deactivation, a re-key) calls
``ctx.workflow()`` before it does: that registers the workflow's revocation listener for the database, which
invalidates what the key signed on unpaid invoices in the revoking transaction (:meth:`CliContext.workflow`).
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

EXTENSION_MODULES: tuple[str, ...] = ("paycheck.retention.cli", "paycheck.replay.cli", "paycheck.rekey.cli")

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_INTEGRITY = 3
EXIT_KNOWN_ANOMALIES = 4  # audit verify: only event anomalies already recorded by signed checkpoints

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
    _workflow: Any = None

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

    def workflow(self) -> Any:
        """The :class:`~paycheck.policy.context.WorkflowContext` over :meth:`core` - built without loading the model.

        **Every command that can revoke an approval signing key calls this before it revokes** (``user
        reset-password``; residual R26). Building the context registers the workflow's revocation listener for this
        database (:mod:`paycheck.policy.revocation`), so the sign-offs of the revoked key on unpaid invoices are
        invalidated, and those invoices restated, inside the revoking transaction - as in the API process - instead
        of only being refused, with an alert, at stage 2 or export. The registry holds the context weakly: it is kept
        here until :meth:`close`. A context that cannot be built fails the command before anything is revoked."""
        if self._workflow is None:
            from paycheck.policy.context import WorkflowContext

            self._workflow = WorkflowContext.from_core(self.core(), load_model=False)
        return self._workflow

    def close(self) -> None:
        self._workflow = None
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
        from paycheck.db.migrate import LOGIN_ROLES

        parser.add_argument("--role", required=True, choices=sorted(LOGIN_ROLES))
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

    @registry.command("user", "reset-password",
                      help="replace the password with a one-time recovery code (printed once) the user must redeem",
                      configure=_configure_user_reset)
    def user_reset_password(args: argparse.Namespace, ctx: CliContext) -> int:
        """No administrator-chosen password any more (review round 2, B2): a server-generated, single-use,
        short-lived recovery code, whose Argon2 hash is computed before the transaction."""
        from paycheck.db.repositories import users as users_repo

        core = ctx.core()
        ctx.workflow()  # R26: the reset revokes the signing key - the workflow's listener must be registered first
        prepared = core.users.prepare_recovery_code()
        with core.database.transaction() as conn:
            target = users_repo.get_by_username(conn, args.username.strip().lower())
            if target is None:
                raise PayCheckError("No such user.")
            users_repo.lock_row(conn, target.user_id)
            target = users_repo.get_by_id(conn, target.user_id) or target
            issued = core.users.reset_password_with_code(conn, actor_user_id=None, target=target, via="cli",
                                                         prepared=prepared)
        core.notifier.deliver(issued.notice)  # after commit
        # The code appears exactly once, here, on stdout - not on stderr, in a log line or in the audit chain.
        ctx.out(json.dumps({"id": issued.user.public_id, "username": issued.user.username, "forced_change": True,
                            "recovery_code": issued.code,
                            "recovery_code_expires_at": issued.expires_at.isoformat()}))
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
                                       "problems": report.problems_total, "head_seq": report.head_seq,
                                       "structural": report.structural_total, "unrecorded": report.unrecorded_total,
                                       "via": "cli"})
        ctx.out(report.to_view().model_dump_json(indent=2))
        return {"intact": EXIT_OK, "known_anomalies": EXIT_KNOWN_ANOMALIES}.get(report.status, EXIT_INTEGRITY)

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

    @registry.command("audit", "witness-rotate",
                      help="archive a witness file that contradicts the database (after a reset or a recorded restore)")
    def audit_witness_rotate(args: argparse.Namespace, ctx: CliContext) -> int:
        """Why a command and not ``mv``: it refuses unless the witness really contradicts the chain (so it cannot be
        used to discard the evidence of a healthy one), never overwrites or deletes (hard-link archive named with
        the time and a digest), and records the archive's SHA-256 and its last line's SHA-256 in the audit chain
        (``audit.witness.rotated``) and on stdout, so the rotation is itself evidence and the archive can be matched
        with the off-host copies."""
        from paycheck.audit.checkpoints import rotate_witness, witness_conflict
        from paycheck.errors import StateConflict

        core = ctx.core()
        path = core.audit.witness_path
        if not path.exists():
            raise StateConflict(f"There is no witness file at {path}; nothing to rotate.")
        with core.database.transaction() as conn:
            conflict = witness_conflict(conn, core.keyring, path)
            if conflict is None:
                raise StateConflict("The witness file agrees with the audit chain (or holds no authentic checkpoint); "
                                    "it is evidence and is not rotated.")
            entry, head_seq, reason = conflict
            rotation = rotate_witness(path, now=core.clock.now())
            try:
                core.audit.append(conn, action="audit.witness.rotated", actor_user_id=None,
                                  details={"archive_sha256": rotation.sha256,
                                           "last_line_sha256": rotation.last_line_sha256, "lines": rotation.lines,
                                           "witnessed_seq": entry.seq, "head_seq": head_seq, "via": "cli"})
            except Exception:
                ctx.err(f"witness archived as {rotation.archive} (sha256 {rotation.sha256}), but the audit event "
                        "could not be written")
                raise
        ctx.out(json.dumps({"archive": str(rotation.archive), "sha256": rotation.sha256,
                            "last_line_sha256": rotation.last_line_sha256, "lines": rotation.lines,
                            "witnessed_seq": entry.seq, "head_seq": head_seq, "reason": reason}))
        ctx.err("witness rotated: restart every API process (each one remembers the newest checkpoint it has seen), "
                "then run `paycheck audit checkpoint`")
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
