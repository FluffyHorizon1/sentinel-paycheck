"""The ``paycheck`` CLI: key generation, user bootstrap, audit commands, migrations, extensibility."""

from __future__ import annotations

import base64
import json
import stat
import sys
import types

import psycopg
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from paycheck.cli import EXIT_ERROR, EXIT_INTEGRITY, EXIT_OK, CliContext, build_registry, main
from paycheck.crypto.signing import public_key_bytes


def _json_out(capsys) -> dict:
    return json.loads(capsys.readouterr().out.strip().splitlines()[-1])


def test_generate_model_signing_key(tmp_path, capsys):
    target = tmp_path / "model-signing.pem"
    assert main(["keys", "generate-model-signing", "--out", str(target)]) == EXIT_OK
    printed = _json_out(capsys)
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    private_key = serialization.load_pem_private_key(target.read_bytes(), password=None)
    assert isinstance(private_key, Ed25519PrivateKey)
    assert base64.b64decode(printed["public_key_b64"]) == public_key_bytes(private_key)
    before = target.read_bytes()
    assert main(["keys", "generate-model-signing", "--out", str(target)]) == EXIT_ERROR  # never overwrites
    assert target.read_bytes() == before


def test_generate_root_key(tmp_path, capsys):
    assert main(["keys", "generate-root", "--key-id", "k2"]) == EXIT_OK
    captured = capsys.readouterr()
    key_id, _, material = captured.out.strip().partition(":")
    assert key_id == "k2" and len(base64.b64decode(material, validate=True)) == 32
    assert "secret key material" in captured.err
    target = tmp_path / "root.key"
    assert main(["keys", "generate-root", "--key-id", "k3", "--out", str(target)]) == EXIT_OK
    assert stat.S_IMODE(target.stat().st_mode) == 0o600 and target.read_text().startswith("k3:")
    assert main(["keys", "generate-root", "--key-id", "bad-id!"]) == EXIT_ERROR


def test_missing_admin_dsn_is_a_clean_error(monkeypatch, capsys):
    monkeypatch.delenv("PAYCHECK_ADMIN_DSN", raising=False)
    monkeypatch.delenv("PAYCHECK_ADMIN_DSN_FILE", raising=False)
    assert main(["db", "migrate"]) == EXIT_ERROR
    assert "PAYCHECK_ADMIN_DSN" in capsys.readouterr().err


@pytest.mark.db
def test_db_commands_are_idempotent(database, monkeypatch, capsys):
    monkeypatch.setenv("PAYCHECK_ADMIN_DSN", database.admin_dsn)
    assert main(["db", "bootstrap-roles"]) == EXIT_OK
    assert main(["db", "migrate"]) == EXIT_OK
    assert "schema up to date" in capsys.readouterr().out


@pytest.mark.db
def test_user_create_and_audit_commands(database, settings, tmp_path, capsys):
    def ctx() -> CliContext:
        return CliContext(settings_factory=lambda: settings)

    password_file = tmp_path / "initial-password"
    password_file.write_text("Quartz-Lantern-Meadow-77\n")
    password_file.chmod(0o600)
    args = ["user", "create", "--username", "first.admin", "--display-name", "First Admin", "--role", "SYSTEM_ADMIN",
            "--password-file", str(password_file)]
    assert main(args, context=ctx()) == EXIT_OK
    created = _json_out(capsys)
    assert created["username"] == "first.admin" and created["roles"] == ["SYSTEM_ADMIN"]
    toxic = ["user", "create", "--username", "toxic.cli", "--display-name", "Toxic", "--role", "SYSTEM_ADMIN",
             "--role", "FINANCE_CLERK", "--password-file", str(password_file)]
    assert main(toxic, context=ctx()) == EXIT_ERROR
    assert "separation of duties" in capsys.readouterr().err

    assert main(["audit", "checkpoint"], context=ctx()) == EXIT_OK
    assert _json_out(capsys)["created"] is True
    assert main(["audit", "verify"], context=ctx()) == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is True and report["checkpoints_checked"] == 1

    with psycopg.connect(database.admin_dsn, autocommit=True) as su:
        su.execute("SET session_replication_role = replica")
        su.execute("DELETE FROM paycheck.audit_event WHERE seq = 1")
    assert main(["audit", "verify"], context=ctx()) == EXIT_INTEGRITY
    assert json.loads(capsys.readouterr().out)["ok"] is False


@pytest.mark.db
def test_user_reset_password_issues_a_one_time_code_and_revokes_sessions_and_key(database, settings, capsys, caplog):
    import logging
    from datetime import UTC, datetime

    from paycheck.auth.core import SecurityCore
    from paycheck.auth.recovery import canonical_code
    from paycheck.auth.sessions import client_fingerprint
    from paycheck.contracts import Role
    from paycheck.db import Database
    from paycheck.db.repositories import users as users_repo
    from paycheck.errors import InvalidCredentials

    caplog.set_level(logging.DEBUG)
    db = Database(database.app_dsn, min_size=1, max_size=2)
    try:
        core = SecurityCore.build(settings, db)
        own = "Saffron-Glacier-Harp-31"  # gitleaks:allow - fictional test password
        with db.transaction() as conn:
            user = core.users.create_user(conn, actor_user_id=None, username="forgetful.user", display_name="Forgetful",
                                          password=own, roles=[Role.FINANCE_APPROVER], via="test",
                                          must_change_password=False)
            core.signing.store_new_key(conn, user.user_id, core.signing.prepare_new_key(user_public_id=user.public_id,
                                                                                        password=own))
            now = datetime.now(UTC)
            issued = core.sessions.issue(conn, user_id=user.user_id, stage="mfa_verified",
                                         client_hash=client_fingerprint("ua"), now=now, mfa_verified_at=now)
        args = ["user", "reset-password", "--username", "forgetful.user"]
        assert main(args, context=CliContext(settings_factory=lambda: settings)) == EXIT_OK
        captured = capsys.readouterr()
        printed = json.loads(captured.out.strip().splitlines()[-1])
        code = printed["recovery_code"]
        assert printed["forced_change"] is True and canonical_code(code) == code and printed["recovery_code_expires_at"]
        assert code not in captured.err and code not in caplog.text  # stdout, once - nowhere else
        with db.transaction() as conn:
            fresh = users_repo.get_by_id(conn, user.user_id)
            assert fresh.must_change_password and core.passwords.verify(fresh.password_hash, code)
            assert not core.passwords.verify(fresh.password_hash, own)  # the old password is gone
            assert core.signing.active_key(conn, user.user_id) is None
            assert core.sessions.authenticate(conn, issued.token, client_hash=client_fingerprint("ua"),
                                              now=datetime.now(UTC)) is None
            rows = conn.execute("SELECT action, convert_from(payload, 'UTF8') AS p FROM audit_event ORDER BY seq").fetchall()
        actions = [r["action"] for r in rows]
        assert "admin.password.reset" in actions and "auth.signing_key.revoked" in actions
        assert all(code not in r["p"] for r in rows)  # never audited in clear
        assert '"method":"recovery_code"' in next(r["p"] for r in rows if r["action"] == "admin.password.reset")
        # The code opens one sign-in; the old password none.
        signed_in = core.authenticator.login(username="forgetful.user", password=code.lower(), user_agent="ua",
                                             presented_token=None)
        assert signed_in.issued.stage == "password_change_required"
        with pytest.raises(InvalidCredentials):
            core.authenticator.login(username="forgetful.user", password=code, user_agent="ua", presented_token=None)
        with pytest.raises(InvalidCredentials):
            core.authenticator.login(username="forgetful.user", password=own, user_agent="ua", presented_token=None)
        missing = ["user", "reset-password", "--username", "nobody.here"]
        assert main(missing, context=CliContext(settings_factory=lambda: settings)) == EXIT_ERROR
        with pytest.raises(SystemExit):  # an administrator-chosen temporary password is no longer accepted
            main([*args, "--password-file", "/dev/null"], context=CliContext(settings_factory=lambda: settings))
    finally:
        db.close()


def test_commands_can_be_registered_by_other_components(monkeypatch, capsys):
    module = types.ModuleType("paycheck_test_cli_extension")

    def register(registry) -> None:
        @registry.command("retention", "run", help="apply the retention schedule",
                          configure=lambda p: p.add_argument("--dry-run", action="store_true"))
        def retention_run(args, ctx) -> int:
            ctx.out(f"dry_run={args.dry_run}")
            return EXIT_OK

    module.register = register
    monkeypatch.setitem(sys.modules, "paycheck_test_cli_extension", module)
    registry = build_registry(extensions=("paycheck_test_cli_extension",))
    args = registry.build_parser().parse_args(["retention", "run", "--dry-run"])
    assert args._handler(args, CliContext()) == EXIT_OK
    assert capsys.readouterr().out.strip() == "dry_run=True"
    with pytest.raises(ValueError):  # duplicate registration is a programming error
        register(registry)
