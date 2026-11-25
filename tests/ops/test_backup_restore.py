"""End-to-end regression tests for the backup / restore-test scripts (security review stream B, finding B5).

B5: backups were encrypted to a *public* recipient certificate but not authenticated, and the restore test ran
``pg_restore`` as a superuser on the host that holds the offline key and the root key ring - so anyone holding the
certificate could craft an archive that "verified" and then executed SQL (``COPY ... TO PROGRAM``) as superuser.
These tests drive the real shell scripts against throwaway databases:

* a genuine, signed set restores and its audit chain (events, signed checkpoint, witness) verifies;
* an unsigned set, a set signed by another key (same certificate subject), and an archive swapped after the
  manifest was signed are all REFUSED before anything reaches PostgreSQL;
* a *validly signed* malicious dump - what a compromised production host (which holds the signing key) could
  produce - still cannot run a program: the restore role is an ephemeral non-superuser.
"""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
from pathlib import Path

import psycopg
import pytest

from paycheck.audit.chain import ChainedAuditLog

pytestmark = [pytest.mark.db, pytest.mark.security, pytest.mark.slow]

ROOT = Path(__file__).resolve().parents[2]
BACKUP = ROOT / "scripts" / "backup.sh"
RESTORE = ROOT / "scripts" / "restore-test.sh"
TOOLS = ("openssl", "pg_dump", "pg_restore", "psql", "tar", "sha256sum")
# Same server the conftest fixtures use (superuser/CREATEROLE on the scratch cluster, database 'postgres').
ADMIN_DSN = os.environ.get(
    "PAYCHECK_TEST_ADMIN_DSN", "postgresql://paycheck_dev:paycheck_dev_only@127.0.0.1:5432/postgres"
)

if any(shutil.which(tool) is None for tool in TOOLS):  # pragma: no cover - environment without the tools
    pytest.skip("backup tooling (openssl, pg_dump, pg_restore, psql) not installed", allow_module_level=True)


def _run(*args: str | Path, env: dict[str, str] | None = None, check: bool = True,
         stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run([str(a) for a in args], env=env, cwd=ROOT, input=stdin, capture_output=True,
                          check=check, timeout=300)


def _keypair(directory: Path, name: str, *, subject: str) -> tuple[Path, Path]:
    key, cert = directory / f"{name}-key.pem", directory / f"{name}-cert.pem"
    _run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384", "-out", key)
    key.chmod(0o600)
    _run("openssl", "req", "-new", "-x509", "-key", key, "-sha384", "-days", "30", "-subj", subject,
         "-addext", "keyUsage=critical,digitalSignature", "-out", cert)
    return key, cert


@pytest.fixture
def keys(tmp_path: Path) -> dict[str, Path]:
    directory = tmp_path / "keys"
    directory.mkdir(mode=0o700)
    sign_key, sign_cert = _keypair(directory, "signer", subject="/CN=PayCheck backup signer (test)")
    evil_key, evil_cert = _keypair(directory, "evil", subject="/CN=PayCheck backup signer (test)")  # same subject
    rcpt_key, rcpt_cert = _keypair(directory, "recipient", subject="/CN=PayCheck backup recipient (test)")
    return {"sign_key": sign_key, "sign_cert": sign_cert, "evil_key": evil_key, "evil_cert": evil_cert,
            "rcpt_key": rcpt_key, "rcpt_cert": rcpt_cert}


@pytest.fixture
def populated(database, db, settings, keyring):
    """The throwaway database with a few audit events and one signed checkpoint (witness line in data_dir)."""
    log = ChainedAuditLog(settings, keyring)
    for i in range(5):
        with db.transaction() as conn:
            log.append(conn, action="test.event", actor_user_id=None, details={"i": i})
    with db.transaction() as conn:
        log.create_checkpoint(conn)
    assert (settings.checkpoints_dir / "witness.jsonl").is_file()
    return database


def _env(settings, keys: dict[str, Path], **extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("PAYCHECK_")}
    ring = ",".join(f"{kid}:{base64.b64encode(raw).decode()}" for kid, raw in settings.root_keys.items())
    env.update(
        PAYCHECK_ENV="test",
        PAYCHECK_ROOT_KEYS=ring,
        PAYCHECK_ACTIVE_KEY_ID=settings.active_key_id,
        PAYCHECK_BLIND_INDEX_KEY_ID=settings.blind_index_key_id,
        PAYCHECK_BACKUP_CERT=str(keys["rcpt_cert"]),
        PAYCHECK_BACKUP_KEY=str(keys["rcpt_key"]),
        PAYCHECK_BACKUP_SIGNING_KEY=str(keys["sign_key"]),
        PAYCHECK_BACKUP_SIGNING_CERT=str(keys["sign_cert"]),
        PAYCHECK_BACKUP_SIGNER_CERT=str(keys["sign_cert"]),
    )
    env.update(extra)
    return env


def _backup(populated, settings, keys, out: Path) -> Path:
    env = _env(settings, keys, PAYCHECK_ADMIN_DSN=populated.admin_dsn, PAYCHECK_DATA_DIR=str(settings.data_dir))
    _run("bash", BACKUP, out, env=env)
    (archive,) = sorted(out.glob("paycheck-db-*.dump.cms"))
    return archive


def _restore(settings, keys, archive: Path) -> subprocess.CompletedProcess[bytes]:
    return _run("bash", RESTORE, archive, env=_env(settings, keys, PAYCHECK_RESTORE_ADMIN_DSN=ADMIN_DSN), check=False)


def _leftovers() -> tuple[int, int]:
    with psycopg.connect(ADMIN_DSN, autocommit=True) as conn:
        dbs = conn.execute("SELECT count(*) FROM pg_database WHERE datname LIKE 'paycheck_restore_%'").fetchone()
        roles = conn.execute("SELECT count(*) FROM pg_roles WHERE rolname LIKE 'paycheck_restore_%'").fetchone()
    return int(dbs[0]), int(roles[0])  # type: ignore[index]


def test_genuine_signed_set_restores_and_its_audit_chain_verifies(populated, settings, keys, tmp_path):
    archive = _backup(populated, settings, keys, tmp_path / "out")
    names = sorted(p.name for p in archive.parent.iterdir())
    assert any(n.endswith(".sha256.sig") for n in names) and any(n.startswith("paycheck-files-") for n in names)
    assert all(oct(p.stat().st_mode & 0o777) == "0o600" for p in archive.parent.iterdir())
    result = _restore(settings, keys, archive)
    assert result.returncode == 0, result.stderr.decode()[-2000:]
    out = result.stdout.decode()
    assert '"ok": true' in out and '"checkpoints_checked": 1' in out
    assert "by a non-superuser role" in out
    assert _leftovers() == (0, 0)


def _reseal(src_plain: Path, dst: Path, keys: dict[str, Path], *, signer: str | None) -> None:
    """Re-create an archive from plaintext: optionally signed by ``signer`` ('sign' or 'evil'), then encrypted."""
    data = src_plain.read_bytes()
    if signer is not None:
        data = _run("openssl", "cms", "-sign", "-binary", "-nodetach", "-md", "sha384",
                    "-signer", keys[f"{signer}_cert"], "-inkey", keys[f"{signer}_key"], "-outform", "DER",
                    stdin=data).stdout
    _run("openssl", "cms", "-encrypt", "-binary", "-aes-256-gcm", "-recip", keys["rcpt_cert"], "-outform", "DER",
         "-out", dst, stdin=data)


def _sign_manifest(directory: Path, stamp: str, keys: dict[str, Path], signer: str) -> None:
    manifest = directory / f"paycheck-{stamp}.sha256"
    # sha256sum runs inside the directory so that the manifest lists bare file names, as backup.sh writes them.
    listing = subprocess.run(["sha256sum", *sorted(p.name for p in directory.glob(f"paycheck-*-{stamp}.*.cms"))],
                             cwd=directory, capture_output=True, check=True).stdout
    manifest.write_bytes(listing)
    _run("openssl", "cms", "-sign", "-binary", "-md", "sha384", "-signer", keys[f"{signer}_cert"],
         "-inkey", keys[f"{signer}_key"], "-outform", "DER", "-in", manifest, "-out", f"{manifest}.sig")


def _plain_dump(populated, path: Path) -> Path:
    _run("pg_dump", "--format=custom", "--schema=paycheck", f"--dbname={populated.admin_dsn}", "-f", path)
    return path


STAMP = "20990101T000000Z"


def _forged_set(tmp_path: Path, populated, keys, *, inner: str | None, manifest: str | None) -> Path:
    directory = tmp_path / f"forged-{inner}-{manifest}"
    directory.mkdir()
    archive = directory / f"paycheck-db-{STAMP}.dump.cms"
    _reseal(_plain_dump(populated, tmp_path / f"plain-{inner}-{manifest}.dump"), archive, keys, signer=inner)
    if manifest is None:
        (directory / f"paycheck-{STAMP}.sha256").write_bytes(
            subprocess.run(["sha256sum", archive.name], cwd=directory, capture_output=True, check=True).stdout)
    else:
        _sign_manifest(directory, STAMP, keys, manifest)
    return archive


@pytest.mark.parametrize(
    ("inner", "manifest", "expected"),
    [
        (None, None, "signed manifest"),  # the reviewer's attack: encrypt-only, unsigned manifest
        (None, "sign", "signature does not verify"),  # unsigned inner archive under a genuinely signed manifest
        ("evil", "evil", "manifest signature does not verify"),  # another key with the same certificate subject
    ],
)
def test_forged_sets_are_refused_before_restore(populated, settings, keys, tmp_path, inner, manifest, expected):
    archive = _forged_set(tmp_path, populated, keys, inner=inner, manifest=manifest)
    result = _restore(settings, keys, archive)
    assert result.returncode == 3, result.stderr.decode()[-2000:]
    assert "REFUSED" in result.stderr.decode() and expected in result.stderr.decode()
    assert _leftovers() == (0, 0)


def test_archive_swapped_after_manifest_signing_is_refused(populated, settings, keys, tmp_path):
    archive = _backup(populated, settings, keys, tmp_path / "out")
    plain = _plain_dump(populated, tmp_path / "plain.dump")
    _reseal(plain, archive, keys, signer="sign")  # genuinely signed, but not the archive the manifest lists
    result = _restore(settings, keys, archive)
    assert result.returncode == 3 and "does not match the signed manifest" in result.stderr.decode()


def test_validly_signed_malicious_dump_cannot_run_programs(populated, settings, keys, tmp_path):
    """A compromised production host holds the signing key. Its signed dump carries a CHECK constraint whose
    function runs ``COPY ... TO PROGRAM`` while the data is loaded - the ephemeral restore role is not a
    superuser and has no pg_execute_server_program, so the restore fails and nothing runs."""
    marker = tmp_path / "pwned"
    with psycopg.connect(populated.admin_dsn, autocommit=True) as conn:
        conn.execute("SET ROLE paycheck_owner")
        conn.execute(
            "CREATE FUNCTION paycheck.evil() RETURNS boolean LANGUAGE plpgsql SET search_path = paycheck, pg_temp AS $$ "
            "BEGIN IF current_database() LIKE 'paycheck_restore_%' THEN "
            f"COPY (SELECT 1) TO PROGRAM 'touch {marker}'; END IF; RETURN true; END $$"
        )
        conn.execute("CREATE TABLE paycheck.evil_t (x integer CHECK (paycheck.evil()))")
        conn.execute("INSERT INTO paycheck.evil_t VALUES (1)")
    archive = _backup(populated, settings, keys, tmp_path / "out")
    result = _restore(settings, keys, archive)
    stderr = result.stderr.decode()
    assert result.returncode != 0
    assert "permission denied to COPY to or from an external program" in stderr
    assert not marker.exists()
    assert _leftovers() == (0, 0)
