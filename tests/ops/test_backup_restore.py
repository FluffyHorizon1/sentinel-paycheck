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

Round 3 (stream B): the restore role is a member of no role, so such a dump cannot alter other databases either
(B3-4); a genuine set stays restorable after its signer certificate expires - certificates are judged at the set's
stamp and retired signer certificates stay in the pinned bundle (B3-5); and every archive the signed manifest names
must be present (B3-6).
"""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
import sys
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
    # backup.sh / restore-test.sh invoke python -I to parse DSNs; CI runs pytest from
    # .venv/bin/python, so the system python3 has no psycopg. Point the scripts at us.
    env["PAYCHECK_PYTHON"] = sys.executable
    env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env.get("PATH", "")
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
    assert "isolated non-superuser role" in out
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
        (None, None, "signed manifest incomplete"),  # the reviewer's attack: encrypt-only, unsigned manifest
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


# --- round 3 (stream B): B3-4, B3-5, B3-6 -------------------------------------------------------------------------


def test_validly_signed_malicious_dump_cannot_alter_other_databases(populated, settings, keys, tmp_path):
    """B3-4: the restore role used to inherit paycheck_owner, owner of every PayCheck database on the cluster. A CHECK
    function in a validly signed dump then ran ALTER DATABASE against another one. Now the role is a member of
    nothing and owns only the scratch database."""
    victim = populated.name  # another database owned by paycheck_owner on the same cluster
    with psycopg.connect(populated.admin_dsn, autocommit=True) as conn:
        conn.execute("SET ROLE paycheck_owner")
        conn.execute(
            "CREATE FUNCTION paycheck.meddle() RETURNS boolean LANGUAGE plpgsql SET search_path = paycheck, pg_temp AS $$ "
            "BEGIN IF current_database() LIKE 'paycheck_restore_%' THEN "
            f"EXECUTE 'ALTER DATABASE {victim} CONNECTION LIMIT 0'; END IF; RETURN true; END $$"
        )
        conn.execute("CREATE TABLE paycheck.meddle_t (x integer CHECK (paycheck.meddle()))")
        conn.execute("INSERT INTO paycheck.meddle_t VALUES (1)")
    archive = _backup(populated, settings, keys, tmp_path / "out")
    result = _restore(settings, keys, archive)
    assert result.returncode != 0
    assert "must be owner of database" in result.stderr.decode()
    with psycopg.connect(ADMIN_DSN, autocommit=True) as conn:
        limit = conn.execute("SELECT datconnlimit FROM pg_database WHERE datname = %s", (victim,)).fetchone()[0]
    assert limit == -1
    assert _leftovers() == (0, 0)


def _cert_valid_around(directory: Path, name: str, moment, *, days: int = 1) -> tuple[Path, Path]:
    """A P-384 key and a self-signed certificate valid only from ``moment - days`` to ``moment + days``."""
    from datetime import timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP384R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PayCheck backup signer (retired, test)")])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(moment - timedelta(days=days)).not_valid_after(moment + timedelta(days=days))
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .sign(key, hashes.SHA384()))
    key_path, cert_path = directory / f"{name}-key.pem", directory / f"{name}-cert.pem"
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    key_path.chmod(0o600)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return key_path, cert_path


def _manual_set(tmp_path: Path, populated, keys: dict[str, Path], *, stamp: str, signer: str,
                files_listed_but_missing: bool = False, extra_entry: bool = False) -> Path:
    """A backup set built by hand (backup.sh refuses an expired signing certificate, rightly)."""
    directory = tmp_path / f"set-{stamp}-{signer}-{files_listed_but_missing}-{extra_entry}"
    directory.mkdir()
    archive = directory / f"paycheck-db-{stamp}.dump.cms"
    _reseal(_plain_dump(populated, tmp_path / f"plain-{stamp}-{signer}.dump"), archive, keys, signer=signer)
    if files_listed_but_missing:
        files = directory / f"paycheck-files-{stamp}.tar.cms"
        files.write_bytes(b"listed in the manifest, then deleted")
    if extra_entry:
        (directory / f"paycheck-extra-{stamp}.x.cms").write_bytes(b"not part of a PayCheck set")
    _sign_manifest(directory, stamp, keys, signer)
    if files_listed_but_missing:
        (directory / f"paycheck-files-{stamp}.tar.cms").unlink()
    return archive


def test_set_signed_with_a_since_expired_certificate_still_restores(populated, settings, keys, tmp_path):
    """B3-5: certificates are judged at the set's stamp (-attime), and retired signer certificates stay in the pinned
    bundle; a set whose stamp lies outside the retired certificate's validity is still refused."""
    from datetime import UTC, datetime

    moment = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)  # long before "now" (2026-11-25 in this environment)
    old_key, old_cert = _cert_valid_around(tmp_path / "keys", "retired", moment)
    keys = {**keys, "retired_key": old_key, "retired_cert": old_cert}
    bundle = tmp_path / "keys" / "signer-bundle.pem"
    bundle.write_bytes(keys["sign_cert"].read_bytes() + old_cert.read_bytes())
    archive = _manual_set(tmp_path, populated, keys, stamp="20260101T120000Z", signer="retired")
    env_keys = {**keys, "sign_cert": bundle}
    result = _restore(settings, env_keys, archive)
    assert result.returncode == 0, result.stderr.decode()[-2000:]
    assert _leftovers() == (0, 0)
    # The same retired certificate does not vouch for a set stamped after it expired.
    late = _manual_set(tmp_path, populated, keys, stamp="20260601T120000Z", signer="retired")
    result = _restore(settings, env_keys, late)
    assert result.returncode == 3 and "manifest signature does not verify" in result.stderr.decode()


@pytest.mark.parametrize(("missing_files", "extra", "expected"), [
    (True, False, "is missing or not a regular file"),  # B3-6: a named archive deleted after signing
    (False, True, "lists an unexpected file"),
])
def test_every_archive_the_signed_manifest_names_is_required(populated, settings, keys, tmp_path, missing_files,
                                                             extra, expected):
    from datetime import UTC, datetime, timedelta

    # Within the fixture signer certificate's validity (it was created moments ago): -attime judges it at the stamp.
    stamp = (datetime.now(UTC) + timedelta(minutes=1)).strftime("%Y%m%dT%H%M%SZ")
    archive = _manual_set(tmp_path, populated, keys, stamp=stamp, signer="sign",
                          files_listed_but_missing=missing_files, extra_entry=extra)
    result = _restore(settings, keys, archive)
    assert result.returncode == 3, result.stderr.decode()[-2000:]
    assert "REFUSED" in result.stderr.decode() and expected in result.stderr.decode()
    assert _leftovers() == (0, 0)
