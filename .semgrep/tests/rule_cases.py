# Semgrep rule self-test for .semgrep/paycheck.yml (never imported or executed). Each annotation comment names
# the rule that must (or must not, "ok") report the line below it. Rule `paths:` are ignored in test mode; path
# scoping (tools/ may use random, the reviewed preferences module may use storage) is asserted by the real scan.
# ruff: noqa
# fmt: off
import hashlib
import logging
import os
import ssl
import subprocess
import tempfile

import httpx
import pyotp
import requests
import yaml
from psycopg import sql

log = logging.getLogger(__name__)

# ---- insecure deserialisation -----------------------------------------------------------------------------------
# ruleid: paycheck.python.insecure-deserialization
import pickle
# ruleid: paycheck.python.insecure-deserialization
from marshal import loads
# ruleid: paycheck.python.insecure-deserialization
import joblib; model = joblib.load("model.joblib")
# ruleid: paycheck.python.insecure-deserialization
import numpy; arr = numpy.load("x.npy", allow_pickle=True)
# ok: paycheck.python.insecure-deserialization
arr = numpy.load("x.npy")
# ok: paycheck.python.insecure-deserialization
import json; data = json.loads("{}")

# ---- yaml ----------------------------------------------------------------------------------------------------------
# ruleid: paycheck.python.yaml-unsafe-load
cfg = yaml.load(stream)
# ruleid: paycheck.python.yaml-unsafe-load
cfg = yaml.load(stream, Loader=yaml.Loader)
# ruleid: paycheck.python.yaml-unsafe-load
cfg = yaml.full_load(stream)
# ok: paycheck.python.yaml-unsafe-load
cfg = yaml.load(stream, Loader=yaml.SafeLoader)
# ok: paycheck.python.yaml-unsafe-load
cfg = yaml.safe_load(stream)

# ---- shell -----------------------------------------------------------------------------------------------------------
# ruleid: paycheck.python.subprocess-shell
subprocess.run(f"tesseract {path} out", shell=True, check=True)
# ruleid: paycheck.python.subprocess-shell
os.system("rm -rf " + path)
# ok: paycheck.python.subprocess-shell
subprocess.run(["tesseract", path, "out"], check=True)

# ---- SQL -------------------------------------------------------------------------------------------------------------
def queries(conn, cur, user_id, table):
    # ruleid: paycheck.python.sql-string-building
    conn.execute(f"SELECT * FROM app_user WHERE user_id = {user_id}")
    # ruleid: paycheck.python.sql-string-building
    cur.execute("SELECT * FROM app_user WHERE username = '%s'" % user_id)
    # ruleid: paycheck.python.sql-string-building
    cur.executemany("DELETE FROM {} WHERE id = %s".format(table), [(1,)])
    # ruleid: paycheck.python.sql-string-building
    conn.execute("SELECT * FROM " + table)
    query = f"UPDATE invoice SET state = 'BATCHED' WHERE invoice_id = {user_id}"
    # ruleid: paycheck.python.sql-string-building
    conn.execute(query)
    # ruleid: paycheck.python.sql-string-building
    conn.execute(sql.SQL(f"SELECT * FROM {table}"))
    # ok: paycheck.python.sql-string-building
    conn.execute("SELECT * FROM app_user WHERE user_id = %s", (user_id,))
    # ok: paycheck.python.sql-string-building
    conn.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier("paycheck_app"), sql.Literal("x")))
    # ok: paycheck.python.sql-string-building
    conn.execute("SELECT to_regclass('paycheck.schema_migration') IS NOT NULL")

# ---- random ----------------------------------------------------------------------------------------------------------
# ruleid: paycheck.python.insecure-random
import random
# ruleid: paycheck.python.insecure-random
from random import choice
# ok: paycheck.python.insecure-random
import secrets

# ---- weak hashes -------------------------------------------------------------------------------------------------------
# ruleid: paycheck.python.weak-hash
digest = hashlib.md5(data).hexdigest()
# ruleid: paycheck.python.weak-hash
digest = hashlib.sha1(data).digest()
# ruleid: paycheck.python.weak-hash
digest = hashlib.new("sha1", data)
# ok: paycheck.python.weak-hash
digest = hashlib.sha256(data).digest()
# ok: paycheck.python.weak-hash
etag = hashlib.md5(data, usedforsecurity=False).hexdigest()
# ok: paycheck.python.weak-hash
totp = pyotp.TOTP(secret, digits=6, digest=hashlib.sha1, interval=30)

# ---- TLS verification ----------------------------------------------------------------------------------------------------
# ruleid: paycheck.python.tls-verification-disabled
requests.get("https://example.invalid", verify=False, timeout=5)
# ruleid: paycheck.python.tls-verification-disabled
client = httpx.Client(verify=False)
# ruleid: paycheck.python.tls-verification-disabled
ctx = ssl._create_unverified_context()
# ruleid: paycheck.python.tls-verification-disabled
DSN = "postgresql://paycheck_app@db/paycheck?sslmode=disable"
# ok: paycheck.python.tls-verification-disabled
DSN = "postgresql://paycheck_app@db/paycheck?sslmode=verify-full&sslrootcert=/run/secrets/db_tls_cert"
# ok: paycheck.python.tls-verification-disabled
client = httpx.Client(verify="/etc/ssl/certs/ca-certificates.crt")

# ---- sensitive values in logs ---------------------------------------------------------------------------------------------
def logging_cases(user, password, session_token, mandate, totp_code, password_hash, token_ttl, password_min_length):
    # ruleid: paycheck.python.sensitive-value-logged
    log.info("login attempt %s %s", user.username, password)
    # ruleid: paycheck.python.sensitive-value-logged
    log.debug(f"issued session {session_token}")
    # ruleid: paycheck.python.sensitive-value-logged
    logging.warning("mandate %s", mandate.account_number)
    # ruleid: paycheck.python.sensitive-value-logged
    log.error("bad code", extra={"totp": totp_code})
    # ruleid: paycheck.python.sensitive-value-logged
    print("iban", mandate.iban)
    # ok: paycheck.python.sensitive-value-logged
    log.info("login attempt user_id=%s outcome=%s", user.user_id, "failed")
    # ok: paycheck.python.sensitive-value-logged
    log.info("policy password_min_length=%d token_ttl=%d", password_min_length, token_ttl)
    # ok: paycheck.python.sensitive-value-logged
    log.info("rehash needed for %s", password_hash)

# ---- temp files / asserts --------------------------------------------------------------------------------------------------
# ruleid: paycheck.python.tempfile-mktemp
name = tempfile.mktemp()
# ok: paycheck.python.tempfile-mktemp
fd, name = tempfile.mkstemp()
# ruleid: paycheck.python.assert-in-production
assert user.is_admin, "must be admin"
