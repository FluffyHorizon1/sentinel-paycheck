"""Audit API: event browsing with filters and paging, verification, checkpoints."""

from __future__ import annotations

import json
from datetime import timedelta

import psycopg
import pytest
from psycopg.types.json import Jsonb

from paycheck.audit.chain import AUDIT_CHAIN_LOCK_KEY, event_hash
from paycheck.canonical import canonical_json

pytestmark = [pytest.mark.db, pytest.mark.security]


def test_events_with_filters_and_paging(login, auditor, clerk, clock):
    start = clock.now()
    login(clerk)
    clock.advance(minutes=1)
    client = login(auditor)
    everything = client.get("/api/audit/events", params={"page_size": 100}).json()
    assert everything["total"] >= 4 and everything["page"] == 1
    seqs = [item["seq"] for item in everything["items"]]
    assert seqs == sorted(seqs, reverse=True)  # newest first
    event = everything["items"][0]
    assert set(event) == {"seq", "occurred_at", "actor", "action", "object_type", "object_id", "details", "hash",
                          "prev_hash"}
    assert len(event["hash"]) == 64 and len(event["prev_hash"]) == 64

    logins = client.get("/api/audit/events", params={"action": "auth.login.succeeded"}).json()
    assert {item["object_id"] for item in logins["items"]} == {clerk.public_id, auditor.public_id}
    by_actor = client.get("/api/audit/events", params={"actor": clerk.public_id}).json()
    assert by_actor["total"] >= 2 and all(item["actor"]["id"] == clerk.public_id for item in by_actor["items"])
    assert by_actor["items"][0]["actor"]["display_name"] == "Amy Clerk"
    by_object = client.get("/api/audit/events", params={"object_type": "user", "object_id": auditor.public_id}).json()
    assert by_object["total"] >= 2
    page = client.get("/api/audit/events", params={"page_size": 1, "page": 2}).json()
    assert len(page["items"]) == 1 and page["items"][0]["seq"] == seqs[1]
    early = client.get("/api/audit/events", params={"until": (start + timedelta(seconds=30)).isoformat()}).json()
    late = client.get("/api/audit/events", params={"since": (start + timedelta(seconds=30)).isoformat()}).json()
    assert early["total"] + late["total"] == everything["total"]  # listing is not itself audited
    assert early["total"] >= 2 and late["total"] >= 2
    assert client.get("/api/audit/events", params={"page_size": 101}).status_code == 422
    assert client.get("/api/audit/events", params={"action": "DROP TABLE"}).status_code == 422
    assert client.get("/api/audit/events", params={"actor": "not-a-uuid"}).status_code == 422


def test_verify_endpoint_reports_ok_and_is_itself_audited(login, auditor, core):
    client = login(auditor)
    report = client.get("/api/audit/verify").json()
    assert report["ok"] is True and report["problems"] == [] and report["events_checked"] >= 2
    assert (report["status"], report["problems_total"], report["structural_total"], report["unrecorded_total"]) == (
        "intact", 0, 0, 0)
    with core.database.connection() as conn:
        last = conn.execute("SELECT action, actor_user_id FROM audit_event ORDER BY seq DESC LIMIT 1").fetchone()
    assert last["action"] == "audit.verified" and last["actor_user_id"] == auditor.user_id


def test_verify_endpoint_reports_tampering(database, login, auditor):
    client = login(auditor)
    with psycopg.connect(database.admin_dsn, autocommit=True) as su:
        su.execute("SET session_replication_role = replica")
        row = su.execute("SELECT payload FROM paycheck.audit_event WHERE seq = 1").fetchone()
        body = json.loads(bytes(row[0]))
        body["details"]["stage"] = "mfa_verified"
        su.execute("UPDATE paycheck.audit_event SET payload = convert_to(%s, 'UTF8') WHERE seq = 1",
                   (json.dumps(body, sort_keys=True, separators=(",", ":")),))
    report = client.get("/api/audit/verify").json()
    assert report["ok"] is False and report["status"] == "integrity_problem" and report["structural_total"] >= 1
    assert {"seq": 1, "kind": "hash_mismatch", "category": "structural", "recorded_by": None}.items() <= \
        report["problems"][0].items()


def test_checkpoints_create_and_list(login, auditor, core):
    client = login(auditor)
    created = client.post("/api/audit/checkpoints")
    assert created.status_code == 201, created.text
    checkpoint = created.json()
    assert checkpoint["signature_valid"] is True and len(checkpoint["head_hash"]) == 64
    assert (checkpoint["version"], checkpoint["since"], checkpoint["anomalies"]) == (2, 0, [])
    assert len(checkpoint["key_fingerprint"]) == 19
    listed = client.get("/api/audit/checkpoints").json()
    assert listed[0] == checkpoint
    witness = core.audit.witness_path.read_text().splitlines()
    assert json.loads(witness[-1])["seq"] == checkpoint["seq"]
    second = client.post("/api/audit/checkpoints").json()
    assert second["seq"] > checkpoint["seq"]  # the previous call's own audit event moved the head
    assert second["since"] == checkpoint["seq"]  # its segment starts at the previous checkpoint
    verified = client.get("/api/audit/verify").json()
    assert verified["ok"] and verified["last_checkpoint_seq"] == second["seq"] and verified["checkpoints_checked"] == 2



def test_a_recorded_forged_event_and_a_malicious_checkpoint_row_on_the_wire(database, login, auditor, core):
    """Review round 2 (N2) end to end: a forged event is recorded by the next checkpoint and reported as a known
    anomaly; a forged checkpoint row is shown as invalid without its (untrusted, malformed) claims and cannot break
    the listing."""
    client = login(auditor)
    with psycopg.connect(database.app_dsn, autocommit=True) as app, app.transaction():  # app-role credentials only
        app.execute("SET LOCAL search_path = paycheck, pg_temp")
        app.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_CHAIN_LOCK_KEY,))
        seq, last_hash, now = app.execute("SELECT last_seq + 1, last_hash, now() FROM audit_chain_head").fetchone()
        payload = canonical_json({"seq": seq, "occurred_at": now.isoformat(timespec="microseconds"),
                                  "actor_user_id": None, "action": "approval.signed", "object_type": None,
                                  "object_id": None, "details": {}, "mac": "0" * 64})
        app.execute("INSERT INTO audit_event (seq, occurred_at, action, payload, prev_hash, hash) "
                    "VALUES (%s, %s, 'approval.signed', %s, %s, %s)",
                    (seq, now, payload, last_hash, event_hash(bytes(last_hash), payload)))
    created = client.post("/api/audit/checkpoints")
    assert created.status_code == 201, created.text
    checkpoint = created.json()
    assert checkpoint["anomalies"] == [{"first_seq": seq, "last_seq": seq, "kind": "mac_invalid"}]
    report = client.get("/api/audit/verify").json()
    assert (report["status"], report["unrecorded_total"], report["structural_total"]) == ("known_anomalies", 0, 0)
    assert [(p["seq"], p["kind"], p["category"], p["recorded_by"]) for p in report["problems"]] == [
        (seq, "mac_invalid", "authenticity", checkpoint["seq"])]

    with psycopg.connect(database.app_dsn, autocommit=True) as app:
        app.execute("SET search_path = paycheck, pg_temp")
        head_seq, head_hash = app.execute("SELECT last_seq, last_hash FROM audit_chain_head").fetchone()
        app.execute("INSERT INTO audit_checkpoint (seq, head_hash, key_id, public_key, signature, format_version, "
                    "since_seq, anomalies) VALUES (%s, %s, 'k1', %s, %s, 2, 0, %s)",
                    (head_seq, head_hash, b"\x01" * 32, b"\x02" * 64, Jsonb([[1, 1, "<not-a-kind>"]])))
    listed = client.get("/api/audit/checkpoints")
    assert listed.status_code == 200, listed.text
    forged = next(view for view in listed.json() if not view["signature_valid"])
    assert (forged["version"], forged["since"], forged["anomalies"]) == (2, None, [])
    assert client.get("/api/audit/verify").json()["status"] == "integrity_problem"  # a new, unrecorded problem
