"""Model loading at application start-up: one load per app (router lifespan), and fail-closed rules-only mode with a
``security.model_rejected`` audit event when the deployed bundle does not verify (threat T13)."""

from __future__ import annotations

import logging

import pytest

from paycheck.db.repositories import fetch_all
from paycheck.errors import ConfigurationError
from paycheck.policy.context import model_required

pytestmark = [pytest.mark.db, pytest.mark.security]


def test_unverifiable_model_bundle_starts_in_rules_only_mode_and_is_audited(make_app, client_for, db, settings):
    models = settings.model_dir
    (models / "forged-model-1").mkdir(parents=True)
    (models / "forged-model-1" / "manifest.json").write_text('{"model_id": "forged-model-1"}', encoding="utf-8")
    (models / "forged-model-1" / "manifest.sig").write_text("AAAA", encoding="utf-8")
    (models / "CURRENT").write_text("forged-model-1\n", encoding="ascii")
    app = make_app(model_public_key=bytes(32))
    with client_for(app):  # entering the client runs the lifespan: the workflow context is built at start-up
        context = app.state.workflow
        assert context.model is None and context.model_state == "rejected"
    with client_for(app):
        assert app.state.workflow is context  # built once per application
    with db.connection() as conn:
        events = fetch_all(conn, "SELECT convert_from(payload, 'UTF8')::jsonb -> 'details' AS d FROM audit_event "
                                 "WHERE action = 'security.model_rejected'")
    assert [e["d"]["mode"] for e in events] == ["rules-only"]


def test_no_deployed_model_is_documented_rules_only_mode(app, client_for):
    with client_for(app):
        assert app.state.workflow.model is None and app.state.workflow.model_state == "absent"


def _model_events(db):
    with db.connection() as conn:
        return [(r["action"], r["d"]) for r in fetch_all(
            conn, "SELECT action, convert_from(payload, 'UTF8')::jsonb -> 'details' AS d FROM audit_event "
                  "WHERE action LIKE 'security.model%%' ORDER BY seq")]


def test_absent_model_is_audited_once_per_start(app, client_for, db):
    with client_for(app):
        assert app.state.workflow.model_state == "absent"
    with client_for(app):
        pass
    assert _model_events(db) == [("security.model_absent", {"mode": "rules-only"})]


# Finding B7: with the rollback allow-list configured (or in production) the operator has said which signed model
# must run - deleting models/CURRENT, or pointing it at garbage, must stop the service instead of silently
# downgrading to rules-only. Only the explicit break-glass setting runs rules-only, loudly.
ALLOW_LIST = {"model_public_key": b"\x01" * 32, "model_allowed_sha256": ("ab" * 32,)}


@pytest.mark.parametrize("current", [None, "zz-not-a-bundle\n"])
def test_a_strict_deployment_refuses_to_start_without_its_model(make_app, client_for, db, settings, current):
    settings.model_dir.mkdir(parents=True, exist_ok=True)
    if current is not None:
        (settings.model_dir / "CURRENT").write_text(current, encoding="ascii")
    app = make_app(**ALLOW_LIST)
    with pytest.raises(ConfigurationError, match="required"), client_for(app):
        pass  # the lifespan builds the workflow context: start-up fails
    assert [action for action, _ in _model_events(db)] == [
        "security.model_absent" if current is None else "security.model_rejected"]


def test_break_glass_runs_rules_only_loudly(make_app, client_for, db, settings, caplog):
    settings.model_dir.mkdir(parents=True, exist_ok=True)
    app = make_app(**ALLOW_LIST, model_break_glass=True)
    with caplog.at_level(logging.CRITICAL, logger="paycheck.workflow"), client_for(app):
        assert app.state.workflow.model is None and app.state.workflow.model_state == "absent"
    assert any("BREAK-GLASS" in r.getMessage() for r in caplog.records if r.levelno == logging.CRITICAL)
    assert _model_events(db) == [
        ("security.model_absent", {"mode": "rules-only"}),
        ("security.model_break_glass", {"model_state": "absent", "mode": "rules-only", "severity": "critical"})]


def test_production_requires_the_model_too(settings):
    assert model_required(settings.model_copy(update={"env": "prod"}))
    assert model_required(settings.model_copy(update={"model_allowed_sha256": ("ab" * 32,)}))
    assert not model_required(settings)
