"""Model loading at application start-up: one load per app (router lifespan), and fail-closed rules-only mode with a
``security.model_rejected`` audit event when the deployed bundle does not verify (threat T13)."""

from __future__ import annotations

import pytest

from paycheck.db.repositories import fetch_all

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
