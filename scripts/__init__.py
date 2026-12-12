"""Operational scripts run by Make and CI.

``tests/ops/test_corpus_eval_schedule.py`` imports ``scripts.check_eval_baseline``.
This file makes ``scripts`` a regular package so that import works under pytest.
The workflow runs ``python scripts/check_eval_baseline.py`` as a file, which does not need the package.
"""
