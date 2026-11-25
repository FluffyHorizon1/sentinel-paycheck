"""PayCheck - invoice mandate-fraud detection and dual-control payment approval.

Team Sentinel (CITY2165). The package is organised by trust boundary:

* ``paycheck.provenance``  - email header / SPF / DKIM / DMARC / lookalike-domain analysis
* ``paycheck.document``    - quarantined, sandboxed PDF and OCR invoice parsing
* ``paycheck.features``    - deterministic feature engineering shared by training and serving
* ``paycheck.ml`` / ``paycheck.risk`` - signed model bundles, inline scorer, rules + ML risk engine
* ``paycheck.auth`` / ``paycheck.audit`` - identity, sessions, RBAC, tamper-evident audit chain
* ``paycheck.ledger`` / ``paycheck.policy`` / ``paycheck.export`` - supplier ledger, dual-control
  approval state machine, signed payment batch export
* ``paycheck.api`` - FastAPI web console back end

``paycheck.contracts`` holds the typed data contracts that cross module boundaries.
"""

__version__ = "0.9.0"
