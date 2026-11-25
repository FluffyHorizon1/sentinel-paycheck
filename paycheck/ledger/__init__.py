"""Supplier ledger: the verified reference data every fraud control compares an invoice against.

* :mod:`paycheck.ledger.repository` - suppliers, verified domains and sender addresses, callback contacts and
  bank mandates, with field-level AES-256-GCM (AAD ``FieldContext(table, column, <row public_id>)``) and keyed
  blind indexes for equality search (``bank_account_index``, ``phone_index``);
* :mod:`paycheck.ledger.matching` - :func:`match_supplier` (provenance -> VAT -> company number -> conservative
  name; never fuzzy by domain);
* :mod:`paycheck.ledger.history` - :func:`supplier_directory` and :func:`history_for` (strictly-before-``as_of``
  history, identical for replay and live scoring).

See docs/handoff/workflow.md.
"""

from paycheck.ledger.history import history_for, supplier_directory
from paycheck.ledger.matching import SupplierMatch, match_supplier

__all__ = ["SupplierMatch", "history_for", "match_supplier", "supplier_directory"]
