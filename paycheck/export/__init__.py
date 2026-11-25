"""Signed payment-batch export (UK bulk-payment CSV + Ed25519-signed canonical manifest).

* :mod:`paycheck.export.service` - ``create_batch`` (step-up, re-verification of every approval against the
  current database state, CSV, manifest, batch rows, AUTHORISED -> BATCHED), ``download`` (digest + signature
  re-verified before serving), listings and the public signature document;
* :mod:`paycheck.export.csvfile` - the CSV writer with formula-injection neutralisation;
* :mod:`paycheck.export.manifest` - canonical manifest, signing and verification
  (domain ``b"PAYCHECK-PAYMENT-BATCH-V1"``, key ``Keyring.signing_key("export-signing")``).
"""

from paycheck.export.service import create_batch, download, list_batches, signature_document

__all__ = ["create_batch", "download", "list_batches", "signature_document"]
