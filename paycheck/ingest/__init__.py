"""Invoice ingestion: quarantine storage, two-transaction upload, sandboxed analysis and risk assessment.

* :mod:`paycheck.ingest.service` - :func:`~paycheck.ingest.service.ingest_invoice` and
  :func:`~paycheck.ingest.service.reanalyse`;
* :mod:`paycheck.ingest.analysis` - supplier match, payee-mandate resolution, features and assessment (shared with
  field corrections);
* :mod:`paycheck.ingest.storage` - content-addressed private file stores (quarantine, page previews, exports);
* :mod:`paycheck.ingest.redaction` - confidential field regions blacked out of page previews (T21/C32);
* :mod:`paycheck.ingest.fields` - encrypted extracted fields and server-side validation of operator corrections;
* :mod:`paycheck.ingest.email_meta` - the descriptive e-mail envelope recorded before analysis.
"""
