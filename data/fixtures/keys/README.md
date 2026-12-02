# TEST-ONLY fictional DKIM keys

These private keys sign the **synthetic** PayCheck corpus (`tools/corpus`). They belong to fictional domains,
protect nothing, and must never be used for real mail, real DNS or any production system. They are generated
for tests only and are not valid for any real domain or service (nothing is published in real DNS for them).
They are committed
only so that `python -m tools.corpus.generate` reproduces byte-identical messages on every machine
(RSA/Ed25519 key generation draws from the OS CSPRNG and cannot be seeded).

* One PEM file per `(selector, domain, algorithm, size)`; RSA keys are PKCS#1, Ed25519 keys are PKCS#8.
* Deleting a file makes the generator create a fresh key: documents stay identical, but DKIM signatures and
  the `p=` values in `dns_zone.json` change.
* Secret scanners will (correctly) notice private keys here; allow-list `data/fixtures/keys/` as test material.

## Rules for this directory

* Every key here is synthetic and test-only (93 PEM files at the time of writing, none reused elsewhere in the
  repository or in any deployment).
* Never replace or add a real key (a key that has ever been used for real mail, a real domain, a real service or
  any credential). If a real key is committed by mistake, treat it as compromised, rotate it and tell the security
  contact in `SECURITY.md`.
* Do not copy these keys into other places (deployment config, `.env` files, docs). Mounts and tests should
  reference only the files they need.
