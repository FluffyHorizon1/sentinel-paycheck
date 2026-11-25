# TEST-ONLY fictional DKIM keys

These private keys sign the **synthetic** PayCheck corpus (`tools/corpus`). They belong to fictional domains,
protect nothing, and must never be used for real mail, real DNS or any production system. They are committed
only so that `python -m tools.corpus.generate` reproduces byte-identical messages on every machine
(RSA/Ed25519 key generation draws from the OS CSPRNG and cannot be seeded).

* One PEM file per `(selector, domain, algorithm, size)`; RSA keys are PKCS#1, Ed25519 keys are PKCS#8.
* Deleting a file makes the generator create a fresh key: documents stay identical, but DKIM signatures and
  the `p=` values in `dns_zone.json` change.
* Secret scanners will (correctly) notice private keys here; allow-list `data/fixtures/keys/` as test material.
