# PayCheck deployment: hardened containers and the isolated staging stack

This directory holds the container images (`Dockerfile.api`, `Dockerfile.parser`), the staging topology
(`docker-compose.yml`, `docker-compose.staging.yml`) and the configuration of the services it runs
(`postgres/`, `nginx/`). Every setting below names the threat it mitigates, with a reference to the
**CIS Docker Benchmark** (recommendations cited by title, which is stable across editions, in §4 "Container
Images and Build File" and §5 "Container Runtime") and **NIST SP 800-190** *Application Container Security Guide*
(section 4 countermeasures). Threat and control IDs (T*nn*, C*nn*, TB*n*, D*n*) refer to `docs/THREAT_MODEL.md`.

## 1. Quick start

```bash
scripts/gen-dev-secrets.sh            # deploy/secrets/: key ring, DB passwords and DSNs, model-signing key pair
scripts/gen-dev-cert.sh               # deploy/secrets/: self-signed P-256 certificates (proxy, database)
docker compose -f deploy/docker-compose.yml up -d --build --wait     # or: make compose-up
curl --cacert deploy/secrets/proxy_tls_cert https://localhost:8443/api/health
scripts/compose-smoke.sh              # asserts the run-time hardening listed below (or: make compose-smoke)
```

Create the first administrator inside the API container (the password is read from a file, never an argument):

```bash
docker compose -f deploy/docker-compose.yml exec -T api \
  paycheck user create --username admin --display-name "Administrator" --role SYSTEM_ADMIN \
  --password-file /dev/stdin < my-password-file
```

The staging host adds the evidence-volume override (section 5):

```bash
sudo scripts/provision-staging-storage.sh
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.staging.yml up -d --build --wait
PAYCHECK_REQUIRE_NOEXEC=1 PAYCHECK_COMPOSE_FILES=deploy/docker-compose.staging.yml scripts/compose-smoke.sh
```

CI job `frontend-e2e` starts this stack on the runner with `deploy/docker-compose.e2e.yml` (profile `e2e`) and seeds
`data/fixtures/ledger_seed.json` only. That overlay is not a staging configuration: do not combine it with
`docker-compose.staging.yml`, do not publish the proxy off loopback, and do not point it at live DNS or any
third-party system. The seed writes throwaway passwords into `PAYCHECK_E2E_USERS_DIR` (git-ignored); delete that
directory when the suite finishes.

| Variable | Default | Purpose |
|---|---|---|
| `PAYCHECK_BIND_ADDRESS` | `127.0.0.1` | host interface for the proxy's published port (loopback = Rules of Engagement, `SECURITY.md`) |
| `PAYCHECK_HTTPS_PORT` | `8443` | published HTTPS port |
| `PAYCHECK_PUBLIC_ORIGIN` | `https://localhost:8443` | the only origin the API accepts for unsafe requests (CSRF) |
| `PAYCHECK_PROXY_SUBNET` / `PAYCHECK_PROXY_IP` | `172.30.80.0/24` / `.10` | fixed proxy address = the only source of trusted `X-Forwarded-*` |
| `PAYCHECK_VERSION` | `0.9.0` | image tag |
| `PAYCHECK_NATIVE_CTEST` | `1` | `0` skips the C++ unit tests during a local image build (CI never does) |
| `PAYCHECK_STAGING_STORE` | `/srv/paycheck-staging` | dedicated noexec filesystem for the staging override |

## 2. Trust zones

```mermaid
flowchart LR
  browser(["Finance user browser"])
  subgraph EDGE["edge zone (network: edge, the only published port)"]
    proxy["proxy: nginx 1.30, uid 101<br/>TLS 1.2/1.3, rate limits, Host allow-list"]
  end
  subgraph APP["application zone (network: proxy_net, internal)"]
    api["api: uvicorn/FastAPI, uid 10001<br/>root key ring, model public key"]
  end
  subgraph DATA["data zone (network: backend, internal)"]
    db[("db: PostgreSQL 16, uid 999<br/>TLS 1.3 + SCRAM only")]
    migrate["migrate (one-shot)<br/>role paycheck_migrator"]
  end
  subgraph SBX["sandbox zone (network_mode: none)"]
    parser["parser: PDF/OCR, uid 10002<br/>no secrets, 64 pids, 1 GiB"]
  end
  store[("volumes: quarantine, appdata")]
  models[("models/: signed bundles, read-only")]
  browser -->|"HTTPS 127.0.0.1:8443"| proxy
  proxy -->|"HTTP api:8000, X-Forwarded-* trusted from the proxy IP only"| api
  api -->|"TLS verify-full + channel binding, role paycheck_app"| db
  migrate -->|"SET ROLE paycheck_owner"| db
  api -->|"Unix socket 0660, group 10003; output untrusted"| parser
  api --> store
  models -.->|"Ed25519-verified"| api
```

| Zone | Service | Networks | Holds | Assumes |
|---|---|---|---|---|
| edge (TB1/TB2) | `proxy` | `edge` (published 127.0.0.1:8443), `proxy_net` | proxy TLS key | Internet-facing; may be probed constantly |
| application | `api` | `proxy_net`, `backend` (both `internal`) | root key ring, DB app password, model public key | trusted code, untrusted input |
| data (TB4/TB5) | `db`, `migrate` | `backend` (`internal`) | data, SCRAM verifiers, DB TLS key | reachable only from api/migrate |
| sandbox (TB3) | `parser` | none (`network_mode: none`) | nothing | **assume compromised** by a hostile PDF (T33) |

`internal: true` networks have no route off the host. Docker's embedded DNS also stops forwarding external names
for a container whose networks are all internal (verified in the Docker Engine v28.5.2 source:
`libnetwork/resolver.go` forwards from the host namespace only when `Sandbox.hasExternalAccess()`), so neither the
API nor the database can exfiltrate data, even over DNS (NIST SP 800-190 §4.4.2 "unbounded network access";
§4.3.3 "poorly separated inter-container network traffic"; §4.3.4 "mixing of workload sensitivity levels").
The parser has no network stack beyond loopback: no exfiltration, no command-and-control callbacks, no lateral
movement to the database, no DNS (threat model C44).

### Which secret reaches which container

Least privilege for secrets (NIST SP 800-190 §4.1.4 "embedded clear text secrets": provided at run time, never baked
into images; `.dockerignore` denies `deploy/secrets/` to every build context):

| Secret (`deploy/secrets/`) | db | migrate | api | parser | proxy | never mounted |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| `db_superuser_password` | x | | | | | |
| `db_app_password`, `db_auditor_password`, `db_migrator_password` | x (init only) | | | | | |
| `db_tls_key` | x | | | | | |
| `db_tls_cert` (pinned server cert) | x | x | x | | | |
| `db_migrator_url` | | x | | | | |
| `db_app_url` | | | x | | | |
| `root_keys` | | | x | | | |
| `model_signing_public_key` | | | x | | | |
| `proxy_tls_cert`, `proxy_tls_key` | | | | | x | |
| `model_signing_private_key(.pem)` | | | | | | x (`make train` on the host only - TB6) |

Files are created mode 0644 inside a 0700 directory: each container runs as its own non-root uid and Compose
file secrets are bind mounts that keep the host mode, so the directory is the host-side access control. The
PostgreSQL key is the exception that PostgreSQL itself enforces (owner-only, ≤ 0600): `postgres/entrypoint.sh`
copies it to a private tmpfs before the server starts. Secrets are passed as `*_FILE` paths
(`paycheck/config.py`), never as environment values, so they do not appear in `docker inspect`, `/proc/*/environ`
or crash reports.

## 3. Images (`Dockerfile.api`, `Dockerfile.parser`)

| Control | Threat mitigated | CIS Docker Benchmark (§4) | NIST SP 800-190 |
|---|---|---|---|
| Multi-stage build; runtime has no compiler, toolchain, pip, setuptools or wheel (the build fails if `cc`, `gcc`, `make`, `ld`... exist) | an attacker with code execution cannot build or install tooling; smaller vulnerability surface | "Ensure that unnecessary packages are not installed in the container" | 4.1.1, 4.1.2 |
| Trust-zone dependency split: no PDF/OCR decoders in the API image; no DB driver, crypto or web framework in the parser image; no scikit-learn/joblib in either | hostile-document decoders never load in the process that holds the key ring; CWE-502 model loading is impossible, not merely forbidden | "...unnecessary packages are not installed..." | 4.1.2, 4.3.4 |
| Python packages only from the hash-pinned lock: `--require-hashes --no-deps --only-binary=:all:`, reviewed sdist allow-list (`dkimpy`), `--no-build-isolation` with a hash-pinned build back end, `pip check` | dependency confusion, compromised index or mirror, re-uploaded releases, unreviewed transitive dependencies, unverified build-time downloads (T37) | "Ensure only verified packages are installed" | 4.1.1, 4.1.3, 4.1.5 |
| `npm ci --ignore-scripts` against the integrity-checked lockfile; `npm audit signatures` in CI | malicious install scripts (the most common npm compromise path), lockfile drift | "Ensure only verified packages are installed" | 4.1.3 |
| Official base images by tag and manifest-list digest (`python:3.12-slim-bookworm`, `debian:bookworm-slim`, `node:22-bookworm-slim`, and the compose `postgres` / `nginx` images), `trustedRegistries: docker.io` in hadolint | untrusted or swapped base images | "Ensure that containers use only trusted base images" | 4.1.5, 4.2.1 |
| OS packages only from the digest-pinned base image: no `apt-get upgrade` (#119); security updates through Dependabot digest bumps, plus the weekly scheduled CI rebuild and Trivy scan | known-vulnerable OS packages between base-image releases; images that differ between two builds of the same commit | "Ensure images are scanned and rebuilt to include security patches"; "Ensure update instructions are not used alone in Dockerfiles" (the parser's install and list clean-up share one `RUN`) | 4.1.1, 4.2.2 |
| `USER 10001:10001` (API), `10002:10003` (parser), numeric | a compromised process is not root inside the container, nor host root after an escape | "Ensure that a user for the container has been created" | 4.4.3, 4.5.4 |
| Distinct uids for API and parser | an escape from the most exposed component does not land as the uid that owns the key-holding process (no ptrace or `/proc/<pid>/mem` access to it) | - | 4.3.4, 4.5.2 |
| Application code root-owned, not writable by the service uid | code modification even if the root filesystem were writable | - | 4.4.4 |
| setuid/setgid bits stripped (`find / -perm /6000 -exec chmod a-s`) | privilege escalation through setuid binaries (defence in depth with no-new-privileges) | "Ensure setuid and setgid permissions are removed" | 4.4.3 |
| No secrets in any layer; deny-by-default `.dockerignore`; Trivy `--scanners secret` | credentials extracted from a published image | "Ensure secrets are not stored in Dockerfiles" | 4.1.4 |
| `COPY` only, never `ADD`; no `# syntax=` directive (no front-end image pulled at build time) | remote-URL fetches and archive auto-extraction during build | "Ensure that COPY is used instead of ADD in Dockerfiles" | 4.1.3 |
| `HEALTHCHECK` (API: `/api/health` over loopback; parser: socket accepts connections) | a wedged service keeps receiving traffic; `depends_on: service_healthy` ordering | "Ensure that HEALTHCHECK instructions have been added to container images" | 4.4.3 |
| Precompiled byte-code, `PYTHONDONTWRITEBYTECODE=1`, `PYTHONSAFEPATH=1`, `python -I` | read-only filesystem compatibility; module hijacking through the working directory or `PYTHON*` variables | - | 4.4.4 |
| App made importable by a `.pth` file + generated console script instead of `pip install .` | the PEP 517 build back end would be the one artefact installed without hash verification | "Ensure only verified packages are installed" | 4.1.3 |
| Thread pools capped (`OMP_*`, `OPENBLAS_NUM_THREADS=1`) | libraries spawning one thread per host CPU exhaust `pids_limit` (threads count) and crash under load | - | 4.4.3 |
| OCI labels (`org.opencontainers.image.*`: version, revision, created, source, base.name) | provenance: which commit and base an image came from during incident response | - | 4.2.2 |
| Native scorer built by `scripts/build-native.sh` (FORTIFY_SOURCE=3, `_GLIBCXX_ASSERTIONS`, stack protector, stack-clash protection, CET/BTI, full RELRO, NX stack, `-ftrivial-auto-var-init=zero`, `-ffp-contract=off`) and verified by `scripts/check-elf-hardening.sh` | memory-corruption exploitation of the C++ parser of model files; silent FP divergence from the Python scorer | - | 4.4.4 |

**Base-image update policy (#119).** The Dockerfiles do not run `apt-get upgrade`: a build is reproducible from
the pinned digests, and OS security fixes reach the images only when the digest moves. Dependabot's `docker` and
`docker-compose` ecosystems cover every Dockerfile and compose file under `deploy/` (checked by
`tests/ops/test_image_digests.py`) and open digest bumps every Monday. Review and merge those PRs within the week;
the weekly scheduled CI run rebuilds both images and gates them on Trivy (fixable HIGH/CRITICAL), so a stale pin
shows up there. A fix that cannot wait for the upstream image is handled by bumping the digest by hand, not by
adding `apt-get upgrade` back.

## 4. Run time (`docker-compose.yml`)

| Setting | Threat mitigated | CIS Docker Benchmark (§5) | NIST SP 800-190 |
|---|---|---|---|
| `read_only: true` on every service; explicit `tmpfs` for `/tmp` and run directories | persistence, tampering with binaries/config, dropped tooling | "Ensure that the container's root filesystem is mounted as read only" | 4.4.3, 4.4.4 |
| tmpfs `noexec,nosuid,nodev` (`/tmp`, socket volume, run dirs) | write-then-execute of dropped payloads; device-node and setuid tricks | "...mounted as read only" (complement) | 4.4.4 |
| `cap_drop: [ALL]`, no `cap_add` anywhere (PostgreSQL runs as uid 999 from the start, so not even the entrypoint's `gosu` capabilities are needed; nginx binds unprivileged port 8443) | kernel attack surface through capabilities (`CAP_NET_RAW` spoofing, `CAP_DAC_OVERRIDE`, `CAP_SYS_CHROOT`...) | "Ensure that Linux kernel capabilities are restricted within containers"; "Ensure that privileged ports are not mapped within containers" | 4.4.3 |
| `security_opt: no-new-privileges:true` | gaining privileges through setuid binaries or file capabilities after an exploit | "Ensure that the container is restricted from acquiring additional privileges" | 4.4.3 |
| no `privileged`, no `seccomp=unconfined`, no `apparmor=unconfined`: Docker's default seccomp profile and (where available) AppArmor `docker-default` stay active | ~44 dangerous syscalls (`keyctl`, `bpf`, `mount`, `unshare`...) used in container escapes | "Ensure that privileged containers are not used"; "Ensure the default seccomp profile is not Disabled" | 4.4.3, 4.5.2 |
| `pids_limit` (parser 64, API 256), `mem_limit` = `memswap_limit`, `cpus` | fork bombs, decompression and pixel bombs (T28), upload floods (T29); no swap means key material is not paged to the host disk | "Ensure that the PIDs cgroup limit is used"; "Ensure that the memory usage for containers is limited"; "Ensure that CPU priority is set appropriately on containers" | 4.4.3 |
| `ulimits: core: 0`, `nofile` | core dumps writing the key ring, credentials or document contents to disk; descriptor exhaustion | "Ensure that the default ulimit is overwritten at run time if needed" | 4.4.3 |
| `ipc: private`, no host PID/UTS/user/network namespaces, no device mounts, no Docker socket | shared-memory snooping; host process visibility; container-to-host escalation | "Ensure that the host's IPC namespace is not shared" (and the network, PID, UTS, user-namespace equivalents); "Ensure that the Docker socket is not mounted inside any containers"; "Ensure that host devices are not directly exposed to containers" | 4.4.3, 4.5.2 |
| User-defined networks; `internal: true` for proxy_net/backend; parser `network_mode: none` | lateral movement, exfiltration (including DNS tunnelling), the default `docker0` bridge where every container can reach every other | "Ensure that Docker's default bridge 'docker0' is not used"; "Ensure that the host's network namespace is not shared" | 4.3.3, 4.4.2 |
| Only the proxy publishes a port, bound to `127.0.0.1` by default | exposing the staging stack (and the database) to the LAN | "Ensure that only needed ports are open on the container"; "Ensure that incoming container traffic is bound to a specific host interface" | 4.4.2 |
| `init: true` (tini) | zombie per-document workers; signals not forwarded for graceful shutdown | - | 4.4.3 |
| healthchecks + `depends_on: condition: service_healthy / service_completed_successfully` | the API serving before migrations finish or before the parser is listening | "Ensure that container health is checked at runtime" | 4.4.3 |
| json-file logging with rotation (10 MB x 5) | a log flood filling the host disk (A5 availability) | - | 4.5.5 |
| `restart: unless-stopped` | availability of the payment run (A5). Deliberate deviation from "Ensure that the 'on-failure' container restart policy is set to '5'": crash loops are caught by health checks and monitoring instead | (deviation documented) | - |

**Proxy (`nginx/nginx.conf`)** - TLS 1.2/1.3 only, ECDHE + AEAD suites (Mozilla "intermediate" without DHE), no
session tickets, no 0-RTT; on Debian trixie's OpenSSL 3.5 the default key-exchange groups include the hybrid
post-quantum `X25519MLKEM768`. HSTS; `server_tokens off`; Host allow-list (`421` otherwise: DNS-rebinding and
Host-header poisoning); method allow-list; `client_max_body_size` 128 KiB - the size of the in-memory body buffer,
so a JSON body never touches the disk - raised to 13 MB only on `POST /api/invoices` (C40, C90); `limit_req` zones
for credential guessing (`/api/auth/login`, password change, MFA verification - 6/min), the rest of `/api/auth/`,
uploads, step-up endpoints and the whole API (T29, T30); `limit_conn`; slow-client timeouts; JSON requests are
buffered in full, so the API always receives a complete, length-delimited request, while uploads are streamed to the
API - which authenticates and authorises before it reads a body - with `Content-Length` required and
`Transfer-Encoding` refused (`411`), so there is no chunked/Content-Length ambiguity between two HTTP parsers;
`proxy_next_upstream off` (a non-idempotent approval is never replayed); FastAPI's `/api/docs`
and `/api/openapi.json` blocked at the edge; JSON access log with `escape=json` and no query strings (CWE-117,
data minimisation). Security headers follow "upstream wins, the edge fills gaps": the API sets them, nginx adds a
header only to responses that lack it (its own 413/421/429/502 pages), so a header is never duplicated and the
API's `X-Request-ID` reaches the client unchanged (nginx logs both ids for correlation).
**Edge changes of security review round 3** (`docs/handoff/auth-round2.md` section 7; T64, T65, C89, C90):

| Setting in `nginx/nginx.conf` or `docker-compose.yml` | Threat it mitigates |
|---|---|
| Every `limit_req`/`limit_conn` zone is keyed on `$client_key`: the IPv4 address, or the IPv6 **/64** (a `map` over the textual address) - the same key the API's own limiter uses. The listener is still IPv4-only; the keys matter as soon as an IPv6 listener or a dual-stack front is added | one IPv6 customer owning a /64 would otherwise have 2^64 separate budgets |
| The step-up zone (10/min) and `limit_conn authconn 2` cover all five step-up routes: approvals, call-backs, mandate activation, call-back-number verification and exports | each step-up holds an Argon2 reservation in the API |
| Slow readers: `proxy_buffer_size 16k` + `proxy_buffers 8 32k` (272 KiB per connection) hold every JSON answer whole, so the API connection is released at once; responses never spill to temp files (`proxy_max_temp_file_size 0`) | clients that read slowly would otherwise hold the API's 100 connections (uvicorn `--limit-concurrency`) |
| `location /assets/`: the console's hashed bundles are served from an nginx cache (`proxy_cache_path /tmp/assets-cache`, at most 24 MiB, key = path). Only answers the API itself marks cacheable are stored, so made-up names cannot fill it and nothing under `/api/` can enter it | the only large answers an anonymous client can request reach the API once per file |
| Page previews (`/api/invoices/{id}/pages/{n}`): about 1 MiB of buffers (`proxy_buffers 16 64k`) and caps of 6 in flight per client (`pageconn`) and 32 overall (`pagesall`) | previews are the answers that regularly exceed the default buffers; stalled ones can hold at most 32 of the API's connections |
| `limit_conn perip 30` is repeated in every location that declares a limit of its own | nginx inherits `limit_conn` only into locations that declare none: the upload and step-up locations had silently lost the per-client cap |
| Proxy container: `/tmp` tmpfs 48 MiB (pid file and the bundle cache), `mem_limit` 512 MiB | bounds what stalled answers, previews and the cache can occupy |

The API's matching settings are code defaults that the environment can override (`docs/OPERATIONS.md` section 1):
`PAYCHECK_ARGON2_ANONYMOUS_SHARE_PERCENT` (50) and `PAYCHECK_ARGON2_ANONYMOUS_MAX_WAITING` (4) - logins without a
device cookie get at most that share of the Argon2 budget and that many waiting places, and `503` beyond them - and
one multipart upload in flight per user (fixed; `PAYCHECK_UPLOAD_MAX_CONCURRENT`, 4, per process), accepted only on
`POST /api/invoices` from a holder of `invoice.upload`.

**Not yet done: this file has never been parsed by nginx.** No nginx binary and no Docker daemon exist in the
project's environment; `tests/security/test_edge_config.py` and `tests/traceability/test_trace_round2_auth.py` check
the configuration as text (and execute the `map` regular expressions in Python). Run `nginx -t` in the image - for
example `docker compose -f deploy/docker-compose.yml run --rm --no-deps --entrypoint nginx proxy -t` (the service
overrides the image's entrypoint; this command line has itself not been executed here) - and then
`scripts/compose-smoke.sh` before any release: round 3 added `map` with named captures, `proxy_cache_path` and
`proxy_cache*`, `proxy_buffers` and `limit_conn_zone $server_name`.

**HSTS on `localhost`:** browsers that honour HSTS for `localhost` will then upgrade `http://localhost:5173`
(the Vite dev server) too; use `https://127.0.0.1:8443` for the stack (HSTS is never applied to IP literals,
RFC 6797 §8.1.1) or clear the entry (`chrome://net-internals/#hsts`).

**Proxy-header trust.** uvicorn runs with `--proxy-headers` and `FORWARDED_ALLOW_IPS` = the proxy's fixed address
(the image default is loopback, i.e. trust nobody). Without it every client would appear as the proxy, and the
API's per-IP login limiter (C41) would become one global bucket that any attacker could exhaust; trusting the
headers from anyone would let clients choose their address and evade that limiter. nginx overwrites
`X-Forwarded-For` with the TCP peer instead of appending to a client-supplied value.

**Database (`postgres/`)** - `pg_hba.conf` has no `trust`, `password`, `md5`, `ident` or `peer`: `hostssl` +
`scram-sha-256` for the three login roles, only to the `paycheck` database, only from `samenet` (the internal
backend network); the superuser is refused over the network; every non-TLS attempt is rejected explicitly. TLS 1.3
minimum. Clients pin the server certificate (`sslmode=verify-full`, `sslrootcert`) and require SCRAM channel binding
(`channel_binding=require`), so a man-in-the-middle cannot downgrade to password-revealing authentication. The init
script creates the roles from `db/bootstrap_roles.sql` (single source of truth) plus `paycheck_migrator`, which can
`SET ROLE paycheck_owner` but inherits none of its privileges; it revokes `CONNECT`, `TEMPORARY` and `CREATE` from
PUBLIC; it gives each role connection caps and statement/lock/idle timeouts (CWE-400, T32); it sets
`search_path = paycheck, pg_temp` (CVE-2018-1058 class); and it never lets a password reach the server log even though
`log_statement = 'ddl'` (statement logging is disabled for that session). Logging: connections, disconnections, DDL,
lock waits, with `user=%u db=%d app=%a client=%h sqlstate=%e` in every line and bind values never logged. Data
checksums detect out-of-band tampering with data files.

## 5. Why the quarantine volume needs the staging override

The threat model asks for the quarantine store (D2) to be mounted `noexec,nosuid,nodev`. **A Docker named volume
cannot carry those flags**, and a compose file that writes `driver_opts: {type: none, o: "bind,noexec,nosuid,nodev"}`
only *looks* compliant:

* Docker's local volume driver passes the options straight to `mount(2)` (`volume/local/local_unix.go`, Engine
  v28.5.2). For a fresh `MS_BIND` the kernel ignores every flag except `MS_REC`; `moby/sys/mount` (v0.3.5) re-applies
  only `ro` by a second remount (`broflags = MS_BIND | MS_RDONLY`). Reproduced on this project's build host: the raw
  `mount(2)` call with `MS_BIND|MS_NOEXEC|MS_NOSUID|MS_NODEV` succeeds and yields a plain `rw,relatime` mount.
* Container volume options accept only `rw`/`ro`, SELinux labels, propagation, `nocopy` and consistency
  (`volume/mounts/linux_parser.go`); `noexec` exists only for tmpfs mounts, which do not persist.

What *does* work, and what `docker-compose.staging.yml` uses: the kernel copies a mount's per-mount flags to every
bind mount made from it (also reproduced on the build host). Binding a directory of a filesystem that is mounted
`noexec,nosuid,nodev` on the host gives a `noexec,nosuid,nodev` mount inside the container.
`scripts/provision-staging-storage.sh` creates such a filesystem; `scripts/compose-smoke.sh` reads
`/proc/self/mountinfo` inside the API container and fails (`PAYCHECK_REQUIRE_NOEXEC=1`) if the flags are missing.

With the base file alone (developer laptops): `nosuid` and `nodev` are still in effect for the API because
no-new-privileges makes the kernel ignore setuid bits and `cap_drop: ALL` + the device cgroup prevent creating or
opening device nodes. Only `noexec` is missing, and its marginal value is bounded: it blocks `execve` of a dropped
native binary and `mmap(PROT_EXEC)` of a dropped library, but not a script run by an interpreter that is already
present. The base file therefore keeps persistence (invoices must be retained six years) and the staging host
enforces the full property.

## 6. Supply chain

* **Python:** `requirements/*.in` (split by trust zone) → `scripts/lock.sh` (pip-compile `--generate-hashes`, Python
  3.12) → `requirements/*.txt`. `scripts/check_locks.py` fails CI if pyproject and the locks drift. Installs:
  `scripts/pip-install-locked.sh` (images, CI, `make install`).
* **npm:** exact pins (`save-exact`), integrity hashes in `package-lock.json`, `npm ci --ignore-scripts`,
  `npm audit --audit-level=high`, `npm audit signatures`.
* **Images:** every registry `FROM` and every registry compose `image:` is `tag@sha256:<manifest-list digest>`.
  The tag names the release; the digest fixes the bytes. Dependabot's `docker` and `docker-compose` ecosystems
  update the tag and the digest together (a digest-only pin would hide which release moved). The CI postgres
  service container stays on `postgres:16-bookworm` so that job still tracks patch releases between digest bumps;
  it is not the image that gets built or shipped. Resolve a replacement digest with:
  ```bash
  docker buildx imagetools inspect python:3.12-slim-bookworm --format '{{json .Manifest.Digest}}'
  ```
  `tests/ops/test_image_digests.py` fails the build if a registry `FROM` or compose `image:` drops its digest.
* **Scanning:** pip-audit (every lock), npm audit, Trivy (OS + language packages + secrets in both images; fails on
  fixable HIGH/CRITICAL), gitleaks (full history), Semgrep (`.semgrep/`), bandit, hadolint, shellcheck.
* **SBOMs:** CycloneDX for every Python lock (`cyclonedx-py`), the npm lockfile (`npm sbom`) and both built images
  (Trivy, including OS packages) - uploaded as CI artefacts. `make sbom` produces the first two locally.
* **Base image lifecycle:** Debian 12 "bookworm" left regular security support in June 2026 and is now covered by
  Debian LTS until June 2028; nginx 1.30 already ships on Debian 13 "trixie". Plan the move of the Python and
  PostgreSQL images to `-trixie` variants within the project's support window.

## 7. Operations

* **Key rotation:** add a new entry to `root_keys` (`paycheck keys generate-root --key-id k2 --out ...`), keep the old
  one for decryption, set `PAYCHECK_ACTIVE_KEY_ID=k2`, restart the API. `PAYCHECK_BLIND_INDEX_KEY_ID` changes only
  together with a re-index.
* **Audit checkpoints:** schedule `docker compose exec -T api paycheck audit checkpoint` (host cron or systemd timer)
  to bound the unsigned window after the last checkpoint (T12); `paycheck audit verify` exits 3 on any integrity
  problem.
* **Re-initialising the database** needs an empty volume (`docker compose down -v`): the init script runs once.
* **Major-version moves** need `pg_dump` from the old server and a restore into a fresh volume, or
  `pg_upgrade`. Changing the image tag does not migrate the data directory. PostgreSQL refuses to start a
  cluster created by a newer major. The database entrypoint (`deploy/postgres/check-pg-major.sh`) reads
  `PG_VERSION` and exits before `postgres` if that major is newer than the image. A missing `PG_VERSION` is a
  new volume and is left for initdb. Issue #37 rolled the image back from 19 to 16 (the version CI tests;
  the forward path is #24, 16 to 17, staged). This repository holds no data directory, and no staging host
  is defined here (#51), so there is no in-repo volume from the brief period main was on 19. Any machine
  that did `docker compose up` against that main with a fresh or upgraded volume must dump it with a 19
  server if the data is worth keeping, or delete the volume and start again on 16.
* **Logs:** every service logs to stdout/stderr (JSON from nginx); ship the Docker log stream to the SIEM.

## 8. Host prerequisites and residual risks

These are outside what a compose file can enforce, and are recommended for any shared staging host:

* rootless Docker or `userns-remap`, so container uid 0 or 10001 is not a real host uid (CIS "Enable user
  namespace support"; NIST 4.5.2);
* AppArmor or SELinux enforcing on the host (Docker then applies `docker-default` / `container_t` automatically);
* egress filtering for the `edge` bridge (`DOCKER-USER` iptables chain): nginx never needs outbound connections;
* a stronger sandbox runtime for the parser, e.g. gVisor (`runtime: runsc`), which interposes a user-space kernel
  between hostile-document code and the host kernel (NIST 4.5.2 "shared kernel");
* image signing and verification (cosign / Docker Content Trust) once images are pushed to a registry (NIST 4.2);
* a custom seccomp profile for the parser narrower than Docker's default.

What was and was not verified when this was written is recorded in `docs/handoff/devsecops.md`.
