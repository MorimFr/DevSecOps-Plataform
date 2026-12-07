# Runbook (draft, Phase 01)

> Installation and operation of the Docker foundation. Scope: Phase 01 (no analysis features yet). Linux,
> Windows + Docker Desktop and Windows + Docker Engine inside WSL2. Remote deployment (VPS/Azure, SSH tunnel) is
> completed in Phase 07.

## 1. Deployment prerequisites (owner conditions, binding)

These come from the owner's residual-risk decisions (THREAT-MODEL §6). A deployment that does not meet them is outside
the accepted risk.

| Condition | Risk | How |
|---|---|---|
| Full-disk encryption on every host that processes sensitive code | RR-3 | BitLocker (Windows), LUKS (Linux), Azure Disk Encryption |
| One operator per installation. Remote deployments: individual SSH keys, no shared accounts | RR-5 | SSH key-only login per person (ADR-015) |
| Host swap, hibernation and crash-dump protections applied **before** use with sensitive data | RR-7 | §6 below |

## 2. Host requirements

| Item | Requirement | Checked by |
|---|---|---|
| Docker Engine | ≥ 26.0 (internal networks do not forward external DNS, CVE-2024-29018) | `make preflight` |
| Docker Compose | v2 ≥ 2.24 | `make preflight` |
| `vm.max_map_count` | ≥ 524288 | `make preflight` (read-only) |
| `fs.file-max` | ≥ 131072 | `make preflight` |
| Memory | Targets: ≤ 3 GiB at rest, ≤ 6 GiB during analyses (to be validated; ARCHITECTURE §12) | `make preflight` (warning only) |
| Free disk | ~10 GiB (images ~1.5 GiB, SonarQube/PostgreSQL volumes) | `make preflight` (warning) |
| Port | `127.0.0.1:3000` free | `make preflight` |
| Host tools | `bash`, `make` (optional), `git`, coreutils. No Python/Node needed on the host. | — |

Docker Desktop may only be used within its licence terms (ADR-016). Docker Engine inside a WSL2 distribution is the
licence-free alternative on Windows.

## 3. First start

```bash
make preflight     # read-only checks; changes nothing
make up            # = bash deploy/scripts/up.sh
```

`make up` runs, in order: preflight → secret generation (first run only, `deploy/secrets/`, git-ignored) → image
build → `postgres`, `sonarqube`, `backend`, `scanner` until healthy → SonarQube bootstrap (replaces the default
`admin` password, sets `sonar.forceAuthentication=false`, default project visibility private, verifies anonymous
users are read-only) → `frontend` (the only published service). The frontend starts last, so the default SonarQube
password is never reachable through `127.0.0.1`.

Always start the stack with `make up` (or `bash deploy/scripts/up.sh`), not with a bare `docker compose up`: only the
script guarantees the bootstrap runs before the frontend publishes `/sonarqube`. After `make reset`, a bare
`docker compose up` would expose a fresh SonarQube with the default `admin` password on `127.0.0.1:3000` until the
bootstrap runs.

Open `http://127.0.0.1:3000`. SonarQube: `http://127.0.0.1:3000/sonarqube/` (anonymous, read-only).

Without `make` (e.g. Git Bash on Windows): `bash deploy/scripts/up.sh`, and likewise for the other scripts.

The first start initialises the SonarQube database and indices and takes several minutes. Later starts are faster.

## 4. Daily operation

| Task | Command |
|---|---|
| Status | `make ps` |
| Logs | `make logs` or `make logs SERVICE=sonarqube` |
| Stop (data kept) | `make down` |
| Start again | `make up` (idempotent; add nothing) |
| Hardening check | `make harden-check` (ST-HARD-01/02) |
| Network isolation check | `make net-check` (ST-NET-01, ST-SQ-05, communication matrix, H-01, H-23) |
| Swap protection check | `make swap-check` (ST-DATA-03 / H-03; two short-lived 160 MiB containers, no network) |
| All runtime security checks | `make test-sec` |
| Resource snapshot | `make measure` |
| Static checks and unit tests | `make check` |

## 5. Reset (destructive)

`make reset` removes **only** the Compose project `dsp`: its containers, networks and the volumes `dsp_postgres_data`,
`dsp_sonarqube_data`, `dsp_sonarqube_extensions`. It asks you to type `reset` (non-interactive:
`DSP_CONFIRM_RESET=yes`). Secrets are kept unless `DSP_RESET_SECRETS=yes`. Nothing else on the host is touched.

Deleting a volume frees disk blocks but does not overwrite them (RR-3). Full-disk encryption is the control for
physical remanence.

## 6. Platform notes

### 6.1 Linux (reference platform)

```bash
sudo sysctl -w vm.max_map_count=524288 fs.file-max=131072          # if preflight reports lower values
printf 'vm.max_map_count=524288\nfs.file-max=131072\n' | sudo tee /etc/sysctl.d/99-sonarqube.conf
```

RR-7: disable swap or use encrypted swap (`cryptswap`), disable hibernation, and disable or restrict kernel crash dumps
(`kdump`, `systemd-coredump` with `Storage=none`).

### 6.2 Windows 11 + Docker Desktop (WSL2 backend)

- Observed on the development workstation: Docker Desktop's VM reports `vm.max_map_count = 1048576`, which already
  meets the requirement (H-07, see the Phase 01 report).
- VM memory and swap are set in `%UserProfile%\.wslconfig`. Example (applied with `wsl --shutdown`, which stops
  every WSL distribution and Docker Desktop):

  ```ini
  [wsl2]
  memory=7GB
  swap=0
  ```

  `memory` must cover the analysis target (≤ 6 GiB for the stack, plus the VM). `swap=0` is the RR-7 protection for
  the VM. The platform never changes this file.
- RR-7 on the Windows host: `powercfg /hibernate off` (admin) and restrict crash dumps (System → Advanced → Startup and
  Recovery → Write debugging information: *None* or *Small memory dump*).
- The Windows host itself must have enough free RAM. If Windows pages the WSL2 VM, SonarQube stalls (observed in
  Phase 01; see the report).

### 6.3 Windows 11 + Docker Engine inside WSL2

Same as Linux inside the distribution (sysctl in `/etc/sysctl.d/`, `[boot] command=` in `/etc/wsl.conf` if the
setting does not persist), plus the `.wslconfig` memory/swap notes above. No Docker Desktop licence is needed.

## 7. Troubleshooting

| Symptom | Cause | Action |
|---|---|---|
| Preflight: port 3000 already published | Another container or process uses it | Stop it, or set `DSP_PUBLIC_PORT` (OAuth redirect URIs assume 3000) |
| Preflight: `vm.max_map_count` too low | Host/VM kernel setting | §6 (the platform never changes host settings) |
| SonarQube `unhealthy` on first start | Slow first initialisation (CPU/memory contention) | `make logs SERVICE=sonarqube`; wait for `SonarQube is operational`, then `make up` again |
| SonarQube bootstrap: "admin login fails with both…" | The admin password was changed outside the platform | `make reset` (destroys SonarQube data) |
| `env file … scanner.env not found` | Secrets not generated | `make bootstrap` |
| SonarQube restarts once after `SonarQube is operational`; log shows `Fail to unzip plugin … No space left on device` | Temp directory too small (fixed in Phase 01: `SONAR_PATH_TEMP` is inside `sonarqube_data`) | Check `deploy/compose.yaml` was not changed back to a tmpfs temp |
| `make up`: `application not healthy after 7m0s` on the first start | Cold initialisation slower than the wait on a loaded host (observed: 12 min with ~0.2 GB free host RAM) | Wait for `SonarQube is operational` in the logs, then `make up` again (idempotent) |

## 8. Secrets

See [deploy/secrets/README.md](../deploy/secrets/README.md). Generated once with the OS CSPRNG. Never commit, copy
or share them. Rotation needs `make reset` for the values stored inside SonarQube/PostgreSQL.

On Windows (NTFS) the POSIX modes set by `bootstrap.sh` (directory 0700, files 0444) are only emulated. The effective
protection is the NTFS ACL inherited from the folder the repository lives in. Keep the repository inside your user
profile, and check with `icacls deploy\secrets\*` that only your account, `SYSTEM` and `Administrators` have access.
The platform does not change ACLs.
