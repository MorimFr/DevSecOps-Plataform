# Runbook (draft, Phase 02)

> Installation and operation of the Docker foundation and the scan engine. Scope: Phases 01–02 (the engine runs only
> synthetic analyses with fake adapters, in test mode; real scanners arrive in Phase 03). Linux,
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

`make up` runs, in order:
1. preflight;
2. secret generation (first run only, `deploy/secrets/`, git-ignored; the scanner's worker-secret verifier is
   derived on every run);
3. image build;
4. all five services until healthy;
5. a wait until the backend reports the SonarQube gate open.

The backend runs the SonarQube bootstrap itself: it replaces the default `admin` password, sets
`sonar.forceAuthentication=false`, makes project visibility private by default, and verifies that anonymous users are
read-only. It runs again at every SonarQube start and re-verifies every 5 minutes. Until the running instance is
verified, `http://127.0.0.1:3000/sonarqube/` answers **503** ("not available yet"). This holds for a bare
`docker compose up`, restarts and an interrupted bootstrap too (fail-closed gate, Phase 02), so the default
password is never reachable through the published port.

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
| Network isolation check | `make net-check` (ST-NET-01/06-08/11/12, ST-SQ-05/07, ST-SEC-05, communication matrix, H-01) |
| Swap protection check | `make swap-check` (ST-DATA-03 / H-03; two short-lived 160 MiB containers, no network) |
| All runtime security checks | `make test-sec` |
| Resource snapshot | `make measure` |
| Static checks and unit tests | `make check` |
| Start with the test overlay (synthetic analyses, 20 s retention) | `make up-test` — test/validation only |
| Engine integration checks | `make test-int` (needs `make up-test`; restarts the dsp scanner and backend containers once each) |
| Startup gate checks | `make test-gate` (separate disposable project `dspgate` on port 3101; removed at the end) |

Port: `DSP_PUBLIC_PORT` (default 3000) sets the published loopback port. The nginx Host allowlist, the SonarQube CSP,
the backend's allowed origins and the OAuth redirect URIs (`http://127.0.0.1:<port>/api/providers/<p>/callback`)
all follow it. Register the matching redirect URIs at the providers (Phase 04).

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
| Preflight: port 3000 already published | Another container or process uses it | Stop it, or set `DSP_PUBLIC_PORT` (every origin-dependent setting follows it, see §4) |
| `/sonarqube/` answers 503 | SonarQube starting, restarting, or the backend has not verified the bootstrap yet | Wait; `make logs SERVICE=backend` shows `sonarqube verified: gate open` or the verification failure |
| Backend log: `sonarqube verification failed` repeatedly | The SonarQube admin password differs from `deploy/secrets/sonarqube_admin_password` (changed outside the platform) | Restore the password, or `make reset` (destroys SonarQube data) |
| Frontend exits: `expected exactly one default route (the public network)` | The `public` network is missing or another non-internal network was attached to the frontend | Restore `deploy/compose.yaml` networks (ADR-025/027) |
| Preflight: `vm.max_map_count` too low | Host/VM kernel setting | §6 (the platform never changes host settings) |
| SonarQube `unhealthy` on first start | Slow first initialisation (CPU/memory contention) | `make logs SERVICE=sonarqube`; wait for `SonarQube is operational`, then `make up` again |
| SonarQube bootstrap: "admin login fails with both…" | The admin password was changed outside the platform | `make reset` (destroys SonarQube data) |
| `secret "worker_secret_sha256"` file not found | Secrets not generated or generated by Phase 01 | `make bootstrap` (derives the verifier and deletes the obsolete `scanner.env`) |
| SonarQube restarts once after `SonarQube is operational`; log shows `Fail to unzip plugin … No space left on device` | Temp directory too small (fixed in Phase 01: `SONAR_PATH_TEMP` is inside `sonarqube_data`) | Check `deploy/compose.yaml` was not changed back to a tmpfs temp |
| `make up`: `application not healthy after 7m0s` on the first start | Cold initialisation slower than the wait on a loaded host (observed: 12 min with ~0.2 GB free host RAM) | Wait for `SonarQube is operational` in the logs, then `make up` again (idempotent) |

## 8. Secrets

See [deploy/secrets/README.md](../deploy/secrets/README.md). Generated once with the OS CSPRNG. Never commit, copy
or share them. Rotation needs `make reset` for the values stored inside SonarQube/PostgreSQL.

On Windows (NTFS) the POSIX modes set by `bootstrap.sh` (directory 0700, files 0444) are only emulated. The effective
protection is the NTFS ACL inherited from the folder the repository lives in. Keep the repository inside your user
profile, and check with `icacls deploy\secrets\*` that only your account, `SYSTEM` and `Administrators` have access.
The platform does not change ACLs.
