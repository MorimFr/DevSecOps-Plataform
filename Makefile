# DevSecOps Platform: operator commands. Every target is a thin wrapper around deploy/scripts/*.sh,
# which can also be run directly with bash (e.g. on Windows Git Bash without make).
SHELL := bash
SCRIPTS := deploy/scripts

.PHONY: help preflight bootstrap up up-test down logs ps reset check harden-check net-check swap-check measure test-sec test-int test-tools test-sources test-perf test-gate test-browser

help:
	@echo "preflight     read-only host checks (Docker >= 26, kernel, memory, port)"
	@echo "bootstrap     generate local secrets (first run only)"
	@echo "up            build and start the stack, wait for the SonarQube gate"
	@echo "up-test       same with the test overlay (synthetic analyses, short retention)"
	@echo "down          stop the stack (volumes kept)"
	@echo "logs          follow logs (SERVICE=name to filter)"
	@echo "ps            service status"
	@echo "reset         remove dsp containers, networks AND volumes (asks for confirmation)"
	@echo "check         static checks and unit tests in containers"
	@echo "harden-check  ST-HARD-01/02 against the running stack"
	@echo "net-check     ST-NET-01/06-08/11/12, ST-SQ-05/07, ST-SEC-05, matrix, H-01"
	@echo "swap-check    ST-DATA-03 / H-03 (tmpfs never swapped)"
	@echo "test-sec      harden-check + net-check + swap-check"
	@echo "measure       resource snapshot (PT-01)"
	@echo "test-int      engine and report integration checks (needs 'make up-test')"
	@echo "test-tools    Phase 03 checks with the five real tools (needs 'make up-test'; updates the Trivy DB)"
	@echo "test-sources  Phase 04 sources: sessions, ZIP, local, Git URL (needs 'make up-test'; NETWORK=0 skips the clone)"
	@echo "test-perf     PT-02b/PT-03 memory peaks with the real tools (needs 'make up-test'; ONLY=pt02|pt03)"
	@echo "test-gate    fail-closed SonarQube gate (ST-SQ-06) on a disposable project"
	@echo "test-browser  H-27/H-29: SonarQube origin separation in the installed browsers"

preflight:
	@bash $(SCRIPTS)/preflight.sh

bootstrap:
	@bash $(SCRIPTS)/bootstrap.sh

up:
	@bash $(SCRIPTS)/up.sh

up-test:
	@DSP_COMPOSE_TEST=1 bash $(SCRIPTS)/up.sh

down:
	@bash -c 'source $(SCRIPTS)/lib.sh && dc down --timeout 60'

logs:
	@bash -c 'source $(SCRIPTS)/lib.sh && dc logs -f --tail 200 $(SERVICE)'

ps:
	@bash -c 'source $(SCRIPTS)/lib.sh && dc ps'

reset:
	@bash $(SCRIPTS)/reset.sh

check:
	@bash $(SCRIPTS)/check.sh

harden-check:
	@bash $(SCRIPTS)/harden-check.sh

net-check:
	@bash $(SCRIPTS)/net-check.sh

swap-check:
	@bash $(SCRIPTS)/swap-check.sh

test-sec: harden-check net-check swap-check

measure:
	@bash $(SCRIPTS)/measure.sh

# Host Python 3 (standard library only); `python3` on Linux/macOS, `python` on Windows.
PYTHON ?= $(shell command -v python3 >/dev/null 2>&1 && echo python3 || echo python)

test-int:
	@$(PYTHON) deploy/tests/engine_check.py --port $${DSP_PUBLIC_PORT:-3000}
	@$(PYTHON) deploy/tests/report_check.py --port $${DSP_PUBLIC_PORT:-3000}

test-tools:
	@$(PYTHON) deploy/tests/tools_check.py --port $${DSP_PUBLIC_PORT:-3000}

test-sources:
	@$(PYTHON) deploy/tests/sources_check.py --port $${DSP_PUBLIC_PORT:-3000} $(if $(filter 0,$(NETWORK)),--skip-network)

test-perf:
	@$(PYTHON) deploy/tests/perf_check.py --port $${DSP_PUBLIC_PORT:-3000} $(if $(ONLY),--only $(ONLY))

test-gate:
	@bash deploy/tests/gate_check.sh

test-browser:
	@$(PYTHON) deploy/tests/browser_check.py --port $${DSP_PUBLIC_PORT:-3000}
