# DevSecOps Platform: operator commands. Every target is a thin wrapper around deploy/scripts/*.sh,
# which can also be run directly with bash (e.g. on Windows Git Bash without make).
SHELL := bash
SCRIPTS := deploy/scripts

.PHONY: help preflight bootstrap up down logs ps reset check harden-check net-check swap-check measure test-sec

help:
	@echo "preflight     read-only host checks (Docker >= 26, kernel, memory, port)"
	@echo "bootstrap     generate local secrets (first run only)"
	@echo "up            build and start the stack in order, bootstrap SonarQube"
	@echo "down          stop the stack (volumes kept)"
	@echo "logs          follow logs (SERVICE=name to filter)"
	@echo "ps            service status"
	@echo "reset         remove dsp containers, networks AND volumes (asks for confirmation)"
	@echo "check         static checks and unit tests in containers"
	@echo "harden-check  ST-HARD-01/02 against the running stack"
	@echo "net-check     ST-NET-01, ST-SQ-05, communication matrix, H-01, H-23"
	@echo "swap-check    ST-DATA-03 / H-03 (tmpfs never swapped)"
	@echo "test-sec      harden-check + net-check + swap-check"
	@echo "measure       resource snapshot (PT-01)"

preflight:
	@bash $(SCRIPTS)/preflight.sh

bootstrap:
	@bash $(SCRIPTS)/bootstrap.sh

up:
	@bash $(SCRIPTS)/up.sh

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
