SHELL := /bin/bash
.DEFAULT_GOAL := help

comma           := ,
VENV            := .venv
ANSIBLE_BIN     := $(VENV)/bin
VAULT_PASS_FILE := .secrets/vault-pass
VAULT_ARGS      := $(if $(wildcard $(VAULT_PASS_FILE)),--vault-password-file $(VAULT_PASS_FILE),)

# Keep pip from writing its cache to ~/.cache (lab rule 2).
export PIP_NO_CACHE_DIR := 1
export PIP_DISABLE_PIP_VERSION_CHECK := 1
export LIBVIRT_DEFAULT_URI := qemu:///system

.PHONY: help venv collections dirs preflight network vms wazuh agents detections detection-samples detection-test screenshots firewall-check snapshot revert destroy clean-venv

help: ## Show targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-18s %s\n", $$1, $$2}'

venv: $(ANSIBLE_BIN)/ansible-playbook ## Create .venv with ansible-core

$(ANSIBLE_BIN)/ansible-playbook: requirements.txt
	python3 -m venv --system-site-packages $(VENV)
	$(VENV)/bin/python -m pip install -r requirements.txt
	@touch $@

collections: venv ## Install Ansible collections into ./collections
	$(ANSIBLE_BIN)/ansible-galaxy collection install -r requirements.yml -p collections

dirs:
	@mkdir -p .ansible/tmp .ssh .secrets tmp images
	@chmod 700 .ssh .secrets

preflight: collections dirs ## Read-only host checks (phase 1)
	$(ANSIBLE_BIN)/ansible-playbook playbooks/00-preflight.yml $(VAULT_ARGS)

network: collections dirs ## Lab network + storage pool (phase 2; RECREATE=yes on drift)
	$(ANSIBLE_BIN)/ansible-playbook playbooks/10-network.yml $(VAULT_ARGS) -e recreate=$(RECREATE)

vms: collections dirs ## Create + boot the Linux VMs (phase 3)
	$(ANSIBLE_BIN)/ansible-playbook playbooks/20-vms.yml $(VAULT_ARGS)

wazuh: collections dirs ## Wazuh all-in-one server (phase 4)
	$(ANSIBLE_BIN)/ansible-playbook playbooks/30-wazuh-server.yml $(VAULT_ARGS)

agents: collections dirs ## auditd + Wazuh agents + end-to-end check (phase 5)
	$(ANSIBLE_BIN)/ansible-playbook playbooks/40-linux-agents.yml $(VAULT_ARGS)

detections: collections dirs ## Deploy detection content + offline logtest (phase 8)
	$(ANSIBLE_BIN)/ansible-playbook playbooks/70-detections.yml $(VAULT_ARGS)

detection-samples: collections dirs ## Save audit events as logtest samples (KEY=, SINCE=recent, HOST=ubuntu-ep) (phase 8)
	@test -n "$(KEY)" || { echo "KEY= is required, e.g. make detection-samples KEY=audit-wazuh-c" >&2; exit 2; }
	$(ANSIBLE_BIN)/ansible-playbook playbooks/72-detection-samples.yml $(VAULT_ARGS) -e 'capture_key="$(KEY)"' -e 'capture_since="$(or $(SINCE),recent)"' -e 'capture_host="$(or $(HOST),ubuntu-ep)"'

detection-test: collections dirs ## Run one detection's live test (ID=T1547.006, BASELINE=yes, REVERT=no) (phase 8)
	$(ANSIBLE_BIN)/ansible-playbook playbooks/71-detection-test.yml $(VAULT_ARGS) -e 'id="$(ID)"' -e 'baseline="$(BASELINE)"' -e 'revert="$(REVERT)"'

firewall-check: collections ## Verify the host egress firewall from inside the VMs (phase 7)
	$(ANSIBLE_BIN)/ansible-playbook playbooks/60-egress-firewall.yml $(VAULT_ARGS)

snapshot: collections ## Offline snapshot of VMs (SNAP=baseline, VMS=a,b, RETAKE=yes) (phase 6)
	$(ANSIBLE_BIN)/ansible-playbook playbooks/50-snapshot.yml $(VAULT_ARGS) -e snap=$(SNAP) -e vms=$(VMS) -e retake=$(RETAKE)

revert: collections ## Roll VMs back to a snapshot (SNAP=, VMS=, CONFIRM=yes)
	$(ANSIBLE_BIN)/ansible-playbook playbooks/51-revert.yml $(VAULT_ARGS) -e snap=$(SNAP) -e vms=$(VMS) -e confirm=$(CONFIRM)

destroy: collections ## Destroy lab VMs (VMS=a,b to limit; CONFIRM=yes to skip prompt)
	$(ANSIBLE_BIN)/ansible-playbook playbooks/99-destroy.yml $(VAULT_ARGS) -e vms=$(VMS) -e confirm=$(CONFIRM)

# The browser's temp profile, config and cache stay in the repo (lab rule 2).
BROWSER_ENV := TMPDIR=$(CURDIR)/tmp XDG_CONFIG_HOME=$(CURDIR)/tmp/xdg-config XDG_CACHE_HOME=$(CURDIR)/tmp/xdg-cache

screenshots: venv ## README screenshots of the Wazuh dashboard (ONLY=name,name SINCE=24h)
	@mkdir -p tmp/xdg-config tmp/xdg-cache
	@$(VENV)/bin/python -c "import playwright" 2>/dev/null || $(VENV)/bin/python -m pip install -r requirements-docs.txt
	PLAYWRIGHT_BROWSERS_PATH=$(CURDIR)/.playwright $(BROWSER_ENV) $(VENV)/bin/playwright install chromium
	PLAYWRIGHT_BROWSERS_PATH=$(CURDIR)/.playwright $(BROWSER_ENV) $(VENV)/bin/python tools/screenshots/capture.py --since '$(or $(SINCE),24h)' $(if $(ONLY),--only $(subst $(comma), ,$(ONLY)),)

clean-venv: ## Remove .venv and ./collections
	rm -rf $(VENV) collections
