.PHONY: test lint sanitize validate evidence verify analyze check

test:
	python3 -m unittest discover -s tests -v

lint:
	bash -n scripts/*.sh tools/*.sh tools/rdp-type
	sh -n tools/f6-inventory
	@if command -v shellcheck >/dev/null 2>&1; then shellcheck -S error scripts/*.sh tools/*.sh tools/f6-inventory; else echo "shellcheck no instalado; se omite"; fi
	python3 -m py_compile scripts/*.py tests/*.py tools/argv-secret tools/trace-search tools/edge-probe tools/http-record tools/rdp-push tools/ssrf-probe tools/webshell-push

sanitize:
	bash scripts/check-sanitized.sh

validate:
	@for d in "$${CAMPAIGNS_DIR:-campaigns}"/*/; do [ -f "$$d/FACTS.md" ] || continue; python3 scripts/validate.py "$$d" || exit 1; done

evidence:
	python3 scripts/export_evidence.py --campaigns "$${CAMPAIGNS_DIR:-campaigns}" --out evidence

verify:
	bash scripts/verify-evidence.sh

analyze:
	@for d in "$${CAMPAIGNS_DIR:-campaigns}"/*/; do [ -f "$$d/FACTS.md" ] || continue; python3 scripts/analyze.py "$$d"; done

check: test lint sanitize verify
