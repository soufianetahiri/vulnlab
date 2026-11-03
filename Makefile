# VULNLAB - convenience targets (Linux/macOS). Windows: use start.ps1/stop.ps1.
.PHONY: up down logs ps verify test reset shell clean help

up:      ## build + start the whole stack, wait for health
	./start.sh

down:    ## stop the stack (keeps lab data)
	./stop.sh

logs:    ## follow all service logs
	docker compose logs -f

ps:      ## show service status
	docker compose ps

verify:  ## run all reference solutions against the running stack
	./verify.sh

test:    ## framework-only tests, no database needed
	cd backend && python -m pytest -q tests/test_registry.py

reset:   ## reset every enabled lab to pristine state
	curl -fsS -X POST http://127.0.0.1:8080/api/labs/reset-all

shell:   ## shell inside the backend container
	docker compose exec backend sh

clean:   ## stop and delete the Postgres volume
	./stop.sh --volumes

help:
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-8s\033[0m %s\n", $$1, $$2}'
