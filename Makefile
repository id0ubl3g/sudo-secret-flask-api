.PHONY: install env run deploy stop restart logs bootstrap frontend frontend-install frontend-build psql redis-cli backup

COMPOSE_API = docker compose exec sudo-secret-api

install:
	@test -d .venv || python3 -m venv .venv
	@. .venv/bin/activate && pip install -q -r requirements.txt

env:
	@test -f .env || cp .env.example .env
	@grep -q '^JWT_SECRET_KEY=.\+' .env || sed -i "s|^JWT_SECRET_KEY=.*|JWT_SECRET_KEY=$$(python3 -c 'import secrets; print(secrets.token_urlsafe(64))')|" .env
	@grep -q '^CREDENTIALS_ENCRYPTION_KEYS=.\+' .env || sed -i "s|^CREDENTIALS_ENCRYPTION_KEYS=.*|CREDENTIALS_ENCRYPTION_KEYS=$$(python3 -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())')|" .env
	@grep -q '^POSTGRES_PASSWORD=.\+' .env || sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$$(python3 -c 'import secrets; print(secrets.token_hex(24))')|" .env
	@grep -q '^REDIS_PASSWORD=.\+' .env || sed -i "s|^REDIS_PASSWORD=.*|REDIS_PASSWORD=$$(python3 -c 'import secrets; print(secrets.token_hex(24))')|" .env
	@echo ".env ready"

run:
	docker compose up -d --build --wait

deploy: frontend-build
	docker compose --profile prod up -d --build --wait

stop:
	docker compose --profile prod down

restart:
	docker compose up -d --build --wait sudo-secret-api

logs:
	docker compose logs -f sudo-secret-api

bootstrap:
	@test -n "$(ORGANIZATION)" -a -n "$(SLUG)" -a -n "$(NAME)" -a -n "$(EMAIL)" || (echo 'Usage: make bootstrap ORGANIZATION="Movtec" SLUG=movtec NAME="Full Name" EMAIL=admin@movtec.com.br' && exit 1)
	$(COMPOSE_API) python -m src.cli.bootstrap --organization "$(ORGANIZATION)" --slug "$(SLUG)" --name "$(NAME)" --email "$(EMAIL)"

frontend-install:
	@test -f frontend/.env || echo "VITE_GOOGLE_CLIENT_ID=$$(grep '^GOOGLE_CLIENT_ID=' .env | cut -d= -f2-)" > frontend/.env
	@test -d frontend/node_modules || (cd frontend && npm install)

frontend: frontend-install
	cd frontend && npm run dev

frontend-build: frontend-install
	cd frontend && npm run build

psql:
	docker compose exec postgres sh -c 'psql -U "$$POSTGRES_USER" -d "$$POSTGRES_DB"'

redis-cli:
	docker compose exec redis sh -c 'REDISCLI_AUTH="$$REDIS_PASSWORD" redis-cli'

backup:
	@mkdir -p backups
	docker compose exec -T postgres sh -c 'pg_dump -U "$$POSTGRES_USER" -d "$$POSTGRES_DB" --format=custom' > backups/postgres-$$(date +%Y%m%d-%H%M%S).dump
	@ls -lh backups | tail -1
