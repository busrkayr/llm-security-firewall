.PHONY: help install dev test lint fmt check docker-up docker-down train-model

CYAN  := \033[36m
RESET := \033[0m
BOLD  := \033[1m

help: ## Bu yardım mesajını göster
	@echo ""
	@echo "$(BOLD)LLM Security Firewall$(RESET) — Geliştirici Komutları"
	@echo "=================================================="
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  $(CYAN)%-20s$(RESET) %s\n", $$1, $$2}'
	@echo ""

# Kurulum 
install: ## Tüm bağımlılıkları kur (prod + dev + dashboard)
	pip install -e ".[dev,dashboard]"
	pre-commit install

install-light: ## core bağımlılıklar
	pip install -e ".[dev]"

# Geliştirme
dev: ## API sunucusunu hot-reload ile başlat
	uvicorn firewall.api.app:app --host 0.0.0.0 --port 8000 --reload

dashboard: ## Streamlit dashboard'unu başlat
	streamlit run dashboard/app.py --server.port 8501

# Test 
test: ## Tüm testleri çalıştır
	pytest -v

test-unit: ## Sadece unit testleri çalıştır
	pytest tests/unit/ -v

test-integration: ## Sadece integration testleri çalıştır
	pytest tests/integration/ -v

test-fast: ## Coverage olmadan hızlı test
	pytest -v --no-cov

# Kod Kalite
lint: ## Ruff ile kod analizi
	ruff check firewall/ tests/

fmt: ## Kodu otomatik formatla
	ruff format firewall/ tests/
	ruff check --fix firewall/ tests/

type-check: ## Mypy tip kontrolü
	mypy firewall/

check: lint type-check ## lint + type-check birlikte

# Docker 
docker-up: ## Docker Compose ile servisleri başlat
	docker-compose up -d --build

docker-down: ## Docker servislerini durdur
	docker-compose down

docker-logs: ## Logları izle
	docker-compose logs -f firewall

# ML 
train-model: ## ML classifier eğitim
	python -m firewall.detectors.ml_classifier --train

# Veri tabanı 
db-migrate: ## Alembic migration 
	alembic upgrade head

db-rollback: ## Son migrationu geri al
	alembic downgrade -1

db-revision: ## Yeni migration 
	alembic revision --autogenerate -m "$(MSG)"

# Temizlik 
clean: ## Geçici dosyaları temizle
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete
	rm -rf .pytest_cache .ruff_cache .mypy_cache htmlcov .coverage dist build
	@echo "Temizlendi."