# ═══════════════════════════════════════════════════════════════════
# IoT Device Anomaly Detection – Makefile
# ═══════════════════════════════════════════════════════════════════
#
#   make build    Build SAM + Flink
#   make deploy   Full deploy (SAM + Flink restart)
#   make test     Run unit tests
#   make status   Show stack and Flink status
#   make help     Show all targets
#
.PHONY: build deploy deploy-guided check-tools validate \
		test test-unit test-integration test-functional test-all test-coverage \
		flink-stop flink-start flink-status \
		status describe-stack clean destroy help

STACK_NAME ?= iot-device-anomaly-detection
REGION     ?= $(or $(AWS_REGION),$(AWS_DEFAULT_REGION),us-west-2)
export STACK_NAME REGION

S := scripts

.DEFAULT_GOAL := help

# ─── Core ────────────────────────────────────────────────────────

check-tools: ## Verify required tools
	@$S/check-tools.sh

validate: ## Validate SAM template
	@source $S/common.sh && resolve_tools && $$SAM validate --lint

build: check-tools ## Build SAM application and Flink package
	@$S/build.sh

deploy: build ## Build and deploy everything (SAM + Flink restart)
	@$S/deploy.sh

deploy-guided: build ## First-time guided deploy (creates samconfig.toml)
	@source $S/common.sh && resolve_tools && $$SAM deploy --guided --region $(REGION)

# ─── Testing ─────────────────────────────────────────────────────

test: test-unit ## Run unit tests (default)

test-unit: ## Run unit tests
	python -m pytest tests/unit/ -v --tb=short

test-integration: ## Run integration tests (requires deployed stack)
	python -m pytest tests/integration/ -v --tb=short

test-functional: ## Run functional tests (requires deployed stack)
	python -m pytest tests/functional/ -v --tb=short

test-all: ## Run all test suites (unit + integration + functional)
	python -m pytest tests/unit/ tests/integration/ tests/functional/ -v --tb=short

# ─── Flink ───────────────────────────────────────────────────────

flink-stop: ## Force-stop Flink and wait for READY
	@$S/flink.sh stop

flink-start: ## Start Flink application
	@$S/flink.sh start

flink-status: ## Show Flink application status
	@$S/flink.sh status

# ─── Status ──────────────────────────────────────────────────────

status: ## Show stack, Flink, and API status
	@printf "\033[1mStack:\033[0m " && \
		aws cloudformation describe-stacks --stack-name $(STACK_NAME) \
			--query 'Stacks[0].StackStatus' --output text \
			--region $(REGION) 2>/dev/null || echo "NOT FOUND"
	@$S/flink.sh status
	@printf "\033[1mAPI:\033[0m   " && \
		aws cloudformation describe-stacks --stack-name $(STACK_NAME) \
			--query 'Stacks[0].Outputs[?OutputKey==`ApiEndpoint`].OutputValue' \
			--output text --region $(REGION) 2>/dev/null || echo "NOT FOUND"

describe-stack: ## Show all stack outputs
	@aws cloudformation describe-stacks --stack-name $(STACK_NAME) \
		--query 'Stacks[0].Outputs' --output table \
		--region $(REGION)

# ─── Cleanup ─────────────────────────────────────────────────────
clean: ## Remove build artifacts
	rm -rf build .aws-sam
	find . -type d \( -name __pycache__ -o -name .pytest_cache -o -name htmlcov \) \
		-exec rm -rf {} + 2>/dev/null || true
	find . -type f -name '*.pyc' -delete 2>/dev/null || true
	@printf "\033[32m✓ Clean\033[0m\n"

destroy: ## DELETE the stack and clean up all artifacts (requires typing stack name)
	@printf "\033[31;1mThis will delete '$(STACK_NAME)' in $(REGION) and all its resources.\033[0m\n"
	@read -p "Type the stack name to confirm: " CONFIRM && \
		[ "$$CONFIRM" = "$(STACK_NAME)" ] || { echo "Aborted."; exit 1; }
	@$S/destroy.sh

# ─── Help ────────────────────────────────────────────────────────

help: ## Show this help
	@printf "\033[1mIoT Device Anomaly Detection\033[0m\n\n"
	@printf "Usage: make [target]  (STACK_NAME=$(STACK_NAME)  REGION=$(REGION))\n\n"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[32m%-18s\033[0m %s\n", $$1, $$2}'