MODULES := api control-plane agent operator
.PHONY: build test integration vet fmt contract
build:
	mkdir -p bin
	go build -trimpath -o bin/kordex ./control-plane/cmd/kordex
	go build -trimpath -o bin/kordex-scheduler ./control-plane/cmd/kordex-scheduler
	go build -trimpath -o bin/kordex-agent ./agent/cmd/kordex-agent
	go build -trimpath -o bin/kordex-operator ./operator/cmd/kordex-operator
	go build -trimpath -o bin/kordex-keygen ./api/cmd/kordex-keygen
	go build -trimpath -o bin/kordex-audit-verify ./control-plane/cmd/kordex-audit-verify
	go build -trimpath -o bin/kordex-audit-sign ./control-plane/cmd/kordex-audit-sign
	go build -trimpath -o bin/kordex-security-audit-export ./control-plane/cmd/kordex-security-audit-export
test:
	go test ./api/... ./control-plane/... ./agent/... ./operator/... ./integrations/...
	integrations/host-executor/test-install-host-executor.sh
	python3 -m unittest scripts.test_authentication_contract -v
	python3 -m unittest scripts.test_policy_catalog_readonly -v
	python3 -m unittest scripts.test_offline_bundle_snapshot -v
	bash scripts/test-push-offline-bundle.sh
	bash scripts/test-offline-bundle-integrity.sh
	bash scripts/test-backup-postgres.sh
	bash scripts/test-restore-drill.sh
	bash scripts/test-export-audit.sh
	python3 -m unittest discover -s tests/infrastructure -v
	PYTHONPATH=scripts python3 -m unittest scripts.test_m3_cost_model scripts.test_m3_lab_lifecycle scripts.test_m3_terraform_identity -v
	python3 -m unittest scripts.test_validate_image_sbom scripts.test_create_image_sbom_manifest -v
	python3 -m unittest scripts.test_container_base_lock -v
	python3 -m unittest scripts.test_local_oidc scripts.test_local_oidc_test_principal -v
	python3 -m unittest scripts.test_local_oidc_up -v
	python3 -m unittest scripts.test_prepare_offline_supporting_image -v
	python3 -m unittest scripts.test_release_image_workflow -v
	python3 -m unittest scripts.test_kyverno_image_policy -v
	python3 -m unittest scripts.test_kordex_safe_diag scripts.test_kordex_install_preflight scripts.test_kordex_remote_onboard scripts.test_kordex_relay_profile scripts.test_kordex_doctor -v
integration:
	@test -n "$$KORDEX_TEST_DATABASE_URL" || (echo 'Set KORDEX_TEST_DATABASE_URL to a disposable database'; exit 1)
	go test -count=1 ./api/... ./control-plane/... ./agent/... ./operator/... ./integrations/...
vet:
	go vet ./api/... ./control-plane/... ./agent/... ./operator/... ./integrations/...
fmt:
	gofmt -w api control-plane agent operator integrations
contract:
	python3 scripts/check-openapi.py
	python3 scripts/check_authentication_contract.py
	python3 -m unittest scripts.test_authentication_contract -v
	go test ./control-plane/internal/httpapi -run Contract

.PHONY: generate envtest simulate
simulate:
	go run ./control-plane/cmd/kordex-simulate -nodes 4000 -clusters 100

.PHONY: offline-bundle
offline-bundle:
	@test -n "$$KORDEX_BUNDLE_VERSION" || (echo 'Set KORDEX_BUNDLE_VERSION'; exit 1)
	@test -n "$$KORDEX_BUNDLE_OUTPUT" || (echo 'Set KORDEX_BUNDLE_OUTPUT'; exit 1)
	./scripts/build-offline-bundle.sh "$$KORDEX_BUNDLE_VERSION" "$$KORDEX_BUNDLE_OUTPUT"

.PHONY: dev-trust-fixture dev-up dev-check dev-down dev-status dev-reset
dev-trust-fixture:
	@test -n "$$KORDEX_DEV_TRUST_DIR" || (echo 'Set KORDEX_DEV_TRUST_DIR to a new directory outside the repository'; exit 1)
	python3 scripts/dev-trust-fixture.py --output-dir "$$KORDEX_DEV_TRUST_DIR"

# Disposable local trust integration profile. All credentials, identities,
# diagnostics, and PostgreSQL volumes stay outside the repository.
dev-up:
	python3 scripts/dev-trust-stack.py up
dev-check:
	python3 scripts/dev-trust-stack.py check
dev-down:
	python3 scripts/dev-trust-stack.py down
dev-status:
	python3 scripts/dev-trust-stack.py status
# Destructive and deliberately separate from normal shutdown.
dev-reset:
	@test -n "$$KORDEX_DEV_RESET_PROJECT_ID" || (echo 'Set KORDEX_DEV_RESET_PROJECT_ID to the exact project ID printed by make dev-up'; exit 1)
	python3 scripts/dev-trust-stack.py reset --confirm-project "$$KORDEX_DEV_RESET_PROJECT_ID"

.PHONY: generate install-controller-gen envtest
CONTROLLER_GEN_BIN ?= $(shell go env GOPATH)/bin
CONTROLLER_GEN ?= $(CONTROLLER_GEN_BIN)/controller-gen

# This is the only target that acquires the pinned generator. `make generate`
# never downloads tools; it requires this exact version to already be installed.
install-controller-gen:
	@mkdir -p "$(CONTROLLER_GEN_BIN)"
	cd tools/controller-gen && GOWORK=off GOBIN="$(abspath $(CONTROLLER_GEN_BIN))" go install -mod=readonly sigs.k8s.io/controller-tools/cmd/controller-gen
	cd tools/controller-gen && GOWORK=off go mod verify

generate:
	CONTROLLER_GEN="$(CONTROLLER_GEN)" ./scripts/generate-api-crds.sh
envtest:
	@test -n "$$KUBEBUILDER_ASSETS" || (echo 'Set KUBEBUILDER_ASSETS using setup-envtest'; exit 1)
	KORDEX_REQUIRE_ENVTEST=true go test -count=1 ./operator/internal/controller
	KORDEX_REQUIRE_ENVTEST=true go test -v -count=1 ./operator/internal/admission
