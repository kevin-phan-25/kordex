ARG KORDEX_GO_BUILDER_BASE=golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff
ARG KORDEX_RUNTIME_BASE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
FROM ${KORDEX_GO_BUILDER_BASE} AS build
WORKDIR /src
COPY api/ ./api/
COPY agent/go.mod agent/go.sum ./agent/
WORKDIR /src/agent
RUN GOWORK=off go mod download
COPY agent/ ./
RUN GOWORK=off CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/kordex-agent ./cmd/kordex-agent
FROM ${KORDEX_RUNTIME_BASE}
COPY --from=build /out/kordex-agent /kordex-agent
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
USER 65532:65532
ENTRYPOINT ["/kordex-agent"]
