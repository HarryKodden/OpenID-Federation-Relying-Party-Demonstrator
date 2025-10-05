# Relying Party (RP) for OpenID Connect Federation
FROM golang:1.25-alpine AS builder
WORKDIR /app
# Copy go code and pkg directory
COPY rp.go .
COPY pkg/ pkg/
# Build with module replacements
RUN go mod init github.com/vre-org/federation-rp && \
    go mod edit -replace github.com/vre-org/federation-rp/pkg/federation=./pkg/federation && \
    go mod edit -replace github.com/vre-org/federation-rp/pkg/oidc=./pkg/oidc && \
    go mod edit -replace github.com/vre-org/federation-rp/pkg/metrics=./pkg/metrics && \
    go mod tidy && \
    go build -o rp rp.go

FROM alpine:latest
WORKDIR /app
COPY --from=builder /app/rp /app/rp
COPY templates/ /app/templates/
COPY static/ /app/static/
RUN mkdir -p /app/keys /app/data
EXPOSE 8080
CMD ["/app/rp"]
