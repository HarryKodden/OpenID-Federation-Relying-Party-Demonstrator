# OpenID Connect Federation - Relying Party (RP)

This repository contains a reference implementation of an OpenID Connect Federation Relying Party (RP) as defined in the [OpenID Connect Federation 1.0 specification](https://openid.net/specs/openid-connect-federation-1_0.html).

## Features

### ✅ Implemented Features

- **Full OIDC Federation Compliance**: Complete implementation of OpenID Connect Federation 1.0 specification
- **Dynamic Client Registration**: Automatic registration with federated OpenID Providers via entity statements
- **Federation Discovery**: Automatic discovery of federated OpenID Providers via trust anchors
- **Recursive Trust Chain Traversal**: Support for complex federation trust hierarchies
- **Cryptographic Security**: ES256 signing and verification of JWT tokens
- **JWKS Management**: Automatic JWKS publication and key rotation
- **Federation Endpoints**: Complete set of federation entity endpoints (fetch, jwks, resolve)
- **Federation Resolver Integration**: External resolver support for improved entity resolution
- **Prometheus Metrics**: Comprehensive metrics for monitoring and observability
- **Persistent Storage**: Redis-backed storage for provider registrations and sessions
- **Multi-Provider Authentication**: User authentication via any federated OpenID Provider

## Configuration

Configuration is managed via environment variables. The RP no longer uses a `config.json` file.

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `ENTITY_ID` | The identifier of this entity within the federation | `https://test-rp.demo-federation.orb.local` |
| `TRUST_ANCHORS` | Comma-separated list of trusted federation trust anchor URLs | `https://test-op.demo-federation.orb.local` |
| `REDIRECT_URI` | OAuth 2.0 redirect URI for authentication callbacks | `https://test-rp.demo-federation.orb.local/callback` |
| `ENTITY_NAME` | Human-readable name for this entity | `Demo Relying Party` |
| `ORGANIZATION_NAME` | Name of the organization operating the RP | `Example Organization` |
| `PUBLIC_URL` | The public URL where this service is accessible | `https://test-rp.demo-federation.orb.local` |
| `PORT` | Port for the HTTP server | `8080` |
| `DEBUG` | Enable debug mode and verbose logging | `false` |
| `SESSION_SECRET` | Secret key for session cookie encryption | (required) |
| `KEYS_PATH` | Path to store OIDC key pairs | `./keys` |
| `DATA_PATH` | Path to store persistent data | `./data` |
| `FEDERATION_RESOLVER_URL` | URL of the federation resolver service (optional) | |

### Example Environment Configuration

```bash
export ENTITY_ID="https://test-rp.demo-federation.orb.local"
export TRUST_ANCHORS="https://test-op.demo-federation.orb.local"
export REDIRECT_URI="https://test-rp.demo-federation.orb.local/callback"
export ENTITY_NAME="Demo Relying Party"
export ORGANIZATION_NAME="Example Organization"
export PUBLIC_URL="https://test-rp.demo-federation.orb.local"
export PORT="8080"
export DEBUG="false"
export SESSION_SECRET="your-secret-key-here-for-development"
export KEYS_PATH="./keys"
export DATA_PATH="./data"
export FEDERATION_RESOLVER_URL="http://resolver:8080"
```

## Setup

1. Clone the repository
2. Set the required environment variables (see Configuration section above)
3. Build and run the RP:

```bash
go build -o rp rp.go
./rp
```

## Testing

```bash
# Health check
curl http://localhost:8080/health

# Federation discovery
curl http://localhost:8080/.well-known/openid-federation

# Metrics endpoint
curl http://localhost:8080/metrics

# Entity resolution
curl "http://localhost:8080/resolve?sub=https://test-op.demo-federation.orb.local"
```

## Docker

You can also use Docker to run the RP:

```bash
docker build -t oidc-federation-rp .
docker run -p 8080:8080 \
  -e ENTITY_ID="https://test-rp.demo-federation.orb.local" \
  -e TRUST_ANCHORS="https://test-op.demo-federation.orb.local" \
  -e REDIRECT_URI="https://test-rp.demo-federation.orb.local/callback" \
  -e ENTITY_NAME="Demo Relying Party" \
  -e ORGANIZATION_NAME="Example Organization" \
  -e PUBLIC_URL="https://test-rp.demo-federation.orb.local" \
  -e PORT="8080" \
  -e DEBUG="false" \
  -e SESSION_SECRET="your-secret-key-here-for-development" \
  -e KEYS_PATH="./keys" \
  -e DATA_PATH="./data" \
  -e FEDERATION_RESOLVER_URL="http://resolver:8080" \
  oidc-federation-rp
```

## Docker Compose

The RP is included in the main docker-compose.yml file with all necessary environment variables configured.

## Federation Endpoints

The RP exposes these federation endpoints:

- `/.well-known/openid-federation` - OIDC Federation metadata discovery
- `/fetch` - Federation entity statement endpoint
- `/jwks` - JSON Web Key Set endpoint
- `/resolve` - Federation entity resolution endpoint
- `/health` - Service health information
- `/metrics` - Prometheus metrics endpoint

## Authentication Flow

1. User visits the RP homepage
2. RP displays a list of discovered OpenID Providers from the trust anchors
3. User selects a provider to authenticate with
4. RP registers with the provider (or reuses existing registration)
5. RP redirects user to the provider's authorization endpoint
6. User authenticates at the provider
7. Provider redirects back to the RP with an authorization code
8. RP exchanges the code for tokens
9. RP validates the ID token and creates a user session
10. User is now authenticated and can access protected resources

## Directory Structure

```
/
├── rp.go                  # Main RP implementation
├── Dockerfile             # Docker build instructions
├── README.md              # This documentation
├── templates/             # HTML templates
│   ├── index.html         # Provider selection page
│   ├── profile.html       # User profile page
│   ├── error.html         # Error page
│   ├── logout.html        # Logout confirmation page
│   └── debug.html         # Debug information page
├── static/                # Static assets
│   └── style.css          # CSS styles
├── pkg/                   # Go packages
│   ├── federation/        # Federation client implementation
│   ├── oidc/              # OIDC client implementation
│   └── metrics/           # Prometheus metrics
└── keys/                  # Auto-generated keys (created at runtime)
    ├── private.pem        # Private key
    ├── public.pem         # Public key
    └── kid.txt            # Key ID
```

## Template Directory

Ensure your templates directory contains at least:

- `index.html` - Main page with provider selection
- `profile.html` - User profile page after authentication
- `error.html` - Error display page
- `logout.html` - Logout confirmation page

## Federation Resolver Integration

The RP supports integration with a federation resolver service for improved entity resolution performance. When `FEDERATION_RESOLVER_URL` is configured, the RP will use the resolver for entity lookups instead of direct resolution.

### Resolution Logic

1. **Trust Anchor Resolution**: Queries configured trust anchors for entity statements
2. **Resolver Delegation**: For complex trust chains, delegates to the configured resolver
3. **Direct Resolution**: Falls back to direct entity resolution when resolver is unavailable
4. **Caching**: Maintains local cache of resolved entities for performance

### Resolver API Usage

The component calls the resolver using:
```
GET {FEDERATION_RESOLVER_URL}/api/v1/resolve/{entity_id}[/trust-anchor/{trust_anchor}]
```

## Metrics and Monitoring

The RP exposes a `/metrics` endpoint that provides Prometheus-compatible metrics for monitoring federation operations and authentication performance.

### Available Metrics

| Metric | Type | Description | Labels |
|--------|------|-------------|---------|
| `http_requests_total` | Counter | Total number of HTTP requests | `method`, `endpoint`, `status` |
| `http_request_duration_seconds` | Histogram | HTTP request duration in seconds | `method`, `endpoint` |
| `federation_resolutions_total` | Counter | Total federation entity resolutions | `result` |
| `authentication_attempts_total` | Counter | Total authentication attempts | `provider`, `result` |
| `client_registrations_total` | Counter | Total client registrations | `result` |

### Metrics Endpoint

```bash
# Access metrics
curl http://localhost:8080/metrics
```

### Example Metrics Output

```
# HELP http_requests_total Total number of HTTP requests
# TYPE http_requests_total counter
http_requests_total{method="GET",endpoint="/health",status="200"} 42
http_requests_total{method="POST",endpoint="/callback",status="302"} 15

# HELP http_request_duration_seconds HTTP request duration in seconds
# TYPE http_request_duration_seconds histogram
http_request_duration_seconds_bucket{method="GET",endpoint="/resolve",le="0.005"} 2
http_request_duration_seconds_bucket{method="GET",endpoint="/resolve",le="0.01"} 8

# HELP federation_resolutions_total Total federation entity resolutions
# TYPE federation_resolutions_total counter
federation_resolutions_total{result="success"} 25
federation_resolutions_total{result="error"} 2

# HELP authentication_attempts_total Total authentication attempts
# TYPE authentication_attempts_total counter
authentication_attempts_total{provider="https://test-op.demo-federation.orb.local",result="success"} 10
authentication_attempts_total{provider="https://test-op.demo-federation.orb.local",result="failed"} 1
```

### Prometheus Configuration

Add the following scrape target to your Prometheus configuration:

```yaml
scrape_configs:
  - job_name: 'test-rp'
    static_configs:
      - targets: ['test-rp:8080']
    metrics_path: '/metrics'
```

## Troubleshooting

### Common Issues

1. **Entity Resolution Failed**
   - Check `FEDERATION_RESOLVER_URL` configuration
   - Verify trust anchors are accessible and properly configured
   - Check network connectivity to resolver service

2. **Authentication Failed**
   - Verify provider entity ID is correctly configured
   - Check that the provider supports the required OIDC flows
   - Ensure redirect URI matches the configured callback endpoint

3. **Client Registration Failed**
   - Verify entity statement is properly signed and valid
   - Check that the provider supports dynamic client registration
   - Ensure federation metadata is correctly configured

4. **Metrics Not Available**
   - Ensure `/metrics` endpoint is accessible
   - Check Prometheus scrape configuration
   - Verify metrics collection is enabled

### Health Checks

The component provides a `/health` endpoint that returns:
- Service status and configuration
- Trust anchor connectivity status
- Resolver service availability
- Authentication provider status
- Timestamp for monitoring

The `/metrics` endpoint provides detailed Prometheus metrics for monitoring federation operations and authentication performance.

## License

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.