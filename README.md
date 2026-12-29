# azure-entra-fastmcp-starter

A minimal, production-ready containerised [FastMCP](https://gofastmcp.com/) (Python) starter template secured with Microsoft Entra ID, structured JSON audit logging, a `/healthz` probe endpoint, and strict Azure Container Apps Bicep infrastructure.

Sister repository (.NET 10 / ASP.NET Core): [azure-entra-mcp-dotnet-starter](https://github.com/RockAutomaton/azure-entra-mcp-dotnet-starter).

## Highlights

- **Microsoft Entra ID JWT validation** via pure ASGI middleware (`RS256` against cached JWKS, automatic key-rotation refresh on unseen `kid`, multi-audience support, optional v1.0 issuer compatibility, and `scp`/`roles` enforcement).
- **Structured JSON audit logging** for every MCP tool call (`timestamp`, `event`, `user_sub`, `user_oid`, `tenant_id`, `tool_name`, `latency_ms`, `input_tokens`, `output_tokens`, `token_count`, `status`, and optional `error_type`).
- **Unauthenticated `/healthz` endpoint** wired to Docker `HEALTHCHECK` and Azure Container Apps startup, readiness, and liveness probes.
- **Production container** built with a multi-stage `uv` + `python:3.13-slim-bookworm` `Dockerfile` running as non-root `appuser` (UID `10001`), honoring `HOST`, `PORT`, and `LOG_LEVEL` dynamically.
- **Azure Container Apps Bicep** (`infra/main.bicep`) with strict linting (`infra/bicepconfig.json`), Log Analytics workspace, HTTPS-only ingress, HTTP concurrency autoscaling, optional `AcrPull` RBAC assignment (`infra/modules/acr-pull-role.bicep`), and optional existing User-Assigned Managed Identity reuse.
- **Modern Python toolchain**: `uv`, `ruff` (format + strict lint), `ty` (type check), `pytest` + coverage, and GitHub Actions CI.

## Architecture

```mermaid
flowchart LR
    Client["MCP Client (Bearer JWT)"] -->|"HTTPS /mcp"| Ingress["ACA Envoy Ingress"]
    Probe["ACA Health Probes"] -->|"HTTP /healthz"| App
    Ingress -->|"X-Forwarded-*"| Auth["EntraJWTAuthMiddleware (Pure ASGI)"]
    Auth -.->|"JWKS fetch (TTL cached)"| Entra["Microsoft Entra ID"]
    Auth -->|"bypass /healthz"| App["FastMCP Streamable HTTP"]
    Auth -->|"validated EntraClaims"| Audit["AuditLoggingMiddleware"]
    Audit --> App
    Audit -->|"single-line JSON stdout"| LAW["Log Analytics Workspace"]
```

## Project Structure

```text
.
├── .github/workflows/ci.yml        # Python, Bicep, and Docker CI
├── Dockerfile                      # Multi-stage uv + slim runtime (non-root)
├── infra/
│   ├── bicepconfig.json            # Strict Bicep linter rules
│   ├── main.bicep                  # ACA + Environment + Log Analytics + Identity
│   ├── main.bicepparam             # Example deployment parameters
│   └── modules/
│       └── acr-pull-role.bicep     # Optional AcrPull role assignment module
├── pyproject.toml                  # uv, ruff, ty, and pytest configuration
├── scripts/check.sh                # Runs all Python and Bicep checks locally
├── src/entra_fastmcp/
│   ├── __main__.py                 # Uvicorn CLI entrypoint (entra-fastmcp)
│   ├── app.py                      # FastMCP server, /healthz, starter tools, lifespan cleanup
│   ├── audit.py                    # JSON audit formatter & AuditLoggingMiddleware
│   ├── auth.py                     # EntraJWTValidator & EntraJWTAuthMiddleware
│   └── config.py                   # Pydantic Settings
└── tests/                          # Auth, audit, handshake, lifespan, and CLI tests
```

## Entra ID App Registration Checklist

1. Create an **App Registration** in Microsoft Entra ID.
2. Expose an API and set an **Application ID URI** (e.g. `api://<client-id>`).
3. Add a delegated scope (e.g. `mcp.invoke`) and/or app roles (e.g. `Mcp.User`).
4. In the App Registration **Manifest**, set `"requestedAccessTokenVersion": 2` so Entra issues v2.0 access tokens (`https://login.microsoftonline.com/<tenant-id>/v2.0`).
   - If you must accept legacy v1.0 access tokens (`https://sts.windows.net/<tenant-id>/`), set `ENTRA_ALLOW_V1_ISSUER=true`.
5. This starter validates pre-acquired `Authorization: Bearer <jwt>` tokens; it does not implement interactive OAuth discovery (`/.well-known/oauth-protected-resource`).

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `SERVICE_NAME` | `entra-fastmcp` | Service name reported by `/healthz` and MCP `serverInfo` |
| `HOST` | `0.0.0.0` | Bind host for Uvicorn |
| `PORT` | `8000` | Bind port (honored by both local runs and `Dockerfile`) |
| `LOG_LEVEL` | `INFO` | Logging level (`DEBUG`, `INFO`, `WARNING`, `ERROR`) |
| `ENTRA_TENANT_ID` | *(required)* | Entra ID tenant GUID |
| `ENTRA_AUDIENCE` | *(required)* | Expected `aud` claim (single or comma-/whitespace-separated) |
| `ENTRA_ALLOW_V1_ISSUER` | `false` | Also accept Entra v1.0 `sts.windows.net` issuer |
| `ENTRA_ISSUER` | *(derived)* | Explicit issuer override(s) (comma-/whitespace-separated) |
| `ENTRA_JWKS_URI` | *(derived)* | Explicit JWKS discovery URL override |
| `ENTRA_REQUIRED_SCOPES` | `""` | Optional required delegated scopes (`scp` claim) |
| `ENTRA_REQUIRED_ROLES` | `""` | Optional required app roles (`roles` claim) |
| `JWKS_CACHE_TTL_SECONDS` | `3600` | JWKS cache lifetime in seconds |
| `JWT_LEEWAY_SECONDS` | `30` | Clock-skew leeway in seconds |

## Quickstart

```bash
cp .env.example .env
uv sync
uv run entra-fastmcp
```

Endpoints:

- `GET /healthz` — unauthenticated health probe returning `{"status":"ok","service":"...","version":"0.1.0"}`
- `POST /mcp` — Streamable HTTP MCP endpoint requiring `Authorization: Bearer <entra-jwt>`

Starter tools:

- `whoami` — returns validated Entra caller claims (`sub`, `oid`, `tid`, `preferred_username`, `scopes`, `roles`)
- `echo` — echoes the provided `message` string

## Local Checks

```bash
./scripts/check.sh
```

Runs `ruff format --check .`, `ruff check .`, `ty check`, `pytest --cov=entra_fastmcp`, and `bicep lint`/`build`/`build-params`.

## Docker

Build and smoke-test locally:

```bash
docker build -t entra-fastmcp-starter:local .

docker run --rm -p 8000:8000 --env-file .env entra-fastmcp-starter:local
```

Custom port override (works automatically because `CMD` uses `entra-fastmcp`):

```bash
docker run --rm -e PORT=9000 -p 9000:9000 --env-file .env entra-fastmcp-starter:local
```

## Deploy to Azure Container Apps

Copy `infra/main.bicepparam` to a git-ignored file (e.g. `infra/dev.local.bicepparam`) and fill in your values.

### Option A: Same-RG or cross-RG ACR (auto-assigns `AcrPull`)

Set `existingManagedIdentityId = ''` and `containerRegistryName = '<acr-name>'` (plus `containerRegistryResourceGroup` if the ACR lives in a different resource group). Bicep creates the managed identity, assigns `AcrPull`, and waits for the role assignment before creating the Container App.

### Option B: Reuse an existing pre-authorized Managed Identity

Set `existingManagedIdentityId = '/subscriptions/.../userAssignedIdentities/...'` and `containerRegistryServer = '<acr-name>.azurecr.io'` (leave `containerRegistryName = ''`).

```bash
az group create --name rg-entra-fastmcp --location eastus2

az deployment group create \
  --resource-group rg-entra-fastmcp \
  --template-file infra/main.bicep \
  --parameters infra/dev.local.bicepparam
```

## Query Audit Logs (Log Analytics KQL)

Depending on your Container Apps Environment logging destination (`log-analytics` vs `azure-monitor`), query either table:

```kusto
// Classic Log Analytics table (default for appLogsConfiguration.destination = 'log-analytics')
ContainerAppConsoleLogs_CL
| where Log_s has '"event":"mcp.tool_call"'
| extend audit = parse_json(Log_s)
| project
    TimeGenerated,
    user_sub = tostring(audit.user_sub),
    tool_name = tostring(audit.tool_name),
    latency_ms = todouble(audit.latency_ms),
    token_count = toint(audit.token_count),
    status = tostring(audit.status),
    error_type = tostring(audit.error_type)
| order by TimeGenerated desc
```

```kusto
// Diagnostic Settings table (when using destination = 'azure-monitor')
ContainerAppConsoleLogs
| where Log has '"event":"mcp.tool_call"'
| extend audit = parse_json(Log)
| project
    TimeGenerated,
    user_sub = tostring(audit.user_sub),
    tool_name = tostring(audit.tool_name),
    latency_ms = todouble(audit.latency_ms),
    token_count = toint(audit.token_count),
    status = tostring(audit.status),
    error_type = tostring(audit.error_type)
| order by TimeGenerated desc
```

## Notes

- Token counts use a deterministic zero-network estimator (~4 chars/token) behind the `TokenCounter` protocol in `src/entra_fastmcp/audit.py`; swap in your model's exact tokenizer if needed.
- `EntraJWTAuthMiddleware` is pure ASGI middleware (not `BaseHTTPMiddleware`) to preserve streaming compatibility.
- License: MIT

## Need This Deployed in Your Azure Tenant?

I build and ship production Entra-secured MCP servers in Python or .NET via **Rock Automaton** — [see fixed-fee sprints & interactive demo →](https://yellow-water-08d0f590f.5.azurestaticapps.net/#services)
