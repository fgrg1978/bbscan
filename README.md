# bbscan - AI-Powered Security Scanner

Security scanner that uses LLMs to orchestrate, correlate, and analyze vulnerability scans before production deployment. 73 security tools across 8 categories (DAST + experimental SAST), driven by an AI agent that adapts its strategy based on what it discovers.

## Install

```bash
# Clone and install
python3 -m venv .venv
source .venv/bin/activate
pip install -e .

# Install DAST scanning tools
brew install nuclei httpx katana subfinder

# Install SAST tools (optional, for --code-path)
pip install semgrep bandit pip-audit
brew install gitleaks trivy
```

## Quick Start

```bash
export ANTHROPIC_API_KEY="sk-ant-..."
bbscan scan https://your-app.com
```

## Commands

| Command | Description |
|---|---|
| `bbscan scan <target>` | Run security scan |
| `bbscan check` | Verify tools are installed |
| `bbscan history <target>` | Show scan history |

## Scan Options

```
--scope [full|recon|headers|vulns]   Scan scope (default: full)
--api-key TEXT                       LLM API key
--max-turns INTEGER                  Max agent turns (default: 30)
--auth-token TEXT                    Bearer token for authenticated scanning
--auth-cookie TEXT                   Cookie string (e.g. 'session=abc123')
--auth-header TEXT                   Custom auth header (repeatable)
--openapi TEXT                       Direct URL to OpenAPI/Swagger spec
--throttle INTEGER                   Delay in ms between requests
--report [html|json|both|none]       Report format (default: html)
--output-dir TEXT                    Report output directory
--slack-webhook TEXT                 Slack webhook URL for notifications
--provider [anthropic|openai|ollama|openai-compatible]  LLM provider
--model TEXT                         Model name override
--llm-base-url TEXT                  Base URL for compatible APIs
--callback INTEGER                   Callback server port for blind vuln testing
--callback-url TEXT                  External callback URL (if behind NAT)
--aggressive                         Enable aggressive mode (exploit confirmation)
```

## LLM Providers

### Supported Providers

| Provider | Models | Command |
|---|---|---|
| **Anthropic** | Claude Sonnet 4, Opus 4 | `--provider anthropic` (default) |
| **OpenAI** | GPT-4o, GPT-4o-mini, o1 | `--provider openai` |
| **Ollama** | Llama 3.1, Qwen 2.5, Mistral | `--provider ollama --model llama3.1:70b` |
| **LM Studio** | Any GGUF model | `--provider openai-compatible --llm-base-url http://localhost:1234/v1` |
| **DeepSeek** | DeepSeek V3, Chat | `--provider openai-compatible --llm-base-url https://api.deepseek.com` |
| **Mistral** | Mistral Large | `--provider openai-compatible --llm-base-url https://api.mistral.ai/v1` |

### Model Recommendations

| Model | Tool Use | Reasoning | Best For |
|---|---|---|---|
| Claude Sonnet 4 | Excellent | Excellent | Best overall |
| GPT-4o | Excellent | Very good | Solid alternative |
| Qwen 2.5 72B | Good | Good | Best local model (LM Studio/Ollama) |
| Llama 3.1 70B | Good | Good | Free local option |
| Mistral Large | Good | Medium | Via openai-compatible |
| DeepSeek V3 | Good | Good | Cheap cloud option |

### Examples by Provider

```bash
# Anthropic (default)
bbscan scan https://target.com

# OpenAI
bbscan scan https://target.com --provider openai --api-key $OPENAI_API_KEY

# Ollama (local, free)
bbscan scan https://target.com --provider ollama --model llama3.1:70b

# LM Studio (local, free)
bbscan scan https://target.com \
  --provider openai-compatible \
  --llm-base-url http://localhost:1234/v1 \
  --model your-model \
  --api-key lm-studio

# DeepSeek
bbscan scan https://target.com \
  --provider openai-compatible \
  --llm-base-url https://api.deepseek.com \
  --model deepseek-chat \
  --api-key $DEEPSEEK_KEY

# Mistral
bbscan scan https://target.com \
  --provider openai-compatible \
  --llm-base-url https://api.mistral.ai/v1 \
  --model mistral-large-latest \
  --api-key $MISTRAL_KEY
```

## Scanning Modes

### Basic (unauthenticated)

```bash
bbscan scan https://target.com
```

### Authenticated Scanning

```bash
# Bearer token
bbscan scan https://api.target.com --auth-token "eyJhbG..."

# Cookie session
bbscan scan https://target.com --auth-cookie "session=abc123; csrf=xyz"

# Custom header
bbscan scan https://target.com --auth-header "X-API-Key: your-key"
```

### With OpenAPI Spec

```bash
bbscan scan https://api.target.com \
  --openapi https://api.target.com/docs/openapi.json \
  --auth-token "eyJhbG..."
```

### Blind Vulnerability Testing

```bash
# Start callback server for SSRF/XXE/blind XSS detection
bbscan scan https://target.com --callback 9999

# If behind NAT, use a tunnel (e.g. ngrok)
ngrok http 9999
bbscan scan https://target.com --callback 9999 --callback-url https://abc123.ngrok.io
```

### Aggressive Mode (controlled environments only)

```bash
# Actually exploits vulnerabilities to confirm them and extract proof
# Only use on systems you own or have written authorization to test
bbscan scan https://target.com --aggressive
```

In aggressive mode, the LLM operates as an unrestricted pentester:
- Confirms every finding by attempting real exploitation
- Extracts proof: database contents, files, tokens, credentials
- Chains vulnerabilities for maximum impact demonstration
- Generates runnable PoC scripts for the dev team
- Marks findings as **CONFIRMED** (exploited) or **POTENTIAL** (detected only)

### Protecting Staging

```bash
# Throttle requests to avoid overloading staging
bbscan scan https://staging.target.com --throttle 500
```

### Reports and Notifications

```bash
# HTML + JSON reports with Slack notification
bbscan scan https://target.com \
  --report both \
  --output-dir ./reports \
  --slack-webhook https://hooks.slack.com/services/xxx
```

### SAST Mode (experimental)

```bash
# Scan live app + analyze source code
bbscan scan https://target.com --code-path /path/to/source

# SAST + authenticated + aggressive
bbscan scan https://staging.target.com \
  --code-path ./backend \
  --auth-token "eyJhbG..." \
  --aggressive

# SAST + local LLM
bbscan scan https://target.com \
  --code-path ./src \
  --provider ollama --model qwen2.5:32b
```

When `--code-path` is provided, the LLM performs both DAST (live scanning) and SAST (code analysis) and correlates findings across both. For example: a SQL injection pattern found in code via semgrep + confirmed exploitable via DAST fuzzing = CRITICAL with high confidence.

## Security Tools (73 total)

### Reconnaissance (5 tools)

| Tool | Description |
|---|---|
| `httpx_probe` | Technology fingerprinting and probing |
| `katana_crawl` | JS-aware crawling and endpoint discovery |
| `port_scan` | Service port scanning |
| `subdomain_discover` | Subdomain enumeration (subfinder) |
| `waf_detect` | WAF detection (Cloudflare, AWS, Akamai, etc.) |

### API Analysis (2 tools)

| Tool | Description |
|---|---|
| `load_openapi_spec` | OpenAPI/Swagger spec import and parsing |
| `graphql_test` | GraphQL introspection, depth limits, batching |

### Vulnerability Scanning (4 tools)

| Tool | Description |
|---|---|
| `nuclei_scan` | 8000+ vulnerability templates |
| `check_headers` | Security header analysis |
| `test_cors` | CORS misconfiguration testing |
| `ssl_analysis` | SSL/TLS certificate and cipher analysis |

### Authentication & Authorization (4 tools)

| Tool | Description |
|---|---|
| `authenticated_request` | Auth vs unauth comparison |
| `test_auth_endpoints` | Authentication bypass testing |
| `test_idor` | Insecure Direct Object Reference testing |
| `jwt_test` | JWT algorithm, secrets, and claims testing |

### Injection & Fuzzing (5 tools)

| Tool | Description |
|---|---|
| `fuzz_params` | Parameter fuzzing (SQLi, XSS, SSTI, CMDi) |
| `deep_fuzz` | Advanced fuzzing with WAF bypass payloads |
| `test_blind_injection` | Time-based blind SQLi and CMDi |
| `test_ssrf` | Server-Side Request Forgery testing |
| `test_file_upload` | File upload security testing |

### Advanced Testing (3 tools)

| Tool | Description |
|---|---|
| `test_race_condition` | Concurrent request race condition testing |
| `rate_limit_test` | Rate limiting detection |
| `zap_scan` | OWASP ZAP spider + active scan (if running) |

### Callback Server (2 tools)

| Tool | Description |
|---|---|
| `callback_generate` | Generate callback URLs for blind vulns |
| `callback_check` | Check if any payloads triggered a callback |

### Network Services (8 tools)

| Tool | Description |
|---|---|
| `redis_unauth_test` | Redis unauthenticated access testing |
| `mongo_unauth_test` | MongoDB unauthenticated access testing |
| `elasticsearch_test` | Elasticsearch open access testing |
| `postgres_test` | PostgreSQL authentication testing |
| `mysql_test` | MySQL authentication testing |
| `smtp_test` | SMTP open relay and enumeration |
| `ftp_test` | FTP anonymous access testing |
| `service_banner_grab` | Service version banner grabbing |

### Cloud Security (6 tools)

| Tool | Description |
|---|---|
| `s3_bucket_test` | AWS S3 bucket misconfiguration testing |
| `azure_blob_test` | Azure Blob Storage public access testing |
| `gcp_storage_test` | GCP Storage bucket testing |
| `cloud_metadata_test` | Cloud metadata endpoint testing (SSRF to IMDS) |
| `dns_zone_transfer` | DNS zone transfer testing |
| `cloud_storage_enum` | Multi-cloud storage enumeration |

### CI/CD & Exposure (6 tools)

| Tool | Description |
|---|---|
| `exposed_git_test` | Exposed .git directory detection |
| `exposed_env_test` | Exposed .env and config files |
| `exposed_ci_test` | Exposed CI/CD interfaces (Jenkins, GitLab, etc.) |
| `source_map_test` | JavaScript source map exposure |
| `debug_endpoint_test` | Debug/profiling endpoint detection |
| `secrets_in_js_test` | Hardcoded secrets in JavaScript (21 patterns) |

### WebSocket (5 tools)

| Tool | Description |
|---|---|
| `ws_connect_test` | WebSocket connection and protocol testing |
| `ws_injection_test` | WebSocket message injection testing |
| `ws_auth_test` | WebSocket authentication bypass testing |
| `ws_dos_test` | WebSocket denial-of-service testing |
| `ws_hijack_test` | Cross-Site WebSocket Hijacking (CSWSH) |

### gRPC (4 tools)

| Tool | Description |
|---|---|
| `grpc_reflection_test` | gRPC reflection service exposure |
| `grpc_auth_test` | gRPC authentication bypass testing |
| `grpc_fuzz` | gRPC malformed protobuf fuzzing |
| `grpc_plaintext_test` | gRPC plaintext (non-TLS) testing |

### Aggressive Mode - Exploit Confirmation (7 tools)

Only available with `--aggressive`. These tools confirm vulnerabilities by exploiting them.

| Tool | Description |
|---|---|
| `exploit_sqli` | SQL injection exploitation — extracts DB contents |
| `exploit_xss` | XSS exploitation — generates working PoC payloads |
| `exploit_ssrf_read` | SSRF exploitation — reads internal files and cloud metadata |
| `exploit_path_traversal` | Path traversal — reads sensitive files (.env, passwd) |
| `exploit_idor_data` | IDOR exploitation — extracts other users' data |
| `exploit_auth_bypass` | Auth bypass — performs privileged actions |
| `generate_poc` | Generates runnable Python exploit scripts |

### SAST - Static Code Analysis (10 tools, experimental)

Only available with `--code-path`. The LLM reads and analyzes source code directly.

| Tool | Description |
|---|---|
| `sast_list_files` | Explore project structure and file tree |
| `sast_read_file` | Read source code files with line numbers |
| `sast_search_code` | Regex search across codebase (find dangerous patterns) |
| `semgrep_scan` | Multi-language static analysis (OWASP, injection, XSS, secrets) |
| `bandit_scan` | Python-specific security linter (SQLi, exec, pickle, etc.) |
| `dependency_audit` | Vulnerable dependency detection (pip-audit, npm audit, trivy) |
| `secret_scan` | Hardcoded secrets detection (gitleaks or 21 built-in patterns) |
| `dockerfile_scan` | Dockerfile security analysis (root, secrets, permissions) |
| `iac_scan` | Infrastructure as Code scanning (Terraform, K8s, CloudFormation) |
| `git_history_audit` | Git history audit (secrets in past commits, sensitive files) |

### History & Regression (2 tools)

| Tool | Description |
|---|---|
| `get_scan_history` | Previous scan results |
| `compare_with_previous` | Regression detection (new/resolved/persistent) |

## How It Works

1. You run `bbscan scan <target>`
2. The LLM receives the target and all available tools
3. The LLM autonomously decides what to scan and in what order
4. Each tool executes and returns results to the LLM
5. The LLM correlates findings, identifies attack chains, filters false positives
6. Results are compared with previous scans for regression detection
7. A GO/NO-GO recommendation is generated
8. Reports are saved and notifications sent

The LLM is the brain — it doesn't follow a fixed script. It adapts based on what it discovers (technologies, endpoints, errors) and goes deeper where needed.

## Scan History

Results are saved to `~/.bbscan/history/`. Each scan is compared with the previous one to detect:
- **New issues** (regressions)
- **Resolved issues** (fixes confirmed)
- **Persistent issues** (still unresolved)

```bash
bbscan history https://target.com
```

## Environment Variables

| Variable | Description |
|---|---|
| `ANTHROPIC_API_KEY` | Anthropic API key |
| `OPENAI_API_KEY` | OpenAI API key |
| `BBSCAN_SLACK_WEBHOOK` | Slack webhook URL |
| `LLM_API_KEY` | API key for openai-compatible providers |

## Requirements

- Python 3.12+
- nuclei, httpx, katana (via Homebrew)
- subfinder (optional, for subdomain discovery)
- API key for at least one LLM provider (or Ollama for local)
