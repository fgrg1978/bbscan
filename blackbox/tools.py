"""Security scanning tools that Claude can invoke."""

import json
import os
import subprocess
import shutil
from dataclasses import dataclass

# Ensure brew binaries are findable
os.environ["PATH"] = "/opt/homebrew/bin:" + os.environ.get("PATH", "")

TOOL_DEFINITIONS = [
    {
        "name": "nuclei_scan",
        "description": (
            "Run Nuclei vulnerability scanner against a target. "
            "Nuclei uses templates to detect CVEs, misconfigurations, exposed panels, "
            "default credentials, and more. Use severity filter to focus the scan."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Target URL to scan (e.g. https://example.com)",
                },
                "severity": {
                    "type": "string",
                    "description": "Comma-separated severity filter: info,low,medium,high,critical",
                    "default": "low,medium,high,critical",
                },
                "tags": {
                    "type": "string",
                    "description": "Comma-separated template tags (e.g. cve,misconfig,exposure,panel,xss,sqli,lfi)",
                    "default": "",
                },
                "templates": {
                    "type": "string",
                    "description": "Specific template path or ID to run",
                    "default": "",
                },
            },
            "required": ["target"],
        },
    },
    {
        "name": "httpx_probe",
        "description": (
            "Probe target URLs to get status codes, titles, technologies, "
            "headers, and response details. Useful for reconnaissance and "
            "understanding what's running on each endpoint."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "targets": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "List of URLs to probe",
                },
                "follow_redirects": {
                    "type": "boolean",
                    "description": "Follow HTTP redirects",
                    "default": True,
                },
            },
            "required": ["targets"],
        },
    },
    {
        "name": "katana_crawl",
        "description": (
            "Crawl a target website to discover endpoints, forms, JS files, "
            "and API routes. Katana is JS-aware and can parse JavaScript to "
            "find hidden endpoints. Use this for discovery before scanning."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Target URL to crawl",
                },
                "depth": {
                    "type": "integer",
                    "description": "Crawl depth",
                    "default": 3,
                },
                "js_crawl": {
                    "type": "boolean",
                    "description": "Enable JavaScript parsing to find hidden endpoints",
                    "default": True,
                },
            },
            "required": ["target"],
        },
    },
    {
        "name": "check_headers",
        "description": (
            "Analyze HTTP security headers of a target URL. Checks for "
            "missing or misconfigured headers like CSP, HSTS, X-Frame-Options, "
            "CORS, cookies flags, and more."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "URL to check headers for",
                },
            },
            "required": ["url"],
        },
    },
    {
        "name": "zap_scan",
        "description": (
            "Run OWASP ZAP spider and active scan against a target. "
            "ZAP performs deep crawling and active vulnerability testing "
            "including XSS, SQLi, path traversal, etc. Requires ZAP running as daemon."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Target URL to scan",
                },
                "spider_only": {
                    "type": "boolean",
                    "description": "Only run spider (discovery) without active scan",
                    "default": False,
                },
            },
            "required": ["target"],
        },
    },
    {
        "name": "test_cors",
        "description": (
            "Test CORS configuration of a URL by sending requests with "
            "different Origin headers to detect misconfigurations like "
            "wildcard origins, reflected origins, or null origin acceptance."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "URL to test CORS on",
                },
                "origins": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Custom origins to test (optional). Defaults to common malicious origins.",
                },
            },
            "required": ["url"],
        },
    },
    {
        "name": "test_auth_endpoints",
        "description": (
            "Test a list of endpoints for authentication bypass. "
            "Sends unauthenticated requests and checks if sensitive data "
            "or functionality is accessible without credentials."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "base_url": {
                    "type": "string",
                    "description": "Base URL of the application",
                },
                "endpoints": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "List of endpoint paths to test (e.g. ['/api/users', '/admin'])",
                },
                "methods": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "HTTP methods to test",
                    "default": ["GET", "POST"],
                },
            },
            "required": ["base_url", "endpoints"],
        },
    },
    {
        "name": "port_scan",
        "description": (
            "Perform a quick port scan on the target to discover open services. "
            "Scans common web and service ports."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "Hostname or IP to scan",
                },
                "ports": {
                    "type": "string",
                    "description": "Port range (e.g. '80,443,8080' or '1-1000')",
                    "default": "80,443,8080,8443,3000,5000,8000,9090,9200,27017,6379,5432,3306",
                },
            },
            "required": ["host"],
        },
    },
    {
        "name": "authenticated_request",
        "description": (
            "Make an authenticated HTTP request to a target endpoint. "
            "Use this to test endpoints that require authentication. "
            "Supports cookies, bearer tokens, and custom headers. "
            "Compare responses between authenticated and unauthenticated to find auth issues."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Full URL to request",
                },
                "method": {
                    "type": "string",
                    "description": "HTTP method",
                    "default": "GET",
                },
                "body": {
                    "type": "string",
                    "description": "Request body (JSON string)",
                    "default": "",
                },
                "compare_unauth": {
                    "type": "boolean",
                    "description": "Also make the same request without auth to compare responses",
                    "default": True,
                },
            },
            "required": ["url"],
        },
    },
    {
        "name": "load_openapi_spec",
        "description": (
            "Load and parse an OpenAPI/Swagger specification from a URL or common paths. "
            "Extracts all endpoints, methods, parameters, and auth requirements. "
            "Use this to get a complete map of the API before testing."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Base URL of the API. Will try common spec paths like /openapi.json, /swagger.json, /api-docs, /docs",
                },
                "spec_url": {
                    "type": "string",
                    "description": "Direct URL to the spec file (if known)",
                    "default": "",
                },
            },
            "required": ["target"],
        },
    },
    {
        "name": "test_idor",
        "description": (
            "Test for Insecure Direct Object Reference (IDOR) vulnerabilities. "
            "Makes requests with different resource IDs to check if access control "
            "is properly enforced. Tests if user A can access user B's resources."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "url_pattern": {
                    "type": "string",
                    "description": "URL with {id} placeholder (e.g. https://api.example.com/users/{id}/profile)",
                },
                "ids_to_test": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "List of IDs to test (e.g. ['1', '2', '3', 'admin'])",
                },
                "method": {
                    "type": "string",
                    "description": "HTTP method",
                    "default": "GET",
                },
                "body_pattern": {
                    "type": "string",
                    "description": "Request body with {id} placeholder for POST/PUT requests",
                    "default": "",
                },
            },
            "required": ["url_pattern", "ids_to_test"],
        },
    },
    {
        "name": "fuzz_params",
        "description": (
            "Fuzz URL parameters or request body with common attack payloads. "
            "Tests for SQLi, XSS, path traversal, SSTI, and command injection "
            "by injecting payloads and analyzing responses for error patterns."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "URL with parameters to fuzz (e.g. https://example.com/search?q=test)",
                },
                "param": {
                    "type": "string",
                    "description": "Parameter name to fuzz",
                },
                "method": {
                    "type": "string",
                    "description": "HTTP method",
                    "default": "GET",
                },
                "attack_types": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Types of attacks to test: sqli, xss, path_traversal, ssti, cmdi",
                    "default": ["sqli", "xss", "path_traversal", "ssti", "cmdi"],
                },
            },
            "required": ["url", "param"],
        },
    },
    {
        "name": "get_scan_history",
        "description": (
            "Retrieve previous scan results for a target to compare with current findings. "
            "Use this to detect regressions (new vulnerabilities that weren't there before) "
            "and verify that previously found issues have been fixed."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Target URL to get history for",
                },
                "limit": {
                    "type": "integer",
                    "description": "Number of previous scans to retrieve",
                    "default": 5,
                },
            },
            "required": ["target"],
        },
    },
    {
        "name": "graphql_test",
        "description": (
            "Test a GraphQL endpoint for security issues. Checks for: "
            "introspection enabled, query depth limits, batch query support, "
            "field suggestions, and common injection patterns. "
            "Introspection exposes the full schema which helps attackers."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "GraphQL endpoint URL (e.g. https://example.com/graphql)",
                },
            },
            "required": ["url"],
        },
    },
    {
        "name": "ssl_analysis",
        "description": (
            "Analyze SSL/TLS configuration of a target. Checks certificate validity, "
            "expiration, cipher suites, TLS versions, and common misconfigurations. "
            "Finds weak ciphers, expired certs, and protocol issues."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "Hostname to check (without https://)",
                },
                "port": {
                    "type": "integer",
                    "description": "Port number",
                    "default": 443,
                },
            },
            "required": ["host"],
        },
    },
    {
        "name": "jwt_test",
        "description": (
            "Test JWT token security. Checks for: alg=none bypass, weak signing keys, "
            "missing expiration, sensitive data in payload, and algorithm confusion attacks. "
            "Provide a JWT token to analyze."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "token": {
                    "type": "string",
                    "description": "JWT token to test (or 'auto' to extract from auth config)",
                },
                "endpoint": {
                    "type": "string",
                    "description": "Endpoint to test modified tokens against",
                    "default": "",
                },
            },
            "required": ["token"],
        },
    },
    {
        "name": "rate_limit_test",
        "description": (
            "Test if an endpoint has rate limiting configured. "
            "Sends rapid requests and checks if the server throttles or blocks. "
            "Missing rate limits allow brute force and DoS attacks."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "URL to test rate limiting on",
                },
                "requests": {
                    "type": "integer",
                    "description": "Number of requests to send",
                    "default": 50,
                },
                "method": {
                    "type": "string",
                    "description": "HTTP method",
                    "default": "GET",
                },
            },
            "required": ["url"],
        },
    },
    {
        "name": "waf_detect",
        "description": (
            "Detect if a Web Application Firewall (WAF) is protecting the target. "
            "Identifies the WAF vendor and tests bypass techniques. "
            "Knowing the WAF helps choose effective scanning strategies."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Target URL to test",
                },
            },
            "required": ["url"],
        },
    },
    {
        "name": "compare_with_previous",
        "description": (
            "Compare current scan findings with the most recent previous scan. "
            "Returns new issues (regressions), resolved issues, and persistent issues. "
            "Use this at the end of a scan to show what changed."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Target URL",
                },
                "current_findings": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "List of current findings with type, endpoint, severity, title fields",
                },
            },
            "required": ["target", "current_findings"],
        },
    },
]


def _run_cmd(cmd: list[str], timeout: int = 300) -> dict:
    binary = cmd[0]
    if not shutil.which(binary):
        return {"error": f"'{binary}' not found. Install it first."}
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout
        )
        return {
            "stdout": result.stdout,
            "stderr": result.stderr,
            "returncode": result.returncode,
        }
    except subprocess.TimeoutExpired:
        return {"error": f"Command timed out after {timeout}s"}


def nuclei_scan(target: str, severity: str = "low,medium,high,critical", tags: str = "", templates: str = "") -> dict:
    cmd = ["nuclei", "-u", target, "-severity", severity, "-json", "-silent"]
    if tags:
        cmd.extend(["-tags", tags])
    if templates:
        cmd.extend(["-t", templates])
    result = _run_cmd(cmd, timeout=600)
    if "error" in result:
        return result
    findings = []
    for line in result["stdout"].strip().split("\n"):
        if line:
            try:
                findings.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return {"findings": findings, "count": len(findings)}


def httpx_probe(targets: list[str], follow_redirects: bool = True) -> dict:
    cmd = [
        "httpx", "-json", "-silent",
        "-status-code", "-title", "-tech-detect",
        "-server", "-content-length",
    ]
    if follow_redirects:
        cmd.append("-follow-redirects")
    input_text = "\n".join(targets)
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, input=input_text, timeout=120
        )
    except FileNotFoundError:
        return {"error": "'httpx' not found. Install with: brew install httpx"}
    except subprocess.TimeoutExpired:
        return {"error": "httpx timed out"}
    results = []
    for line in result.stdout.strip().split("\n"):
        if line:
            try:
                results.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return {"results": results}


def katana_crawl(target: str, depth: int = 3, js_crawl: bool = True) -> dict:
    cmd = ["katana", "-u", target, "-d", str(depth), "-json", "-silent"]
    if js_crawl:
        cmd.append("-jc")
    result = _run_cmd(cmd, timeout=300)
    if "error" in result:
        return result
    endpoints = []
    for line in result["stdout"].strip().split("\n"):
        if line:
            try:
                endpoints.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return {"endpoints": endpoints, "count": len(endpoints)}


def check_headers(url: str) -> dict:
    import httpx as httpx_lib

    expected_headers = {
        "strict-transport-security": "HSTS - Prevents downgrade attacks",
        "content-security-policy": "CSP - Prevents XSS and injection",
        "x-frame-options": "Clickjacking protection",
        "x-content-type-options": "MIME sniffing protection",
        "referrer-policy": "Controls referrer information",
        "permissions-policy": "Controls browser features",
        "x-xss-protection": "Legacy XSS protection",
    }

    try:
        resp = httpx_lib.get(url, follow_redirects=True, timeout=30)
    except Exception as e:
        return {"error": str(e)}

    headers = {k.lower(): v for k, v in resp.headers.items()}
    report = {"url": url, "status": resp.status_code, "present": {}, "missing": [], "warnings": []}

    for header, description in expected_headers.items():
        if header in headers:
            report["present"][header] = headers[header]
        else:
            report["missing"].append({"header": header, "description": description})

    cors_origin = headers.get("access-control-allow-origin")
    if cors_origin == "*":
        report["warnings"].append("CORS allows all origins (wildcard *)")

    for cookie_header in resp.headers.get_list("set-cookie"):
        cl = cookie_header.lower()
        name = cookie_header.split("=")[0]
        issues = []
        if "secure" not in cl:
            issues.append("missing Secure flag")
        if "httponly" not in cl:
            issues.append("missing HttpOnly flag")
        if "samesite" not in cl:
            issues.append("missing SameSite attribute")
        if issues:
            report["warnings"].append(f"Cookie '{name}': {', '.join(issues)}")

    server = headers.get("server")
    if server:
        report["warnings"].append(f"Server header exposes: {server}")

    powered_by = headers.get("x-powered-by")
    if powered_by:
        report["warnings"].append(f"X-Powered-By exposes: {powered_by}")

    return report


def zap_scan(target: str, spider_only: bool = False) -> dict:
    import httpx as httpx_lib

    zap_base = "http://localhost:8080"
    try:
        httpx_lib.get(f"{zap_base}/JSON/core/view/version/", timeout=5)
    except Exception:
        return {"error": "ZAP not running. Start ZAP daemon: zap.sh -daemon -port 8080 -config api.disablekey=true"}

    # Spider
    resp = httpx_lib.get(
        f"{zap_base}/JSON/spider/action/scan/",
        params={"url": target},
        timeout=10,
    )
    scan_id = resp.json().get("scan")

    # Wait for spider
    while True:
        status = httpx_lib.get(
            f"{zap_base}/JSON/spider/view/status/",
            params={"scanId": scan_id},
            timeout=10,
        ).json()
        if int(status.get("status", 100)) >= 100:
            break
        import time
        time.sleep(2)

    spider_results = httpx_lib.get(
        f"{zap_base}/JSON/spider/view/results/",
        params={"scanId": scan_id},
        timeout=10,
    ).json()

    if spider_only:
        return {"urls_found": spider_results.get("results", []), "count": len(spider_results.get("results", []))}

    # Active scan
    resp = httpx_lib.get(
        f"{zap_base}/JSON/ascan/action/scan/",
        params={"url": target},
        timeout=10,
    )
    ascan_id = resp.json().get("scan")

    while True:
        status = httpx_lib.get(
            f"{zap_base}/JSON/ascan/view/status/",
            params={"scanId": ascan_id},
            timeout=10,
        ).json()
        if int(status.get("status", 100)) >= 100:
            break
        import time
        time.sleep(5)

    alerts = httpx_lib.get(
        f"{zap_base}/JSON/core/view/alerts/",
        params={"baseurl": target},
        timeout=10,
    ).json()

    return {
        "urls_found": len(spider_results.get("results", [])),
        "alerts": alerts.get("alerts", []),
        "alert_count": len(alerts.get("alerts", [])),
    }


def test_cors(url: str, origins: list[str] | None = None) -> dict:
    import httpx as httpx_lib

    if origins is None:
        origins = [
            "https://evil.com",
            "null",
            "https://attacker.example.com",
            url.replace("://", "://evil."),
        ]

    results = []
    for origin in origins:
        try:
            resp = httpx_lib.options(
                url,
                headers={"Origin": origin, "Access-Control-Request-Method": "GET"},
                timeout=15,
            )
            acao = resp.headers.get("access-control-allow-origin", "")
            acac = resp.headers.get("access-control-allow-credentials", "")
            result = {"origin_tested": origin, "acao": acao, "acac": acac, "vulnerable": False}

            if acao == "*":
                result["vulnerable"] = True
                result["issue"] = "Wildcard CORS"
            elif acao == origin and origin != "null":
                result["vulnerable"] = True
                result["issue"] = "Origin reflected"
            elif acao == "null":
                result["vulnerable"] = True
                result["issue"] = "Null origin accepted"
            if acac.lower() == "true" and result["vulnerable"]:
                result["issue"] += " + credentials allowed (CRITICAL)"

            results.append(result)
        except Exception as e:
            results.append({"origin_tested": origin, "error": str(e)})

    return {"results": results}


def test_auth_endpoints(base_url: str, endpoints: list[str], methods: list[str] | None = None) -> dict:
    import httpx as httpx_lib

    if methods is None:
        methods = ["GET", "POST"]

    base_url = base_url.rstrip("/")
    results = []

    for endpoint in endpoints:
        path = endpoint if endpoint.startswith("/") else f"/{endpoint}"
        for method in methods:
            try:
                resp = httpx_lib.request(
                    method, f"{base_url}{path}",
                    follow_redirects=False, timeout=15,
                )
                result = {
                    "endpoint": path,
                    "method": method,
                    "status": resp.status_code,
                    "content_length": len(resp.content),
                    "accessible": False,
                }
                if resp.status_code in (200, 201, 204):
                    result["accessible"] = True
                    result["issue"] = "Endpoint accessible without authentication"
                    try:
                        result["sample_response"] = resp.text[:500]
                    except Exception:
                        pass
                elif resp.status_code in (301, 302, 307, 308):
                    location = resp.headers.get("location", "")
                    if "login" in location.lower() or "auth" in location.lower():
                        result["note"] = "Redirects to login - likely protected"
                    else:
                        result["note"] = f"Redirects to: {location}"
                results.append(result)
            except Exception as e:
                results.append({"endpoint": path, "method": method, "error": str(e)})

    return {"results": results, "unprotected_count": sum(1 for r in results if r.get("accessible"))}


def port_scan(host: str, ports: str = "80,443,8080,8443,3000,5000,8000,9090,9200,27017,6379,5432,3306") -> dict:
    import socket

    open_ports = []
    closed_ports = []

    port_list = []
    for part in ports.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            port_list.extend(range(int(start), int(end) + 1))
        else:
            port_list.append(int(part))

    for port in port_list:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)
        try:
            result = sock.connect_ex((host, port))
            if result == 0:
                open_ports.append(port)
            else:
                closed_ports.append(port)
        except Exception:
            closed_ports.append(port)
        finally:
            sock.close()

    return {"host": host, "open_ports": open_ports, "closed_ports": closed_ports}


def authenticated_request(url: str, method: str = "GET", body: str = "", compare_unauth: bool = True) -> dict:
    import httpx as httpx_lib

    auth_config = _get_auth_config()
    if not auth_config:
        return {"error": "No auth configured. Use --auth-token, --auth-cookie, or --auth-header when running the scan."}

    headers = dict(auth_config.get("headers", {}))
    cookies = dict(auth_config.get("cookies", {}))

    kwargs = {"headers": headers, "cookies": cookies, "follow_redirects": True, "timeout": 30}
    if body:
        kwargs["content"] = body
        if "content-type" not in {k.lower() for k in headers}:
            headers["Content-Type"] = "application/json"

    try:
        auth_resp = httpx_lib.request(method, url, **kwargs)
        result = {
            "authenticated": {
                "status": auth_resp.status_code,
                "content_length": len(auth_resp.content),
                "headers": dict(auth_resp.headers),
                "body_preview": auth_resp.text[:1000],
            }
        }

        if compare_unauth:
            unauth_kwargs = {"follow_redirects": True, "timeout": 30}
            if body:
                unauth_kwargs["content"] = body
                unauth_kwargs["headers"] = {"Content-Type": "application/json"}
            unauth_resp = httpx_lib.request(method, url, **unauth_kwargs)
            result["unauthenticated"] = {
                "status": unauth_resp.status_code,
                "content_length": len(unauth_resp.content),
                "body_preview": unauth_resp.text[:1000],
            }

            if auth_resp.status_code == unauth_resp.status_code == 200:
                if auth_resp.text == unauth_resp.text:
                    result["issue"] = "CRITICAL: Authenticated and unauthenticated responses are identical - endpoint may not enforce auth"
                else:
                    result["note"] = "Responses differ - auth appears to be checked but verify the content"
            elif unauth_resp.status_code == 200 and auth_resp.status_code == 200:
                result["issue"] = "WARNING: Both return 200 - check if unauthenticated response contains sensitive data"
            elif unauth_resp.status_code in (401, 403):
                result["note"] = "OK: Unauthenticated request properly rejected"

        return result
    except Exception as e:
        return {"error": str(e)}


def load_openapi_spec(target: str, spec_url: str = "") -> dict:
    import httpx as httpx_lib

    target = target.rstrip("/")
    common_paths = [
        "/openapi.json", "/swagger.json", "/api-docs",
        "/v1/openapi.json", "/v2/openapi.json", "/v3/openapi.json",
        "/api/openapi.json", "/api/swagger.json",
        "/docs/openapi.json", "/swagger/v1/swagger.json",
        "/.well-known/openapi.json",
    ]

    spec_data = None
    found_url = None

    if spec_url:
        try:
            resp = httpx_lib.get(spec_url, follow_redirects=True, timeout=30)
            if resp.status_code == 200:
                spec_data = resp.json()
                found_url = spec_url
        except Exception:
            pass

    if not spec_data:
        for path in common_paths:
            try:
                url = f"{target}{path}"
                resp = httpx_lib.get(url, follow_redirects=True, timeout=10)
                if resp.status_code == 200 and resp.headers.get("content-type", "").startswith(("application/json", "text/json")):
                    data = resp.json()
                    if "paths" in data or "openapi" in data or "swagger" in data:
                        spec_data = data
                        found_url = url
                        break
            except Exception:
                continue

    if not spec_data:
        return {"error": "No OpenAPI/Swagger spec found", "tried_paths": [f"{target}{p}" for p in common_paths]}

    endpoints = []
    for path, methods in spec_data.get("paths", {}).items():
        for method, details in methods.items():
            if method.lower() in ("get", "post", "put", "patch", "delete", "options", "head"):
                endpoint = {
                    "path": path,
                    "method": method.upper(),
                    "summary": details.get("summary", ""),
                    "parameters": [],
                    "requires_auth": False,
                }

                for param in details.get("parameters", []):
                    endpoint["parameters"].append({
                        "name": param.get("name"),
                        "in": param.get("in"),
                        "required": param.get("required", False),
                        "type": param.get("schema", {}).get("type", "string"),
                    })

                if details.get("requestBody"):
                    content = details["requestBody"].get("content", {})
                    for content_type, schema_info in content.items():
                        endpoint["request_body"] = {
                            "content_type": content_type,
                            "schema": schema_info.get("schema", {}),
                        }
                        break

                security = details.get("security", spec_data.get("security", []))
                if security:
                    endpoint["requires_auth"] = True
                    endpoint["security_schemes"] = [list(s.keys())[0] for s in security if s]

                endpoints.append(endpoint)

    return {
        "spec_url": found_url,
        "api_title": spec_data.get("info", {}).get("title", "Unknown"),
        "api_version": spec_data.get("info", {}).get("version", "Unknown"),
        "base_url": target,
        "endpoints": endpoints,
        "endpoint_count": len(endpoints),
        "auth_schemes": list(spec_data.get("components", {}).get("securitySchemes", {}).keys()) if "components" in spec_data else [],
    }


def test_idor(url_pattern: str, ids_to_test: list[str], method: str = "GET", body_pattern: str = "") -> dict:
    import httpx as httpx_lib

    auth_config = _get_auth_config()
    headers = dict(auth_config.get("headers", {})) if auth_config else {}
    cookies = dict(auth_config.get("cookies", {})) if auth_config else {}

    results = []
    baseline_response = None

    for i, test_id in enumerate(ids_to_test):
        url = url_pattern.replace("{id}", test_id)
        kwargs = {"headers": headers, "cookies": cookies, "follow_redirects": True, "timeout": 15}

        if body_pattern and method in ("POST", "PUT", "PATCH"):
            kwargs["content"] = body_pattern.replace("{id}", test_id)
            if "content-type" not in {k.lower() for k in headers}:
                kwargs["headers"] = {**headers, "Content-Type": "application/json"}

        try:
            resp = httpx_lib.request(method, url, **kwargs)
            result = {
                "id_tested": test_id,
                "url": url,
                "status": resp.status_code,
                "content_length": len(resp.content),
                "body_preview": resp.text[:500],
            }

            if i == 0:
                baseline_response = result
                result["note"] = "baseline"
            elif resp.status_code == 200 and baseline_response and baseline_response["status"] == 200:
                if resp.text != baseline_response.get("body_preview", "")[:500]:
                    result["vulnerable"] = True
                    result["issue"] = f"IDOR: Can access resource {test_id} - got different data than baseline"
                else:
                    result["note"] = "Same response as baseline - might be cached or same resource"
            elif resp.status_code == 200:
                result["vulnerable"] = True
                result["issue"] = f"IDOR: Resource {test_id} accessible (status 200)"
            elif resp.status_code in (401, 403):
                result["note"] = "Access denied - properly protected"

            results.append(result)
        except Exception as e:
            results.append({"id_tested": test_id, "error": str(e)})

    vulnerable_count = sum(1 for r in results if r.get("vulnerable"))
    return {
        "results": results,
        "vulnerable_count": vulnerable_count,
        "idor_detected": vulnerable_count > 0,
    }


def fuzz_params(url: str, param: str, method: str = "GET", attack_types: list[str] | None = None) -> dict:
    import httpx as httpx_lib
    from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

    if attack_types is None:
        attack_types = ["sqli", "xss", "path_traversal", "ssti", "cmdi"]

    payloads = {
        "sqli": [
            "' OR '1'='1", "' OR 1=1--", "\" OR 1=1--", "1; DROP TABLE users--",
            "' UNION SELECT NULL,NULL--", "1' AND SLEEP(5)--", "') OR ('1'='1",
        ],
        "xss": [
            "<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>",
            "javascript:alert(1)", "<svg/onload=alert(1)>", "{{7*7}}",
        ],
        "path_traversal": [
            "../../../etc/passwd", "..\\..\\..\\windows\\system32\\config\\sam",
            "....//....//....//etc/passwd", "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
        ],
        "ssti": [
            "{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}", "{7*7}",
            "{{config}}", "{{self.__class__.__mro__}}",
        ],
        "cmdi": [
            "; ls", "| ls", "$(whoami)", "`whoami`", "; cat /etc/passwd",
        ],
    }

    error_patterns = {
        "sqli": ["sql", "syntax", "mysql", "postgresql", "sqlite", "oracle", "ORA-", "unterminated", "quoted string"],
        "xss": ["<script>", "onerror=", "alert(1)", "alert("],
        "path_traversal": ["root:", "/bin/", "nobody:", "[boot loader]"],
        "ssti": ["49", "config", "__class__", "mro"],
        "cmdi": ["root:", "uid=", "bin/", "www-data"],
    }

    auth_config = _get_auth_config()
    req_headers = dict(auth_config.get("headers", {})) if auth_config else {}
    req_cookies = dict(auth_config.get("cookies", {})) if auth_config else {}

    # Get baseline response
    try:
        baseline = httpx_lib.request(method, url, headers=req_headers, cookies=req_cookies, follow_redirects=True, timeout=15)
        baseline_length = len(baseline.content)
        baseline_status = baseline.status_code
    except Exception as e:
        return {"error": f"Failed to get baseline: {e}"}

    findings = []
    parsed = urlparse(url)

    for attack_type in attack_types:
        if attack_type not in payloads:
            continue
        for payload in payloads[attack_type]:
            try:
                if method == "GET":
                    params = parse_qs(parsed.query, keep_blank_values=True)
                    params[param] = [payload]
                    fuzzed_query = urlencode(params, doseq=True)
                    fuzzed_url = urlunparse(parsed._replace(query=fuzzed_query))
                    resp = httpx_lib.get(fuzzed_url, headers=req_headers, cookies=req_cookies, follow_redirects=True, timeout=15)
                else:
                    body = json.dumps({param: payload})
                    fuzz_headers = {**req_headers, "Content-Type": "application/json"}
                    resp = httpx_lib.request(method, url, content=body, headers=fuzz_headers, cookies=req_cookies, follow_redirects=True, timeout=15)

                resp_text = resp.text.lower()
                length_diff = abs(len(resp.content) - baseline_length)

                detected = False
                for pattern in error_patterns.get(attack_type, []):
                    if pattern.lower() in resp_text:
                        detected = True
                        findings.append({
                            "type": attack_type,
                            "payload": payload,
                            "param": param,
                            "status": resp.status_code,
                            "evidence": pattern,
                            "response_preview": resp.text[:300],
                            "severity": "HIGH" if attack_type in ("sqli", "cmdi", "path_traversal") else "MEDIUM",
                        })
                        break

                if not detected and resp.status_code == 500 and baseline_status != 500:
                    findings.append({
                        "type": attack_type,
                        "payload": payload,
                        "param": param,
                        "status": 500,
                        "evidence": "Server error triggered (500)",
                        "severity": "MEDIUM",
                        "note": "Server error may indicate injection point",
                    })

            except Exception:
                continue

    return {
        "findings": findings,
        "finding_count": len(findings),
        "params_tested": param,
        "payloads_sent": sum(len(payloads.get(t, [])) for t in attack_types),
    }


def graphql_test(url: str) -> dict:
    import httpx as httpx_lib

    auth_config = _get_auth_config()
    headers = dict(auth_config.get("headers", {})) if auth_config else {}
    cookies = dict(auth_config.get("cookies", {})) if auth_config else {}
    headers["Content-Type"] = "application/json"

    findings = []

    # Test introspection
    introspection_query = '{"query": "{ __schema { types { name fields { name } } } }"}'
    try:
        resp = httpx_lib.post(url, content=introspection_query, headers=headers, cookies=cookies, timeout=30)
        data = resp.json()
        if "data" in data and "__schema" in data.get("data", {}):
            types = data["data"]["__schema"].get("types", [])
            user_types = [t for t in types if not t["name"].startswith("__")]
            findings.append({
                "type": "graphql_introspection",
                "severity": "MEDIUM",
                "issue": "GraphQL introspection is enabled - full schema exposed",
                "types_exposed": len(user_types),
                "type_names": [t["name"] for t in user_types[:20]],
            })
    except Exception:
        pass

    # Test query depth (nested query DoS)
    deep_query = '{"query": "{ __schema { types { fields { type { fields { type { fields { type { name } } } } } } } } }"}'
    try:
        resp = httpx_lib.post(url, content=deep_query, headers=headers, cookies=cookies, timeout=15)
        if resp.status_code == 200 and "errors" not in resp.json():
            findings.append({
                "type": "graphql_depth",
                "severity": "MEDIUM",
                "issue": "No query depth limit - vulnerable to nested query DoS",
            })
    except Exception:
        pass

    # Test batch queries
    batch_query = '[{"query": "{ __typename }"}, {"query": "{ __typename }"}]'
    try:
        resp = httpx_lib.post(url, content=batch_query, headers=headers, cookies=cookies, timeout=15)
        if resp.status_code == 200:
            data = resp.json()
            if isinstance(data, list) and len(data) == 2:
                findings.append({
                    "type": "graphql_batching",
                    "severity": "LOW",
                    "issue": "Batch queries allowed - can be used for brute force attacks",
                })
    except Exception:
        pass

    # Test field suggestions
    suggestion_query = '{"query": "{ usre }"}'
    try:
        resp = httpx_lib.post(url, content=suggestion_query, headers=headers, cookies=cookies, timeout=15)
        data = resp.json()
        errors = data.get("errors", [])
        for err in errors:
            msg = err.get("message", "").lower()
            if "did you mean" in msg or "suggest" in msg:
                findings.append({
                    "type": "graphql_suggestions",
                    "severity": "LOW",
                    "issue": f"Field suggestions enabled - helps enumerate schema: {err.get('message', '')}",
                })
                break
    except Exception:
        pass

    # Test without auth
    if auth_config and (auth_config.get("headers") or auth_config.get("cookies")):
        try:
            no_auth_headers = {"Content-Type": "application/json"}
            resp = httpx_lib.post(url, content='{"query": "{ __typename }"}', headers=no_auth_headers, timeout=15)
            if resp.status_code == 200:
                findings.append({
                    "type": "graphql_no_auth",
                    "severity": "HIGH",
                    "issue": "GraphQL endpoint accessible without authentication",
                })
        except Exception:
            pass

    return {"url": url, "findings": findings, "finding_count": len(findings)}


def ssl_analysis(host: str, port: int = 443) -> dict:
    import ssl
    import socket
    from datetime import datetime, timezone

    findings = []
    cert_info = {}

    # Get certificate info
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                protocol = ssock.version()
                cipher = ssock.cipher()

                cert_info = {
                    "subject": dict(x[0] for x in cert.get("subject", [])),
                    "issuer": dict(x[0] for x in cert.get("issuer", [])),
                    "serial": cert.get("serialNumber"),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                    "protocol": protocol,
                    "cipher": cipher[0] if cipher else None,
                    "cipher_bits": cipher[2] if cipher else None,
                }

                # Check expiration
                not_after = ssl.cert_time_to_seconds(cert["notAfter"])
                now = datetime.now(timezone.utc).timestamp()
                days_left = (not_after - now) / 86400

                if days_left < 0:
                    findings.append({
                        "type": "ssl_expired",
                        "severity": "CRITICAL",
                        "issue": f"SSL certificate EXPIRED {abs(int(days_left))} days ago",
                    })
                elif days_left < 30:
                    findings.append({
                        "type": "ssl_expiring",
                        "severity": "HIGH",
                        "issue": f"SSL certificate expires in {int(days_left)} days",
                    })
                elif days_left < 90:
                    findings.append({
                        "type": "ssl_expiring_soon",
                        "severity": "MEDIUM",
                        "issue": f"SSL certificate expires in {int(days_left)} days",
                    })

                cert_info["days_until_expiry"] = int(days_left)

                # Check SANs
                sans = [entry[1] for entry in cert.get("subjectAltName", [])]
                cert_info["san"] = sans

    except ssl.SSLCertVerificationError as e:
        findings.append({
            "type": "ssl_verification_failed",
            "severity": "HIGH",
            "issue": f"SSL certificate verification failed: {e}",
        })
    except Exception as e:
        return {"error": f"Cannot connect to {host}:{port}: {e}"}

    # Test for old TLS versions
    for tls_version, proto_name in [(ssl.TLSVersion.TLSv1, "TLSv1.0"), (ssl.TLSVersion.TLSv1_1, "TLSv1.1")]:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = tls_version
            ctx.maximum_version = tls_version
            with socket.create_connection((host, port), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    findings.append({
                        "type": "ssl_old_tls",
                        "severity": "HIGH",
                        "issue": f"Server supports deprecated {proto_name}",
                    })
        except Exception:
            pass  # Good - old TLS not supported

    # Check cipher strength
    if cert_info.get("cipher_bits"):
        if cert_info["cipher_bits"] < 128:
            findings.append({
                "type": "ssl_weak_cipher",
                "severity": "HIGH",
                "issue": f"Weak cipher: {cert_info['cipher']} ({cert_info['cipher_bits']} bits)",
            })

    return {"host": host, "port": port, "certificate": cert_info, "findings": findings, "finding_count": len(findings)}


def jwt_test(token: str, endpoint: str = "") -> dict:
    import base64
    import hmac
    import hashlib

    if token == "auto":
        auth = _get_auth_config()
        for v in auth.get("headers", {}).values():
            if v.startswith("Bearer "):
                token = v[7:]
                break
            elif v.count(".") == 2:
                token = v
                break
        if token == "auto":
            return {"error": "No JWT token found in auth config. Provide token directly."}

    parts = token.split(".")
    if len(parts) != 3:
        return {"error": "Not a valid JWT (expected 3 parts separated by dots)"}

    findings = []

    # Decode header and payload
    def _b64decode(s):
        s += "=" * (4 - len(s) % 4)
        return json.loads(base64.urlsafe_b64decode(s))

    try:
        header = _b64decode(parts[0])
        payload = _b64decode(parts[1])
    except Exception as e:
        return {"error": f"Failed to decode JWT: {e}"}

    token_info = {"header": header, "payload": payload}

    # Check algorithm
    alg = header.get("alg", "")
    if alg.lower() == "none":
        findings.append({
            "type": "jwt_alg_none",
            "severity": "CRITICAL",
            "issue": "JWT uses alg=none - signatures are not verified",
        })
    elif alg in ("HS256", "HS384", "HS512"):
        # Test common weak secrets
        weak_secrets = ["secret", "password", "123456", "key", "jwt_secret", "changeme", "test",
                        "your-256-bit-secret", "shhhhh", "default"]
        for secret in weak_secrets:
            try:
                hash_alg = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
                signing_input = f"{parts[0]}.{parts[1]}".encode()
                expected_sig = base64.urlsafe_b64encode(
                    hmac.new(secret.encode(), signing_input, hash_alg).digest()
                ).rstrip(b"=").decode()
                if expected_sig == parts[2]:
                    findings.append({
                        "type": "jwt_weak_secret",
                        "severity": "CRITICAL",
                        "issue": f"JWT signed with weak secret: '{secret}'",
                    })
                    break
            except Exception:
                continue

    # Check expiration
    if "exp" not in payload:
        findings.append({
            "type": "jwt_no_exp",
            "severity": "MEDIUM",
            "issue": "JWT has no expiration (exp) claim - tokens never expire",
        })
    else:
        import time
        if payload["exp"] < time.time():
            findings.append({
                "type": "jwt_expired_accepted",
                "severity": "INFO",
                "issue": "JWT token is expired (check if server still accepts it)",
            })

    # Check for sensitive data
    sensitive_keys = ["password", "passwd", "pwd", "secret", "ssn", "credit_card", "cc_number"]
    for key in payload:
        if key.lower() in sensitive_keys:
            findings.append({
                "type": "jwt_sensitive_data",
                "severity": "HIGH",
                "issue": f"JWT payload contains sensitive field: {key}",
            })

    # Test alg=none bypass if endpoint provided
    if endpoint:
        import httpx as httpx_lib
        none_header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
        none_token = f"{none_header}.{parts[1]}."
        try:
            resp = httpx_lib.get(endpoint, headers={"Authorization": f"Bearer {none_token}"}, timeout=15)
            if resp.status_code == 200:
                findings.append({
                    "type": "jwt_alg_none_bypass",
                    "severity": "CRITICAL",
                    "issue": "Server accepts JWT with alg=none - authentication bypass possible",
                })
        except Exception:
            pass

    return {"token_info": token_info, "findings": findings, "finding_count": len(findings)}


def rate_limit_test(url: str, requests: int = 50, method: str = "GET") -> dict:
    import httpx as httpx_lib
    import time

    auth_config = _get_auth_config()
    headers = dict(auth_config.get("headers", {})) if auth_config else {}
    cookies = dict(auth_config.get("cookies", {})) if auth_config else {}

    results = []
    blocked = False
    rate_limit_headers_seen = {}

    start_time = time.time()
    for i in range(requests):
        try:
            resp = httpx_lib.request(method, url, headers=headers, cookies=cookies, follow_redirects=True, timeout=10)
            result = {"request_num": i + 1, "status": resp.status_code, "time": round(time.time() - start_time, 2)}

            # Check for rate limit headers
            for h in ["x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset",
                       "retry-after", "ratelimit-limit", "ratelimit-remaining"]:
                val = resp.headers.get(h)
                if val:
                    rate_limit_headers_seen[h] = val
                    result[h] = val

            if resp.status_code == 429:
                blocked = True
                result["rate_limited"] = True
                results.append(result)
                break

            results.append(result)
        except Exception as e:
            results.append({"request_num": i + 1, "error": str(e)})
            break

    elapsed = round(time.time() - start_time, 2)
    rps = round(len(results) / elapsed, 1) if elapsed > 0 else 0

    report = {
        "url": url,
        "requests_sent": len(results),
        "elapsed_seconds": elapsed,
        "requests_per_second": rps,
        "rate_limited": blocked,
        "rate_limit_headers": rate_limit_headers_seen,
    }

    if not blocked and not rate_limit_headers_seen:
        report["finding"] = {
            "type": "no_rate_limit",
            "severity": "MEDIUM",
            "issue": f"No rate limiting detected after {len(results)} requests at {rps} req/s",
        }
    elif blocked:
        report["note"] = f"Rate limiting active - blocked after {len(results)} requests"
    elif rate_limit_headers_seen:
        report["note"] = "Rate limit headers present but not triggered"

    status_counts = {}
    for r in results:
        s = r.get("status", "error")
        status_counts[s] = status_counts.get(s, 0) + 1
    report["status_distribution"] = status_counts

    return report


def waf_detect(url: str) -> dict:
    import httpx as httpx_lib

    waf_signatures = {
        "Cloudflare": {"headers": ["cf-ray", "cf-cache-status", "cf-request-id"], "server": ["cloudflare"]},
        "AWS WAF": {"headers": ["x-amzn-requestid", "x-amz-cf-id"], "server": []},
        "Akamai": {"headers": ["x-akamai-transformed"], "server": ["akamaighost", "akamai"]},
        "Sucuri": {"headers": ["x-sucuri-id", "x-sucuri-cache"], "server": ["sucuri"]},
        "Imperva/Incapsula": {"headers": ["x-iinfo", "x-cdn"], "server": ["incapsula"]},
        "F5 BIG-IP": {"headers": ["x-wa-info"], "server": ["big-ip", "bigip"]},
        "ModSecurity": {"headers": [], "server": ["mod_security", "modsecurity"]},
        "Fastly": {"headers": ["x-fastly-request-id", "fastly-restarts"], "server": ["fastly"]},
        "Barracuda": {"headers": ["barra_counter_session"], "server": ["barracuda"]},
    }

    detected_wafs = []
    headers_found = {}

    # Normal request
    try:
        resp = httpx_lib.get(url, follow_redirects=True, timeout=15)
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        server = resp_headers.get("server", "").lower()
        headers_found["normal"] = dict(resp_headers)

        for waf_name, sigs in waf_signatures.items():
            for h in sigs["headers"]:
                if h in resp_headers:
                    detected_wafs.append({"waf": waf_name, "evidence": f"Header: {h}", "confidence": "high"})
                    break
            for s in sigs["server"]:
                if s in server:
                    detected_wafs.append({"waf": waf_name, "evidence": f"Server: {server}", "confidence": "high"})
                    break
    except Exception as e:
        return {"error": str(e)}

    # Malicious request to trigger WAF
    try:
        attack_url = url.rstrip("/") + "/?test=<script>alert(1)</script>&id=1' OR 1=1--"
        resp = httpx_lib.get(attack_url, follow_redirects=True, timeout=15)
        if resp.status_code in (403, 406, 419, 429, 503):
            waf_resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            # Check if any new WAF headers appeared
            for waf_name, sigs in waf_signatures.items():
                for h in sigs["headers"]:
                    if h in waf_resp_headers and not any(d["waf"] == waf_name for d in detected_wafs):
                        detected_wafs.append({"waf": waf_name, "evidence": f"Triggered by attack payload, header: {h}", "confidence": "high"})
            if not detected_wafs:
                detected_wafs.append({"waf": "Unknown WAF", "evidence": f"Attack payload blocked with status {resp.status_code}", "confidence": "medium"})
            headers_found["blocked_status"] = resp.status_code
    except Exception:
        pass

    return {
        "url": url,
        "waf_detected": len(detected_wafs) > 0,
        "wafs": detected_wafs,
        "note": "WAF detected - scanning may need adjusted payloads" if detected_wafs else "No WAF detected",
    }


def get_scan_history_tool(target: str, limit: int = 5) -> dict:
    from .history import get_scan_history, get_previous_scan
    history = get_scan_history(target, limit)
    previous = get_previous_scan(target)
    return {
        "history": history,
        "previous_scan": previous,
        "has_previous": previous is not None,
    }


def compare_with_previous(target: str, current_findings: list[dict]) -> dict:
    from .history import get_previous_scan, compare_scans, save_scan

    previous = get_previous_scan(target)
    save_path = save_scan(target, current_findings)

    if not previous:
        return {
            "message": "No previous scan found. Current results saved as baseline.",
            "saved_to": save_path,
            "current_finding_count": len(current_findings),
        }

    comparison = compare_scans(current_findings, previous.get("findings", []))
    comparison["previous_scan_date"] = previous.get("timestamp", "unknown")
    comparison["saved_to"] = save_path
    return comparison


# Auth config is stored globally and set via CLI
_AUTH_CONFIG = {}


def set_auth_config(config: dict):
    global _AUTH_CONFIG
    _AUTH_CONFIG = config


def _get_auth_config() -> dict:
    return _AUTH_CONFIG


TOOL_HANDLERS = {
    "nuclei_scan": nuclei_scan,
    "httpx_probe": httpx_probe,
    "katana_crawl": katana_crawl,
    "check_headers": check_headers,
    "zap_scan": zap_scan,
    "test_cors": test_cors,
    "test_auth_endpoints": test_auth_endpoints,
    "port_scan": port_scan,
    "authenticated_request": authenticated_request,
    "load_openapi_spec": load_openapi_spec,
    "test_idor": test_idor,
    "fuzz_params": fuzz_params,
    "graphql_test": graphql_test,
    "ssl_analysis": ssl_analysis,
    "jwt_test": jwt_test,
    "rate_limit_test": rate_limit_test,
    "waf_detect": waf_detect,
    "get_scan_history": get_scan_history_tool,
    "compare_with_previous": compare_with_previous,
}

# Register advanced tools
from .tools_advanced import ADVANCED_TOOL_DEFINITIONS, ADVANCED_TOOL_HANDLERS
TOOL_DEFINITIONS.extend(ADVANCED_TOOL_DEFINITIONS)
TOOL_HANDLERS.update(ADVANCED_TOOL_HANDLERS)

# Register WebSocket tools
from .tools_websocket import WEBSOCKET_TOOL_DEFINITIONS, WEBSOCKET_TOOL_HANDLERS
TOOL_DEFINITIONS.extend(WEBSOCKET_TOOL_DEFINITIONS)
TOOL_HANDLERS.update(WEBSOCKET_TOOL_HANDLERS)

# Register Cloud tools
from .tools_cloud import CLOUD_TOOL_DEFINITIONS, CLOUD_TOOL_HANDLERS
TOOL_DEFINITIONS.extend(CLOUD_TOOL_DEFINITIONS)
TOOL_HANDLERS.update(CLOUD_TOOL_HANDLERS)

# Register gRPC tools
from .tools_grpc import GRPC_TOOL_DEFINITIONS, GRPC_TOOL_HANDLERS
TOOL_DEFINITIONS.extend(GRPC_TOOL_DEFINITIONS)
TOOL_HANDLERS.update(GRPC_TOOL_HANDLERS)

# Register Network tools
try:
    from .tools_network import NETWORK_TOOL_DEFINITIONS, NETWORK_TOOL_HANDLERS
    TOOL_DEFINITIONS.extend(NETWORK_TOOL_DEFINITIONS)
    TOOL_HANDLERS.update(NETWORK_TOOL_HANDLERS)
except ImportError:
    pass

# Register CI/CD tools
try:
    from .tools_cicd import CICD_TOOL_DEFINITIONS, CICD_TOOL_HANDLERS
    TOOL_DEFINITIONS.extend(CICD_TOOL_DEFINITIONS)
    TOOL_HANDLERS.update(CICD_TOOL_HANDLERS)
except ImportError:
    pass


def register_aggressive_tools():
    """Register aggressive exploit confirmation tools. Call only when --aggressive is enabled."""
    from .tools_aggressive import AGGRESSIVE_TOOL_DEFINITIONS, AGGRESSIVE_TOOL_HANDLERS
    TOOL_DEFINITIONS.extend(AGGRESSIVE_TOOL_DEFINITIONS)
    TOOL_HANDLERS.update(AGGRESSIVE_TOOL_HANDLERS)


def register_sast_tools(code_path: str):
    """Register SAST code analysis tools. Call only when --code-path is provided."""
    from .tools_sast import SAST_TOOL_DEFINITIONS, SAST_TOOL_HANDLERS, _set_code_path
    _set_code_path(code_path)
    TOOL_DEFINITIONS.extend(SAST_TOOL_DEFINITIONS)
    TOOL_HANDLERS.update(SAST_TOOL_HANDLERS)
