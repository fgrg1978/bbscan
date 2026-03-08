"""CI/CD pipeline and DevOps security testing tools for bbscan."""

import re
import httpx as httpx_lib
from urllib.parse import urljoin

from .tools import _get_auth_config


CICD_TOOL_DEFINITIONS = [
    {
        "name": "exposed_git_test",
        "description": (
            "Test if a .git directory is exposed on a web server. "
            "Checks /.git/HEAD, /.git/config, and /.git/logs/HEAD. "
            "An exposed .git directory can leak full source code, credentials, "
            "and commit history."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Base URL of the target (e.g. https://example.com)",
                },
            },
            "required": ["url"],
        },
    },
    {
        "name": "exposed_env_test",
        "description": (
            "Test for exposed environment and configuration files on a web server. "
            "Checks for .env, config.yml, config.json, application.properties, "
            "appsettings.json, wp-config.php, .htaccess, web.config, phpinfo.php, "
            "server-status, server-info, .dockerenv, docker-compose.yml, Dockerfile, "
            ".github/workflows, Jenkinsfile, .gitlab-ci.yml, and Spring Boot Actuator "
            "endpoints. These files often contain secrets, database credentials, "
            "and internal infrastructure details."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Base URL of the target (e.g. https://example.com)",
                },
            },
            "required": ["url"],
        },
    },
    {
        "name": "exposed_ci_test",
        "description": (
            "Test if CI/CD interfaces are publicly accessible. "
            "Checks for Jenkins, GitLab, Drone, ArgoCD, and other CI/CD dashboards "
            "that may be exposed without authentication. Unauthenticated CI/CD access "
            "can lead to code execution and supply-chain attacks."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Base URL of the target (e.g. https://example.com)",
                },
            },
            "required": ["url"],
        },
    },
    {
        "name": "source_map_test",
        "description": (
            "Check if JavaScript source maps are exposed. Downloads the target page, "
            "extracts JS file references, and checks for corresponding .map files. "
            "Source maps expose original, unminified source code including comments, "
            "variable names, and internal logic."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Base URL of the target (e.g. https://example.com)",
                },
            },
            "required": ["url"],
        },
    },
    {
        "name": "debug_endpoint_test",
        "description": (
            "Test for exposed debug and admin endpoints. Checks for /debug, /trace, "
            "/console, Spring Boot Actuator endpoints, error reporting tools (Elmah), "
            "profilers, admin panels (phpMyAdmin, Adminer), GraphQL explorers, "
            "Swagger UI, and other development/debug interfaces that should not "
            "be publicly accessible."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Base URL of the target (e.g. https://example.com)",
                },
            },
            "required": ["url"],
        },
    },
    {
        "name": "secrets_in_js_test",
        "description": (
            "Download and analyze JavaScript files for hardcoded secrets. "
            "Scans for API keys, tokens, passwords, AWS access keys, private keys, "
            "and other sensitive values using regex patterns. Hardcoded secrets in "
            "client-side JS are accessible to anyone."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Base URL of the target (e.g. https://example.com)",
                },
            },
            "required": ["url"],
        },
    },
]


def _get_auth():
    config = _get_auth_config()
    return dict(config.get("headers", {})), dict(config.get("cookies", {}))


def _request_get(url, headers, cookies, timeout=10):
    """Make a GET request, returning the response or None on error."""
    try:
        return httpx_lib.get(
            url, headers=headers, cookies=cookies,
            follow_redirects=True, timeout=timeout, verify=False,
        )
    except Exception:
        return None


# ---------------------------------------------------------------------------
# 1. exposed_git_test
# ---------------------------------------------------------------------------

def exposed_git_test(url: str) -> dict:
    headers, cookies = _get_auth()
    url = url.rstrip("/")

    git_paths = [
        ("/.git/HEAD", "ref: refs/"),
        ("/.git/config", "[core]"),
        ("/.git/logs/HEAD", "commit"),
    ]

    findings = []

    for path, indicator in git_paths:
        target = url + path
        resp = _request_get(target, headers, cookies)
        if resp is None:
            continue

        if resp.status_code == 200 and indicator.lower() in resp.text.lower():
            findings.append({
                "type": "exposed_git",
                "severity": "CRITICAL",
                "issue": f"Git directory exposed at {path}",
                "evidence": resp.text[:500],
                "url": target,
            })

    return {"findings": findings, "finding_count": len(findings)}


# ---------------------------------------------------------------------------
# 2. exposed_env_test
# ---------------------------------------------------------------------------

def exposed_env_test(url: str) -> dict:
    headers, cookies = _get_auth()
    url = url.rstrip("/")

    env_paths = [
        ("/.env", ["DB_", "DATABASE_", "APP_KEY", "SECRET", "PASSWORD", "API_KEY", "AWS_"]),
        ("/config.yml", ["database", "secret", "password", "key"]),
        ("/config.json", ["database", "secret", "password", "key"]),
        ("/application.properties", ["spring.", "server.", "jdbc", "datasource"]),
        ("/appsettings.json", ["ConnectionString", "AppSettings", "Logging"]),
        ("/wp-config.php", ["DB_NAME", "DB_USER", "DB_PASSWORD", "AUTH_KEY"]),
        ("/.htaccess", ["RewriteRule", "AuthType", "Deny", "Allow"]),
        ("/web.config", ["configuration", "connectionStrings", "appSettings"]),
        ("/phpinfo.php", ["phpinfo", "PHP Version", "php.ini"]),
        ("/server-status", ["Apache Server Status", "Total accesses", "Uptime"]),
        ("/server-info", ["Apache Server Information", "Module"]),
        ("/.dockerenv", [""]),
        ("/docker-compose.yml", ["version:", "services:", "image:"]),
        ("/Dockerfile", ["FROM", "RUN", "CMD", "EXPOSE"]),
        ("/.github/workflows", ["on:", "jobs:", "steps:", "name:"]),
        ("/Jenkinsfile", ["pipeline", "agent", "stages", "steps"]),
        ("/.gitlab-ci.yml", ["stages:", "script:", "image:", "variables:"]),
        ("/debug", ["debug", "trace", "stack"]),
        ("/trace", ["trace", "span", "duration"]),
        ("/actuator", ["_links", "self", "href"]),
        ("/actuator/env", ["propertySources", "activeProfiles", "systemProperties"]),
        ("/actuator/health", ["status", "UP", "DOWN"]),
        ("/actuator/configprops", ["beans", "prefix", "properties"]),
    ]

    findings = []

    for path, indicators in env_paths:
        target = url + path
        resp = _request_get(target, headers, cookies)
        if resp is None:
            continue

        if resp.status_code != 200:
            continue

        body = resp.text
        # Skip generic error/404 pages that happen to return 200
        if len(body) < 5:
            continue

        # .dockerenv is special: its mere existence is significant
        if path == "/.dockerenv":
            findings.append({
                "type": "exposed_env",
                "severity": "MEDIUM",
                "issue": f"Docker environment file found at {path} (target runs in Docker)",
                "evidence": body[:300],
                "url": target,
            })
            continue

        matched_indicators = [ind for ind in indicators if ind and ind.lower() in body.lower()]
        if matched_indicators:
            severity = "CRITICAL"
            if path in ("/.htaccess", "/web.config", "/server-status", "/server-info",
                        "/debug", "/trace", "/actuator", "/actuator/health"):
                severity = "HIGH"
            elif path in ("/.dockerenv",):
                severity = "MEDIUM"

            findings.append({
                "type": "exposed_env",
                "severity": severity,
                "issue": f"Sensitive file exposed at {path}",
                "evidence": body[:500],
                "url": target,
                "matched_indicators": matched_indicators,
            })

    return {"findings": findings, "finding_count": len(findings)}


# ---------------------------------------------------------------------------
# 3. exposed_ci_test
# ---------------------------------------------------------------------------

def exposed_ci_test(url: str) -> dict:
    headers, cookies = _get_auth()
    url = url.rstrip("/")

    ci_endpoints = [
        # Jenkins
        ("/jenkins", ["Dashboard [Jenkins]", "Jenkins", "jenkins-hierarchical"]),
        ("/jenkins/login", ["Jenkins", "j_username", "Sign in"]),
        ("/ci", ["Jenkins", "Dashboard", "CI"]),
        ("/ci/login", ["Jenkins", "j_username"]),
        ("/jenkins/api/json", ['"_class"', "jobs"]),
        ("/jenkins/script", ["Script Console", "Groovy"]),
        # GitLab
        ("/-/", ["GitLab", "gitlab"]),
        ("/-/explore", ["GitLab", "Explore"]),
        ("/users/sign_in", ["GitLab", "gitlab"]),
        # Drone CI
        ("/api/user", ["login", "email", "avatar_url"]),
        # ArgoCD
        ("/argocd", ["Argo CD", "argocd"]),
        ("/argocd/login", ["Argo CD", "argocd"]),
        ("/api/v1/applications", ["items", "metadata"]),
        # TeamCity
        ("/teamcity", ["TeamCity", "teamcity"]),
        ("/teamcity/login.html", ["TeamCity", "Sign in"]),
        # Bamboo
        ("/bamboo", ["Bamboo", "Atlassian"]),
        # CircleCI (self-hosted)
        ("/circleci", ["CircleCI", "circleci"]),
        # Concourse
        ("/concourse", ["Concourse", "concourse"]),
        # GoCD
        ("/go/pipelines", ["GoCD", "pipelines"]),
        # Buildkite Agent
        ("/buildkite", ["Buildkite", "buildkite"]),
    ]

    findings = []

    for path, indicators in ci_endpoints:
        target = url + path
        resp = _request_get(target, headers, cookies)
        if resp is None:
            continue

        if resp.status_code not in (200, 403):
            continue

        body = resp.text
        matched = [ind for ind in indicators if ind.lower() in body.lower()]

        if matched:
            # 403 means it exists but is gated; 200 means potentially open
            if resp.status_code == 200:
                severity = "CRITICAL" if "script" in path.lower() or "api" in path.lower() else "HIGH"
                issue = f"CI/CD interface accessible at {path}"
            else:
                severity = "MEDIUM"
                issue = f"CI/CD interface detected (403) at {path} - may be brute-forceable"

            findings.append({
                "type": "exposed_ci",
                "severity": severity,
                "issue": issue,
                "evidence": body[:500],
                "url": target,
                "status_code": resp.status_code,
                "matched_indicators": matched,
            })

    return {"findings": findings, "finding_count": len(findings)}


# ---------------------------------------------------------------------------
# 4. source_map_test
# ---------------------------------------------------------------------------

def source_map_test(url: str) -> dict:
    headers, cookies = _get_auth()

    # Fetch the main page to discover JS files
    resp = _request_get(url, headers, cookies)
    if resp is None:
        return {"error": "Failed to fetch target page", "findings": [], "finding_count": 0}

    body = resp.text

    # Extract JS file references from <script src="..."> tags and inline references
    js_pattern = re.compile(r'(?:src|href)\s*=\s*["\']([^"\']*\.js(?:\?[^"\']*)?)["\']', re.IGNORECASE)
    js_files = list(set(js_pattern.findall(body)))

    # Also check for sourceMappingURL comments in inline scripts
    source_map_comment = re.compile(r'//[#@]\s*sourceMappingURL\s*=\s*(\S+)', re.IGNORECASE)
    inline_maps = source_map_comment.findall(body)

    findings = []

    # Check inline source map references found in the HTML
    for map_ref in inline_maps:
        map_url = urljoin(url, map_ref)
        map_resp = _request_get(map_url, headers, cookies)
        if map_resp and map_resp.status_code == 200:
            if "sources" in map_resp.text or "mappings" in map_resp.text:
                findings.append({
                    "type": "source_map_exposed",
                    "severity": "MEDIUM",
                    "issue": f"Source map accessible (inline reference): {map_ref}",
                    "evidence": map_resp.text[:500],
                    "url": map_url,
                })

    # Download each JS file, check for sourceMappingURL, and probe .map URL
    for js_ref in js_files[:30]:  # limit to avoid excessive requests
        js_url = urljoin(url, js_ref)

        js_resp = _request_get(js_url, headers, cookies)
        if js_resp is None or js_resp.status_code != 200:
            continue

        js_body = js_resp.text

        # Check for sourceMappingURL directive in the JS file
        map_refs = source_map_comment.findall(js_body)
        map_urls_to_check = []

        for ref in map_refs:
            map_urls_to_check.append(urljoin(js_url, ref))

        # Also try appending .map to the JS URL
        clean_js_url = js_url.split("?")[0]
        map_urls_to_check.append(clean_js_url + ".map")

        for map_url in set(map_urls_to_check):
            map_resp = _request_get(map_url, headers, cookies)
            if map_resp is None or map_resp.status_code != 200:
                continue

            if "sources" in map_resp.text or "mappings" in map_resp.text:
                # Try to extract source file list
                source_files = []
                try:
                    map_data = map_resp.json()
                    source_files = map_data.get("sources", [])[:20]
                except Exception:
                    pass

                findings.append({
                    "type": "source_map_exposed",
                    "severity": "MEDIUM",
                    "issue": f"Source map exposed for {js_ref}",
                    "evidence": map_resp.text[:500],
                    "url": map_url,
                    "source_files": source_files,
                })

    return {
        "findings": findings,
        "finding_count": len(findings),
        "js_files_checked": len(js_files[:30]),
    }


# ---------------------------------------------------------------------------
# 5. debug_endpoint_test
# ---------------------------------------------------------------------------

def debug_endpoint_test(url: str) -> dict:
    headers, cookies = _get_auth()
    url = url.rstrip("/")

    debug_paths = [
        # General debug/trace
        ("/debug", ["debug", "trace", "stack", "error"]),
        ("/trace", ["trace", "timestamp", "info"]),
        ("/console", ["console", "terminal", "shell", "execute"]),
        # Spring Boot Actuator
        ("/actuator", ["_links", "self", "href"]),
        ("/actuator/env", ["propertySources", "systemProperties", "activeProfiles"]),
        ("/actuator/beans", ["beans", "scope", "type"]),
        ("/actuator/mappings", ["dispatcherServlets", "handler"]),
        ("/actuator/configprops", ["beans", "prefix", "properties"]),
        ("/actuator/health", ["status", "UP", "DOWN"]),
        ("/actuator/info", ["build", "version", "artifact"]),
        ("/actuator/loggers", ["levels", "configuredLevel"]),
        ("/actuator/metrics", ["names", "jvm"]),
        ("/actuator/threaddump", ["threads", "threadName", "stackTrace"]),
        ("/actuator/heapdump", []),  # binary; just check existence
        # .NET / ASP.NET
        ("/elmah", ["Error Log", "ELMAH", "error"]),
        ("/elmah.axd", ["Error Log", "ELMAH"]),
        # Symfony / PHP
        ("/_profiler", ["Profiler", "symfony", "timeline"]),
        ("/_profiler/latest", ["Profiler", "symfony"]),
        # Django Silk
        ("/silk/", ["Silk", "Requests", "Profiling"]),
        # Django debug
        ("/__debug__", ["Django", "debug", "toolbar"]),
        # Admin panels
        ("/admin", ["admin", "login", "dashboard", "panel"]),
        ("/phpmyadmin", ["phpMyAdmin", "pma", "mysql"]),
        ("/phpmyadmin/", ["phpMyAdmin", "pma", "mysql"]),
        ("/adminer", ["Adminer", "Login", "database"]),
        ("/adminer.php", ["Adminer", "Login", "database"]),
        # GraphQL explorers
        ("/graphiql", ["GraphiQL", "graphql", "query"]),
        ("/playground", ["Playground", "graphql", "query"]),
        ("/graphql", ["query", "mutation", "__schema"]),
        # API documentation
        ("/swagger-ui", ["Swagger", "swagger-ui", "api"]),
        ("/swagger-ui/", ["Swagger", "swagger-ui", "api"]),
        ("/swagger-ui/index.html", ["Swagger", "swagger-ui", "api"]),
        ("/api-docs", ["swagger", "openapi", "paths", "info"]),
        ("/api-docs/", ["swagger", "openapi", "paths"]),
    ]

    findings = []

    for path, indicators in debug_paths:
        target = url + path
        resp = _request_get(target, headers, cookies)
        if resp is None:
            continue

        if resp.status_code != 200:
            continue

        body = resp.text

        # heapdump is binary - if we get 200 with content that's significant
        if path == "/actuator/heapdump" and len(resp.content) > 1000:
            findings.append({
                "type": "debug_endpoint",
                "severity": "CRITICAL",
                "issue": f"Heap dump accessible at {path} - may contain secrets and credentials",
                "evidence": f"Response size: {len(resp.content)} bytes",
                "url": target,
            })
            continue

        if not indicators:
            continue

        matched = [ind for ind in indicators if ind.lower() in body.lower()]
        if matched:
            # Determine severity based on the type of endpoint
            if any(kw in path for kw in ("/actuator/env", "/actuator/configprops",
                                          "/actuator/heapdump", "/actuator/threaddump",
                                          "/console", "/elmah", "/_profiler")):
                severity = "CRITICAL"
            elif any(kw in path for kw in ("/actuator", "/phpmyadmin", "/adminer",
                                            "/admin", "/__debug__", "/silk/")):
                severity = "HIGH"
            elif any(kw in path for kw in ("/graphiql", "/playground", "/swagger",
                                            "/api-docs", "/graphql")):
                severity = "MEDIUM"
            else:
                severity = "MEDIUM"

            findings.append({
                "type": "debug_endpoint",
                "severity": severity,
                "issue": f"Debug/admin endpoint exposed at {path}",
                "evidence": body[:500],
                "url": target,
                "matched_indicators": matched,
            })

    return {"findings": findings, "finding_count": len(findings)}


# ---------------------------------------------------------------------------
# 6. secrets_in_js_test
# ---------------------------------------------------------------------------

def secrets_in_js_test(url: str) -> dict:
    headers, cookies = _get_auth()

    # Fetch the main page to discover JS files
    resp = _request_get(url, headers, cookies)
    if resp is None:
        return {"error": "Failed to fetch target page", "findings": [], "finding_count": 0}

    body = resp.text

    # Extract JS file references
    js_pattern = re.compile(r'(?:src|href)\s*=\s*["\']([^"\']*\.js(?:\?[^"\']*)?)["\']', re.IGNORECASE)
    js_files = list(set(js_pattern.findall(body)))

    # Secret detection patterns
    secret_patterns = [
        ("AWS Access Key", r'AKIA[0-9A-Z]{16}'),
        ("AWS Secret Key", r'(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)\s*[=:]\s*["\']?([A-Za-z0-9/+=]{40})["\']?'),
        ("Generic API Key", r'(?:api[_-]?key|apikey)\s*[=:]\s*["\']([A-Za-z0-9_\-]{16,64})["\']'),
        ("Generic Secret", r'(?:secret|SECRET)\s*[=:]\s*["\']([A-Za-z0-9_\-]{16,64})["\']'),
        ("Generic Token", r'(?:token|TOKEN)\s*[=:]\s*["\']([A-Za-z0-9_\-\.]{16,256})["\']'),
        ("Password", r'(?:password|passwd|pwd)\s*[=:]\s*["\']([^"\']{4,64})["\']'),
        ("Authorization Header", r'["\'](?:Authorization|authorization)["\']\s*:\s*["\'](?:Bearer|Basic|Token)\s+([A-Za-z0-9_\-\.=+/]{10,})["\']'),
        ("Private Key", r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----'),
        ("Google API Key", r'AIza[0-9A-Za-z\-_]{35}'),
        ("GitHub Token", r'(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}'),
        ("Slack Token", r'xox[bpors]-[0-9]{10,}-[A-Za-z0-9]{10,}'),
        ("Slack Webhook", r'https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24}'),
        ("Stripe Key", r'(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{24,}'),
        ("Twilio Key", r'SK[0-9a-fA-F]{32}'),
        ("SendGrid Key", r'SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}'),
        ("Heroku API Key", r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'),
        ("Firebase URL", r'https://[a-z0-9-]+\.firebaseio\.com'),
        ("JWT Token", r'eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_\-=+/]{10,}'),
        ("Internal URL", r'(?:https?://)?(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)[:/][^\s"\']+'),
        ("Database Connection String", r'(?:mongodb|postgres|mysql|redis|amqp)://[^\s"\']+'),
    ]

    findings = []

    # Also scan inline scripts in the HTML
    inline_scripts = re.findall(r'<script[^>]*>(.*?)</script>', body, re.DOTALL | re.IGNORECASE)
    sources_to_scan = [("inline_script", text) for text in inline_scripts if len(text.strip()) > 10]

    # Download and scan external JS files
    for js_ref in js_files[:30]:
        js_url = urljoin(url, js_ref)
        js_resp = _request_get(js_url, headers, cookies)
        if js_resp is None or js_resp.status_code != 200:
            continue
        sources_to_scan.append((js_ref, js_resp.text))

    seen = set()

    for source_name, content in sources_to_scan:
        for secret_type, pattern in secret_patterns:
            matches = re.finditer(pattern, content, re.IGNORECASE)
            for match in matches:
                matched_text = match.group(0)
                # Deduplicate
                dedup_key = f"{secret_type}:{matched_text[:60]}"
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)

                # Get surrounding context
                start = max(0, match.start() - 40)
                end = min(len(content), match.end() + 40)
                context = content[start:end].strip()

                # Determine severity
                if secret_type in ("AWS Access Key", "AWS Secret Key", "Private Key",
                                   "GitHub Token", "Stripe Key", "Database Connection String"):
                    severity = "CRITICAL"
                elif secret_type in ("Password", "Authorization Header", "Slack Token",
                                     "SendGrid Key", "JWT Token"):
                    severity = "HIGH"
                else:
                    severity = "MEDIUM"

                findings.append({
                    "type": "hardcoded_secret",
                    "severity": severity,
                    "issue": f"{secret_type} found in {source_name}",
                    "evidence": context[:300],
                    "source": source_name,
                    "secret_type": secret_type,
                })

    return {
        "findings": findings,
        "finding_count": len(findings),
        "js_files_scanned": len(js_files[:30]),
        "inline_scripts_scanned": len(inline_scripts),
    }


# ---------------------------------------------------------------------------
# Handler map
# ---------------------------------------------------------------------------

CICD_TOOL_HANDLERS = {
    "exposed_git_test": exposed_git_test,
    "exposed_env_test": exposed_env_test,
    "exposed_ci_test": exposed_ci_test,
    "source_map_test": source_map_test,
    "debug_endpoint_test": debug_endpoint_test,
    "secrets_in_js_test": secrets_in_js_test,
}
