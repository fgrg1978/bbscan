"""SAST (Static Application Security Testing) tools — experimental.

Provides code analysis tools that let the LLM read, search, and analyze
source code for security vulnerabilities. Uses semgrep, bandit, pip-audit,
npm audit, trivy, gitleaks, and direct code reading.
"""

import json
import os
import subprocess
import shutil
import re
import glob as globmod

os.environ["PATH"] = "/opt/homebrew/bin:" + os.environ.get("PATH", "")

# Will be set by register_sast_tools()
_code_path = ""


def _set_code_path(path: str):
    global _code_path
    _code_path = os.path.abspath(path)


def _safe_path(requested: str) -> str:
    """Ensure path stays within code_path. Prevents path traversal."""
    full = os.path.abspath(os.path.join(_code_path, requested))
    if not full.startswith(_code_path):
        raise ValueError(f"Path traversal blocked: {requested}")
    return full


def _run_cmd(cmd: list[str], timeout: int = 300, cwd: str = "") -> dict:
    binary = cmd[0]
    if not shutil.which(binary):
        return {"error": f"'{binary}' not found. Install it first."}
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            cwd=cwd or _code_path or None,
        )
        return {
            "stdout": result.stdout,
            "stderr": result.stderr,
            "returncode": result.returncode,
        }
    except subprocess.TimeoutExpired:
        return {"error": f"Command timed out after {timeout}s"}


# ---------------------------------------------------------------------------
# Tool definitions
# ---------------------------------------------------------------------------

SAST_TOOL_DEFINITIONS = [
    {
        "name": "sast_list_files",
        "description": (
            "List files and directories in the codebase. Use to understand project structure "
            "before analyzing code. Supports glob patterns."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative path within codebase (default: root)",
                    "default": ".",
                },
                "pattern": {
                    "type": "string",
                    "description": "Glob pattern (e.g. '**/*.py', '*.js'). If empty, lists directory.",
                    "default": "",
                },
                "max_results": {
                    "type": "integer",
                    "description": "Max files to return (default: 100)",
                    "default": 100,
                },
            },
        },
    },
    {
        "name": "sast_read_file",
        "description": (
            "Read the contents of a source code file. Use this to examine specific files "
            "for security vulnerabilities. Returns file content with line numbers."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative path to the file within the codebase",
                },
                "start_line": {
                    "type": "integer",
                    "description": "Start line (1-based, default: 1)",
                    "default": 1,
                },
                "end_line": {
                    "type": "integer",
                    "description": "End line (default: 500, max: 1000)",
                    "default": 500,
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "sast_search_code",
        "description": (
            "Search source code for patterns using regex. Useful for finding dangerous functions, "
            "hardcoded secrets, SQL queries, eval/exec calls, and security-sensitive patterns."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "pattern": {
                    "type": "string",
                    "description": "Regex pattern to search for (e.g. 'eval\\(', 'password\\s*=', 'SELECT.*FROM')",
                },
                "file_pattern": {
                    "type": "string",
                    "description": "Glob to filter files (e.g. '**/*.py', '**/*.js')",
                    "default": "**/*",
                },
                "max_results": {
                    "type": "integer",
                    "description": "Max matches to return (default: 50)",
                    "default": 50,
                },
            },
            "required": ["pattern"],
        },
    },
    {
        "name": "semgrep_scan",
        "description": (
            "Run Semgrep static analysis with security-focused rulesets. Detects injection, "
            "XSS, insecure deserialization, hardcoded secrets, and many OWASP Top 10 issues. "
            "Supports Python, JavaScript, TypeScript, Java, Go, Ruby, PHP, C#, and more."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "ruleset": {
                    "type": "string",
                    "description": "Semgrep ruleset: 'auto' (recommended), 'p/security-audit', 'p/owasp-top-ten', 'p/jwt', 'p/sql-injection', 'p/xss', 'p/secrets', 'p/ci', or custom rule path",
                    "default": "auto",
                },
                "path": {
                    "type": "string",
                    "description": "Relative path to scan (default: entire codebase)",
                    "default": ".",
                },
                "severity": {
                    "type": "string",
                    "description": "Min severity filter: INFO, WARNING, ERROR",
                    "default": "WARNING",
                },
                "lang": {
                    "type": "string",
                    "description": "Limit to specific language (e.g. 'python', 'javascript'). Empty = all.",
                    "default": "",
                },
            },
        },
    },
    {
        "name": "bandit_scan",
        "description": (
            "Run Bandit security linter for Python code. Detects SQL injection, command injection, "
            "hardcoded passwords, insecure hashing, pickle usage, exec/eval, and more. "
            "Python-specific — use semgrep_scan for other languages."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative path to scan (default: entire codebase)",
                    "default": ".",
                },
                "severity": {
                    "type": "string",
                    "description": "Min severity: low, medium, high",
                    "default": "low",
                },
                "confidence": {
                    "type": "string",
                    "description": "Min confidence: low, medium, high",
                    "default": "medium",
                },
            },
        },
    },
    {
        "name": "dependency_audit",
        "description": (
            "Audit project dependencies for known vulnerabilities. Auto-detects package manager: "
            "pip (requirements.txt/pyproject.toml), npm (package.json), yarn, go.mod, Cargo.toml, "
            "Gemfile, composer.json. Uses pip-audit, npm audit, or trivy."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative path to project root (default: codebase root)",
                    "default": ".",
                },
                "manager": {
                    "type": "string",
                    "description": "Force package manager: pip, npm, yarn, go, cargo, trivy. Empty = auto-detect.",
                    "default": "",
                },
            },
        },
    },
    {
        "name": "secret_scan",
        "description": (
            "Scan codebase for hardcoded secrets, API keys, tokens, passwords, and credentials. "
            "Uses gitleaks if available, falls back to built-in regex patterns. "
            "Checks: AWS keys, private keys, JWTs, database URLs, API tokens, passwords."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative path to scan (default: entire codebase)",
                    "default": ".",
                },
            },
        },
    },
    {
        "name": "dockerfile_scan",
        "description": (
            "Analyze Dockerfiles for security issues: running as root, latest tags, "
            "exposed secrets in build args, unnecessary privileges, missing health checks, "
            "insecure base images."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative path to Dockerfile (default: auto-detect)",
                    "default": "",
                },
            },
        },
    },
    {
        "name": "iac_scan",
        "description": (
            "Scan Infrastructure as Code files for security misconfigurations. "
            "Supports Terraform, CloudFormation, Kubernetes YAML, Helm charts, Docker Compose. "
            "Uses trivy or checkov if available, falls back to pattern matching."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative path to IaC files (default: entire codebase)",
                    "default": ".",
                },
                "framework": {
                    "type": "string",
                    "description": "Force framework: terraform, cloudformation, kubernetes, helm, docker-compose. Empty = auto.",
                    "default": "",
                },
            },
        },
    },
    {
        "name": "git_history_audit",
        "description": (
            "Audit git history for security issues: secrets in past commits, "
            "sensitive files ever committed, force pushes, unsigned commits. "
            "Checks if secrets were committed and later removed (still in history)."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "max_commits": {
                    "type": "integer",
                    "description": "Max commits to analyze (default: 100)",
                    "default": 100,
                },
                "search_patterns": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Extra patterns to search in diffs (e.g. ['password', 'secret'])",
                    "default": [],
                },
            },
        },
    },
]


# ---------------------------------------------------------------------------
# Tool handlers
# ---------------------------------------------------------------------------

def sast_list_files(path: str = ".", pattern: str = "", max_results: int = 100) -> dict:
    try:
        target = _safe_path(path)
    except ValueError as e:
        return {"error": str(e)}

    if pattern:
        matches = []
        for f in globmod.glob(os.path.join(target, pattern), recursive=True):
            if os.path.isfile(f):
                rel = os.path.relpath(f, _code_path)
                # Skip hidden dirs, node_modules, .git, __pycache__, venv
                parts = rel.split(os.sep)
                if any(p.startswith('.') or p in ('node_modules', '__pycache__', '.venv', 'venv', '.git') for p in parts):
                    continue
                matches.append(rel)
                if len(matches) >= max_results:
                    break
        return {"files": sorted(matches), "count": len(matches), "code_path": _code_path}

    entries = []
    try:
        for entry in sorted(os.listdir(target)):
            if entry.startswith('.') or entry in ('node_modules', '__pycache__', '.venv', 'venv'):
                continue
            full = os.path.join(target, entry)
            rel = os.path.relpath(full, _code_path)
            if os.path.isdir(full):
                entries.append({"name": rel + "/", "type": "dir"})
            else:
                size = os.path.getsize(full)
                entries.append({"name": rel, "type": "file", "size": size})
            if len(entries) >= max_results:
                break
    except PermissionError:
        return {"error": f"Permission denied: {path}"}

    return {"entries": entries, "count": len(entries), "code_path": _code_path}


def sast_read_file(path: str, start_line: int = 1, end_line: int = 500) -> dict:
    try:
        target = _safe_path(path)
    except ValueError as e:
        return {"error": str(e)}

    if not os.path.isfile(target):
        return {"error": f"File not found: {path}"}

    # Don't read binary files
    try:
        with open(target, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except Exception as e:
        return {"error": f"Cannot read file: {e}"}

    total = len(lines)
    start = max(1, start_line) - 1
    end = min(total, min(end_line, start + 1000))

    numbered = []
    for i, line in enumerate(lines[start:end], start=start + 1):
        numbered.append(f"{i:4d} | {line.rstrip()}")

    return {
        "path": path,
        "total_lines": total,
        "showing": f"{start + 1}-{end}",
        "content": "\n".join(numbered),
    }


def sast_search_code(pattern: str, file_pattern: str = "**/*", max_results: int = 50) -> dict:
    try:
        regex = re.compile(pattern, re.IGNORECASE)
    except re.error as e:
        return {"error": f"Invalid regex: {e}"}

    skip_dirs = {'.git', 'node_modules', '__pycache__', '.venv', 'venv', '.tox', '.mypy_cache', 'dist', 'build'}
    skip_exts = {'.pyc', '.pyo', '.so', '.dylib', '.dll', '.exe', '.bin', '.jpg', '.png', '.gif', '.ico', '.woff', '.woff2', '.ttf', '.eot', '.map'}

    matches = []
    for filepath in globmod.glob(os.path.join(_code_path, file_pattern), recursive=True):
        if not os.path.isfile(filepath):
            continue

        rel = os.path.relpath(filepath, _code_path)
        parts = rel.split(os.sep)
        if any(p in skip_dirs for p in parts):
            continue
        if os.path.splitext(filepath)[1].lower() in skip_exts:
            continue

        try:
            with open(filepath, "r", encoding="utf-8", errors="replace") as f:
                for lineno, line in enumerate(f, 1):
                    if regex.search(line):
                        matches.append({
                            "file": rel,
                            "line": lineno,
                            "content": line.rstrip()[:200],
                        })
                        if len(matches) >= max_results:
                            return {"matches": matches, "count": len(matches), "truncated": True}
        except (PermissionError, IsADirectoryError):
            continue

    return {"matches": matches, "count": len(matches), "truncated": False}


def semgrep_scan(ruleset: str = "auto", path: str = ".", severity: str = "WARNING", lang: str = "") -> dict:
    target = _safe_path(path)
    cmd = ["semgrep", "--json", "--no-git-ignore"]

    if ruleset == "auto":
        cmd.extend(["--config", "auto"])
    elif ruleset.startswith("p/"):
        cmd.extend(["--config", ruleset])
    else:
        cmd.extend(["--config", ruleset])

    cmd.extend(["--severity", severity])

    if lang:
        cmd.extend(["--lang", lang])

    cmd.append(target)

    result = _run_cmd(cmd, timeout=600)
    if "error" in result:
        return result

    try:
        output = json.loads(result["stdout"])
    except json.JSONDecodeError:
        return {"error": "Failed to parse semgrep output", "raw": result["stdout"][:5000]}

    findings = []
    for r in output.get("results", []):
        findings.append({
            "rule_id": r.get("check_id", ""),
            "severity": r.get("extra", {}).get("severity", "WARNING"),
            "message": r.get("extra", {}).get("message", ""),
            "file": os.path.relpath(r.get("path", ""), _code_path),
            "line_start": r.get("start", {}).get("line"),
            "line_end": r.get("end", {}).get("line"),
            "code": r.get("extra", {}).get("lines", "")[:300],
            "cwe": r.get("extra", {}).get("metadata", {}).get("cwe", []),
            "owasp": r.get("extra", {}).get("metadata", {}).get("owasp", []),
            "fix": r.get("extra", {}).get("fix", ""),
        })

    errors = output.get("errors", [])

    return {
        "findings": findings,
        "finding_count": len(findings),
        "errors": [{"message": e.get("message", ""), "type": e.get("type", "")} for e in errors[:10]],
        "tool": "semgrep",
    }


def bandit_scan(path: str = ".", severity: str = "low", confidence: str = "medium") -> dict:
    target = _safe_path(path)

    sev_map = {"low": "l", "medium": "m", "high": "h"}
    s = sev_map.get(severity.lower(), "l")
    c = sev_map.get(confidence.lower(), "m")

    cmd = ["bandit", "-r", target, "-f", "json", "-ll" if s != "l" else "-l",
           "-i" if c == "l" else ("-ii" if c == "m" else "-iii")]

    # Simpler: just use -s and -c flags
    cmd = ["bandit", "-r", target, "-f", "json", f"-{s}", f"-{c}"]

    # bandit uses different flags. Let's use the straightforward approach
    cmd = ["bandit", "-r", target, "-f", "json"]
    if severity.lower() == "medium":
        cmd.append("-ll")
    elif severity.lower() == "high":
        cmd.append("-lll")

    result = _run_cmd(cmd, timeout=300)
    if "error" in result:
        return result

    try:
        output = json.loads(result["stdout"])
    except json.JSONDecodeError:
        # bandit returns non-zero if findings exist
        if result["returncode"] == 1:
            try:
                output = json.loads(result["stdout"])
            except:
                return {"error": "Failed to parse bandit output", "raw": result["stdout"][:3000]}
        else:
            return {"error": "Failed to parse bandit output", "stderr": result["stderr"][:3000]}

    findings = []
    for r in output.get("results", []):
        findings.append({
            "test_id": r.get("test_id", ""),
            "test_name": r.get("test_name", ""),
            "severity": r.get("issue_severity", ""),
            "confidence": r.get("issue_confidence", ""),
            "message": r.get("issue_text", ""),
            "file": os.path.relpath(r.get("filename", ""), _code_path),
            "line": r.get("line_number"),
            "code": r.get("code", "")[:300],
            "cwe": r.get("issue_cwe", {}).get("id", ""),
            "more_info": r.get("more_info", ""),
        })

    metrics = output.get("metrics", {})
    totals = metrics.get("_totals", {})

    return {
        "findings": findings,
        "finding_count": len(findings),
        "severity_counts": {
            "high": totals.get("SEVERITY.HIGH", 0),
            "medium": totals.get("SEVERITY.MEDIUM", 0),
            "low": totals.get("SEVERITY.LOW", 0),
        },
        "files_scanned": totals.get("loc", 0),
        "tool": "bandit",
    }


def dependency_audit(path: str = ".", manager: str = "") -> dict:
    target = _safe_path(path)

    # Auto-detect package manager
    if not manager:
        if os.path.exists(os.path.join(target, "requirements.txt")) or os.path.exists(os.path.join(target, "pyproject.toml")):
            manager = "pip"
        elif os.path.exists(os.path.join(target, "package-lock.json")) or os.path.exists(os.path.join(target, "package.json")):
            manager = "npm"
        elif os.path.exists(os.path.join(target, "yarn.lock")):
            manager = "yarn"
        elif os.path.exists(os.path.join(target, "go.mod")):
            manager = "go"
        elif os.path.exists(os.path.join(target, "Cargo.toml")):
            manager = "cargo"
        elif os.path.exists(os.path.join(target, "Gemfile.lock")):
            manager = "trivy"
        else:
            manager = "trivy"  # fallback to trivy for general scanning

    results = {"manager": manager, "vulnerabilities": [], "tool": "dependency_audit"}

    if manager == "pip":
        # Try pip-audit first
        if shutil.which("pip-audit"):
            req_file = os.path.join(target, "requirements.txt")
            if os.path.exists(req_file):
                cmd = ["pip-audit", "-r", req_file, "-f", "json", "--progress-spinner=off"]
            else:
                cmd = ["pip-audit", "-f", "json", "--progress-spinner=off"]
            result = _run_cmd(cmd, timeout=120, cwd=target)
            if "error" not in result:
                try:
                    data = json.loads(result["stdout"])
                    for dep in data.get("dependencies", []):
                        for vuln in dep.get("vulns", []):
                            results["vulnerabilities"].append({
                                "package": dep.get("name", ""),
                                "installed_version": dep.get("version", ""),
                                "vulnerability_id": vuln.get("id", ""),
                                "fix_versions": vuln.get("fix_versions", []),
                                "description": vuln.get("description", "")[:200],
                            })
                except json.JSONDecodeError:
                    results["error"] = "Failed to parse pip-audit output"
        else:
            results["error"] = "pip-audit not installed. Install: pip install pip-audit"

    elif manager == "npm":
        cmd = ["npm", "audit", "--json"]
        result = _run_cmd(cmd, timeout=120, cwd=target)
        if "error" not in result:
            try:
                data = json.loads(result["stdout"])
                for name, advisory in data.get("vulnerabilities", {}).items():
                    results["vulnerabilities"].append({
                        "package": name,
                        "severity": advisory.get("severity", ""),
                        "via": [v if isinstance(v, str) else v.get("title", "") for v in advisory.get("via", [])],
                        "fix_available": advisory.get("fixAvailable", False),
                        "range": advisory.get("range", ""),
                    })
            except json.JSONDecodeError:
                results["error"] = "Failed to parse npm audit output"

    elif manager in ("trivy", "go", "cargo", "yarn"):
        if shutil.which("trivy"):
            cmd = ["trivy", "fs", "--format", "json", "--scanners", "vuln", target]
            result = _run_cmd(cmd, timeout=300)
            if "error" not in result:
                try:
                    data = json.loads(result["stdout"])
                    for res in data.get("Results", []):
                        for vuln in res.get("Vulnerabilities", []):
                            results["vulnerabilities"].append({
                                "package": vuln.get("PkgName", ""),
                                "installed_version": vuln.get("InstalledVersion", ""),
                                "fixed_version": vuln.get("FixedVersion", ""),
                                "vulnerability_id": vuln.get("VulnerabilityID", ""),
                                "severity": vuln.get("Severity", ""),
                                "title": vuln.get("Title", "")[:200],
                            })
                except json.JSONDecodeError:
                    results["error"] = "Failed to parse trivy output"
        else:
            results["error"] = f"trivy not installed for {manager} scanning. Install: brew install trivy"

    results["vuln_count"] = len(results["vulnerabilities"])
    return results


def secret_scan(path: str = ".") -> dict:
    target = _safe_path(path)

    # Try gitleaks first
    if shutil.which("gitleaks"):
        cmd = ["gitleaks", "detect", "--source", target, "--report-format", "json",
               "--report-path", "/dev/stdout", "--no-git"]
        result = _run_cmd(cmd, timeout=300)

        if result.get("returncode") is not None:
            try:
                leaks = json.loads(result["stdout"]) if result["stdout"].strip() else []
                findings = []
                for leak in (leaks or []):
                    findings.append({
                        "rule": leak.get("RuleID", ""),
                        "description": leak.get("Description", ""),
                        "file": os.path.relpath(leak.get("File", ""), _code_path) if leak.get("File") else "",
                        "line": leak.get("StartLine"),
                        "match": leak.get("Match", "")[:100] + "..." if len(leak.get("Match", "")) > 100 else leak.get("Match", ""),
                        "entropy": leak.get("Entropy"),
                    })
                return {"findings": findings, "count": len(findings), "tool": "gitleaks"}
            except json.JSONDecodeError:
                pass  # Fall through to builtin

    # Builtin secret scanning
    secret_patterns = [
        (r"(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}", "AWS Access Key"),
        (r"(?i)aws[_\-]?secret[_\-]?access[_\-]?key\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})", "AWS Secret Key"),
        (r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----", "Private Key"),
        (r"-----BEGIN OPENSSH PRIVATE KEY-----", "SSH Private Key"),
        (r"(?i)(?:password|passwd|pwd)\s*[=:]\s*['\"][^'\"]{4,}['\"]", "Hardcoded Password"),
        (r"(?i)(?:api[_\-]?key|apikey|api[_\-]?secret)\s*[=:]\s*['\"][^'\"]{8,}['\"]", "API Key"),
        (r"ghp_[0-9a-zA-Z]{36}", "GitHub Personal Access Token"),
        (r"gho_[0-9a-zA-Z]{36}", "GitHub OAuth Token"),
        (r"github_pat_[0-9a-zA-Z_]{80,}", "GitHub Fine-grained PAT"),
        (r"sk-[0-9a-zA-Z]{48}", "OpenAI API Key"),
        (r"sk-ant-[0-9a-zA-Z\-]{80,}", "Anthropic API Key"),
        (r"(?i)slack[_\-]?(?:token|webhook|api)\s*[=:]\s*['\"]?xox[bparos]-[0-9a-zA-Z\-]+", "Slack Token"),
        (r"SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}", "SendGrid API Key"),
        (r"(?i)stripe[_\-]?(?:secret|publishable)?[_\-]?key\s*[=:]\s*['\"]?[sr]k_(?:live|test)_[0-9a-zA-Z]+", "Stripe Key"),
        (r"(?:mongodb(?:\+srv)?://)[^\s'\"]+:[^\s'\"]+@[^\s'\"]+", "MongoDB Connection String"),
        (r"(?:postgres(?:ql)?://)[^\s'\"]+:[^\s'\"]+@[^\s'\"]+", "PostgreSQL Connection String"),
        (r"(?:mysql://)[^\s'\"]+:[^\s'\"]+@[^\s'\"]+", "MySQL Connection String"),
        (r"(?:redis://)[^\s'\"]+:[^\s'\"]+@[^\s'\"]+", "Redis Connection String"),
        (r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+", "JWT Token"),
        (r"(?i)(?:heroku[_\-]?api[_\-]?key|HEROKU_API_KEY)\s*[=:]\s*['\"]?[0-9a-f-]{36}", "Heroku API Key"),
        (r"(?i)twilio[_\-]?(?:auth[_\-]?token|api[_\-]?key)\s*[=:]\s*['\"]?[0-9a-f]{32}", "Twilio Token"),
    ]

    skip_dirs = {'.git', 'node_modules', '__pycache__', '.venv', 'venv', '.tox', 'dist', 'build'}
    skip_exts = {'.pyc', '.pyo', '.so', '.dylib', '.dll', '.exe', '.bin', '.jpg', '.png', '.gif',
                 '.ico', '.woff', '.woff2', '.ttf', '.eot', '.map', '.lock'}

    findings = []
    compiled = [(re.compile(p), desc) for p, desc in secret_patterns]

    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for fname in files:
            if os.path.splitext(fname)[1].lower() in skip_exts:
                continue
            fpath = os.path.join(root, fname)
            try:
                with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                    for lineno, line in enumerate(f, 1):
                        for pattern, desc in compiled:
                            if pattern.search(line):
                                # Skip test files and examples
                                rel = os.path.relpath(fpath, _code_path)
                                match = pattern.search(line).group(0)
                                # Redact the middle of the secret
                                if len(match) > 12:
                                    redacted = match[:6] + "..." + match[-4:]
                                else:
                                    redacted = match[:4] + "..."
                                findings.append({
                                    "rule": desc,
                                    "file": rel,
                                    "line": lineno,
                                    "match": redacted,
                                })
                                break  # one finding per line
            except (PermissionError, IsADirectoryError, OSError):
                continue

    return {"findings": findings, "count": len(findings), "tool": "builtin-secret-scan"}


def dockerfile_scan(path: str = "") -> dict:
    # Find Dockerfiles
    if path:
        dockerfiles = [_safe_path(path)]
    else:
        dockerfiles = []
        for root, dirs, files in os.walk(_code_path):
            dirs[:] = [d for d in dirs if d not in {'.git', 'node_modules', '.venv', 'venv'}]
            for f in files:
                if f == "Dockerfile" or f.endswith(".dockerfile") or f == "Dockerfile.dev" or f == "Dockerfile.prod":
                    dockerfiles.append(os.path.join(root, f))

    if not dockerfiles:
        return {"findings": [], "message": "No Dockerfiles found"}

    findings = []
    checks = [
        (r"^\s*FROM\s+\S+:latest", "Using :latest tag — pin to specific version for reproducibility"),
        (r"^\s*FROM\s+\S+\s*$", "No tag specified (defaults to :latest) — pin to specific version"),
        (r"^\s*RUN\s+.*curl\s+.*\|\s*(?:bash|sh)", "Piping curl to shell — verify URL integrity, use checksums"),
        (r"^\s*RUN\s+.*wget\s+.*\|\s*(?:bash|sh)", "Piping wget to shell — verify URL integrity, use checksums"),
        (r"^\s*ARG\s+.*(?:PASSWORD|SECRET|KEY|TOKEN)\s*=", "Secret in build ARG — visible in image layers, use secrets mount"),
        (r"^\s*ENV\s+.*(?:PASSWORD|SECRET|KEY|TOKEN)\s*=", "Secret in ENV — visible in image, use runtime env or secrets"),
        (r"^\s*EXPOSE\s+22\b", "SSH port exposed — avoid SSH in containers, use exec instead"),
        (r"^\s*RUN\s+.*chmod\s+777", "chmod 777 — overly permissive, use specific permissions"),
        (r"^\s*RUN\s+.*apt-get\s+install(?!.*--no-install-recommends)", "apt-get without --no-install-recommends — bloats image"),
        (r"^\s*ADD\s+https?://", "ADD with remote URL — use COPY + RUN curl for better caching and verification"),
        (r"^\s*RUN\s+.*pip\s+install(?!.*--no-cache-dir)", "pip install without --no-cache-dir — bloats image"),
    ]

    for df in dockerfiles:
        rel = os.path.relpath(df, _code_path)
        try:
            with open(df, "r") as f:
                lines = f.readlines()
        except Exception:
            continue

        has_user = False
        has_healthcheck = False
        for lineno, line in enumerate(lines, 1):
            if re.match(r"^\s*USER\s+", line):
                has_user = True
            if re.match(r"^\s*HEALTHCHECK\s+", line):
                has_healthcheck = True
            for pattern, msg in checks:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append({
                        "file": rel,
                        "line": lineno,
                        "issue": msg,
                        "severity": "HIGH" if "SECRET" in msg.upper() or "PASSWORD" in msg.upper() else "MEDIUM",
                        "code": line.rstrip()[:200],
                    })

        if not has_user:
            findings.append({
                "file": rel, "line": 0,
                "issue": "No USER instruction — container runs as root by default",
                "severity": "HIGH",
            })
        if not has_healthcheck:
            findings.append({
                "file": rel, "line": 0,
                "issue": "No HEALTHCHECK instruction — orchestrator can't detect unhealthy containers",
                "severity": "LOW",
            })

    return {"findings": findings, "count": len(findings), "tool": "dockerfile-scan"}


def iac_scan(path: str = ".", framework: str = "") -> dict:
    target = _safe_path(path)

    # Try trivy for IaC scanning
    if shutil.which("trivy"):
        cmd = ["trivy", "config", "--format", "json", target]
        result = _run_cmd(cmd, timeout=300)
        if "error" not in result and result.get("stdout", "").strip():
            try:
                data = json.loads(result["stdout"])
                findings = []
                for res in data.get("Results", []):
                    for misconf in res.get("Misconfigurations", []):
                        findings.append({
                            "rule_id": misconf.get("ID", ""),
                            "title": misconf.get("Title", ""),
                            "severity": misconf.get("Severity", ""),
                            "message": misconf.get("Message", "")[:200],
                            "file": os.path.relpath(res.get("Target", ""), _code_path),
                            "resolution": misconf.get("Resolution", "")[:200],
                            "references": misconf.get("References", [])[:3],
                        })
                return {"findings": findings, "count": len(findings), "tool": "trivy-config"}
            except json.JSONDecodeError:
                pass

    # Try checkov
    if shutil.which("checkov"):
        cmd = ["checkov", "-d", target, "-o", "json", "--compact"]
        if framework:
            cmd.extend(["--framework", framework])
        result = _run_cmd(cmd, timeout=300)
        if "error" not in result:
            try:
                data = json.loads(result["stdout"])
                findings = []
                for check_type in (data if isinstance(data, list) else [data]):
                    for failed in check_type.get("results", {}).get("failed_checks", []):
                        findings.append({
                            "rule_id": failed.get("check_id", ""),
                            "title": failed.get("check_name", ""),
                            "severity": failed.get("severity", "MEDIUM"),
                            "file": os.path.relpath(failed.get("file_path", ""), _code_path),
                            "resource": failed.get("resource", ""),
                            "guideline": failed.get("guideline", "")[:200],
                        })
                return {"findings": findings, "count": len(findings), "tool": "checkov"}
            except json.JSONDecodeError:
                pass

    # Fallback: basic pattern matching for common IaC issues
    findings = []
    iac_patterns = {
        "*.tf": [
            (r'"0\.0\.0\.0/0"', "Overly permissive CIDR block (0.0.0.0/0)", "HIGH"),
            (r'ingress\s*\{[^}]*from_port\s*=\s*0[^}]*to_port\s*=\s*65535', "All ports open in security group", "CRITICAL"),
            (r'encrypted\s*=\s*false', "Encryption disabled", "HIGH"),
            (r'publicly_accessible\s*=\s*true', "Resource publicly accessible", "HIGH"),
            (r'logging\s*\{[^}]*enabled\s*=\s*false', "Logging disabled", "MEDIUM"),
        ],
        "*.yaml": [
            (r'privileged:\s*true', "Container running as privileged", "CRITICAL"),
            (r'readOnlyRootFilesystem:\s*false', "Container root filesystem is writable", "MEDIUM"),
            (r'runAsUser:\s*0\b', "Container running as root user", "HIGH"),
            (r'hostNetwork:\s*true', "Pod using host network", "HIGH"),
            (r'hostPID:\s*true', "Pod sharing host PID namespace", "HIGH"),
            (r'allowPrivilegeEscalation:\s*true', "Privilege escalation allowed", "HIGH"),
        ],
    }

    for ext_pattern, checks in iac_patterns.items():
        for fpath in globmod.glob(os.path.join(target, "**", ext_pattern), recursive=True):
            rel = os.path.relpath(fpath, _code_path)
            try:
                with open(fpath, "r") as f:
                    content = f.read()
                    for pattern, msg, severity in checks:
                        for match in re.finditer(pattern, content, re.MULTILINE | re.DOTALL):
                            # Find line number
                            line = content[:match.start()].count('\n') + 1
                            findings.append({
                                "file": rel,
                                "line": line,
                                "issue": msg,
                                "severity": severity,
                            })
            except (PermissionError, OSError):
                continue

    return {"findings": findings, "count": len(findings), "tool": "builtin-iac-scan"}


def git_history_audit(max_commits: int = 100, search_patterns: list = None) -> dict:
    if not os.path.isdir(os.path.join(_code_path, ".git")):
        return {"error": "Not a git repository"}

    search_patterns = search_patterns or []
    findings = []

    # Check for secrets in git history
    if shutil.which("gitleaks"):
        cmd = ["gitleaks", "detect", "--source", _code_path, "--report-format", "json",
               "--report-path", "/dev/stdout", "--log-opts", f"-n {max_commits}"]
        result = _run_cmd(cmd, timeout=300)
        if result.get("stdout", "").strip():
            try:
                leaks = json.loads(result["stdout"])
                for leak in (leaks or []):
                    findings.append({
                        "type": "secret_in_history",
                        "rule": leak.get("RuleID", ""),
                        "description": leak.get("Description", ""),
                        "file": leak.get("File", ""),
                        "commit": leak.get("Commit", "")[:12],
                        "author": leak.get("Author", ""),
                        "date": leak.get("Date", ""),
                        "match": leak.get("Match", "")[:50] + "...",
                    })
            except json.JSONDecodeError:
                pass

    # Check for sensitive files ever committed
    sensitive_files = [".env", ".env.local", ".env.production", "id_rsa", "id_ed25519",
                       "credentials.json", "service-account.json", "secrets.yaml",
                       "secrets.yml", ".htpasswd", "shadow", "wp-config.php"]

    for sf in sensitive_files:
        cmd = ["git", "-C", _code_path, "log", "--all", "--diff-filter=A", f"--max-count={max_commits}",
               "--format=%H %ae %ai", "--", f"**/{sf}", sf]
        result = _run_cmd(cmd, timeout=30)
        if result.get("stdout", "").strip():
            for line in result["stdout"].strip().split("\n"):
                parts = line.split(None, 2)
                if len(parts) >= 1:
                    findings.append({
                        "type": "sensitive_file_committed",
                        "file": sf,
                        "commit": parts[0][:12],
                        "author": parts[1] if len(parts) > 1 else "",
                        "date": parts[2] if len(parts) > 2 else "",
                        "severity": "HIGH",
                    })

    # Custom pattern search in diffs
    for pattern in search_patterns:
        cmd = ["git", "-C", _code_path, "log", f"--max-count={max_commits}",
               "-p", f"-G{pattern}", "--format=%H %ae %ai"]
        result = _run_cmd(cmd, timeout=60)
        if result.get("stdout", "").strip():
            # Just report that matches were found
            commit_count = len([l for l in result["stdout"].split("\n") if l.startswith("commit ") or len(l.split()) == 3])
            findings.append({
                "type": "pattern_in_history",
                "pattern": pattern,
                "commits_with_matches": min(commit_count, max_commits),
            })

    # Check .gitignore for common security omissions
    gitignore_path = os.path.join(_code_path, ".gitignore")
    missing_ignores = []
    if os.path.exists(gitignore_path):
        with open(gitignore_path, "r") as f:
            gitignore = f.read()
        should_ignore = [".env", "*.pem", "*.key", "credentials*", "secrets*",
                         "*.p12", "*.pfx", "*.jks", "id_rsa*", "id_ed25519*"]
        for pattern in should_ignore:
            if pattern not in gitignore:
                missing_ignores.append(pattern)

    if missing_ignores:
        findings.append({
            "type": "gitignore_missing_patterns",
            "missing": missing_ignores,
            "severity": "MEDIUM",
            "message": "These patterns should be in .gitignore to prevent accidental commits",
        })

    return {"findings": findings, "count": len(findings), "tool": "git-history-audit"}


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

SAST_TOOL_HANDLERS = {
    "sast_list_files": sast_list_files,
    "sast_read_file": sast_read_file,
    "sast_search_code": sast_search_code,
    "semgrep_scan": semgrep_scan,
    "bandit_scan": bandit_scan,
    "dependency_audit": dependency_audit,
    "secret_scan": secret_scan,
    "dockerfile_scan": dockerfile_scan,
    "iac_scan": iac_scan,
    "git_history_audit": git_history_audit,
}
