"""Cloud infrastructure misconfiguration testing tools: S3, Azure Blob, GCP Storage, metadata, DNS."""

import hashlib
import socket
import struct
import time

import httpx


CLOUD_TOOL_DEFINITIONS = [
    {
        "name": "s3_bucket_test",
        "description": (
            "Test for public or misconfigured AWS S3 buckets. "
            "Given a domain or bucket name, checks common bucket naming patterns "
            "(domain-assets, domain-backup, domain-dev, domain-staging, etc.) "
            "for public listing, read, and write access. "
            "Finds exposed sensitive data, backups, and writable buckets."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "description": "Target domain or base bucket name (e.g. example.com or example)",
                },
                "wordlist": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional extra bucket name suffixes to try beyond the defaults",
                },
            },
            "required": ["domain"],
        },
    },
    {
        "name": "azure_blob_test",
        "description": (
            "Test for public Azure Blob Storage containers. "
            "Checks common container names under domain.blob.core.windows.net. "
            "Finds exposed storage accounts with public anonymous access."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "description": "Target domain or storage account name (e.g. example.com or example)",
                },
            },
            "required": ["domain"],
        },
    },
    {
        "name": "gcp_storage_test",
        "description": (
            "Test for public GCP Storage buckets. "
            "Checks storage.googleapis.com/BUCKET for public access. "
            "Finds exposed Google Cloud Storage buckets."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "description": "Target domain or bucket base name (e.g. example.com or example)",
                },
            },
            "required": ["domain"],
        },
    },
    {
        "name": "cloud_metadata_test",
        "description": (
            "Test if cloud metadata endpoints are accessible. "
            "Useful after finding SSRF to confirm cloud instance metadata exposure. "
            "Tests AWS (169.254.169.254), GCP (metadata.google.internal), "
            "and Azure (169.254.169.254/metadata) metadata services."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "target_url": {
                    "type": "string",
                    "description": "The URL to test through (e.g. an SSRF-vulnerable endpoint)",
                },
            },
            "required": ["target_url"],
        },
    },
    {
        "name": "dns_zone_transfer",
        "description": (
            "Attempt DNS zone transfer (AXFR) on target domain. "
            "If successful, exposes all DNS records including internal hosts, "
            "mail servers, and subdomains. A classic DNS misconfiguration."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "description": "Target domain to attempt zone transfer on (e.g. example.com)",
                },
            },
            "required": ["domain"],
        },
    },
    {
        "name": "cloud_storage_enum",
        "description": (
            "Enumerate cloud storage across all providers (AWS S3, Azure Blob, GCP Storage) "
            "for a given domain. Combines checks across all three cloud platforms "
            "using common naming patterns. One-stop cloud storage reconnaissance."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "description": "Target domain to enumerate cloud storage for (e.g. example.com)",
                },
            },
            "required": ["domain"],
        },
    },
]


def _domain_to_base(domain: str) -> str:
    """Extract base name from domain (e.g. 'example.com' -> 'example')."""
    base = domain.lower().strip().rstrip(".")
    # Remove common TLDs
    for suffix in [".com", ".org", ".net", ".io", ".co", ".dev", ".app"]:
        if base.endswith(suffix):
            base = base[: -len(suffix)]
            break
    # Remove remaining dots
    base = base.replace(".", "-")
    return base


def _default_bucket_suffixes() -> list:
    """Common bucket naming suffixes to try."""
    return [
        "", "-assets", "-backup", "-backups", "-dev", "-development",
        "-staging", "-stage", "-prod", "-production", "-test", "-testing",
        "-data", "-db", "-database", "-logs", "-log", "-media", "-static",
        "-public", "-private", "-internal", "-uploads", "-images", "-files",
        "-docs", "-documents", "-config", "-configuration", "-temp", "-tmp",
        "-archive", "-cdn", "-web", "-website", "-app", "-api", "-infra",
        "-deploy", "-deployment", "-release", "-builds", "-artifacts",
        "-secrets", "-keys", "-creds", "-credentials",
    ]


def s3_bucket_test(domain: str, wordlist: list = None) -> dict:
    """Test for public/misconfigured S3 buckets."""
    base = _domain_to_base(domain)
    suffixes = _default_bucket_suffixes()
    if wordlist:
        suffixes.extend(wordlist)

    bucket_names = []
    for suffix in suffixes:
        bucket_names.append(f"{base}{suffix}")
    # Also try with the raw domain as-is (dots replaced)
    domain_clean = domain.lower().strip().replace(".", "-")
    if domain_clean != base:
        for suffix in ["", "-backup", "-assets", "-dev", "-staging"]:
            bucket_names.append(f"{domain_clean}{suffix}")

    # Deduplicate while preserving order
    seen = set()
    unique_buckets = []
    for b in bucket_names:
        if b not in seen:
            seen.add(b)
            unique_buckets.append(b)

    findings = []

    for bucket in unique_buckets:
        url = f"https://{bucket}.s3.amazonaws.com"
        try:
            resp = httpx.get(url, timeout=10, follow_redirects=True)

            if resp.status_code == 200:
                body = resp.text
                if "<ListBucketResult" in body:
                    findings.append({
                        "type": "s3_public_listing",
                        "severity": "CRITICAL",
                        "bucket": bucket,
                        "url": url,
                        "issue": f"S3 bucket '{bucket}' allows public listing",
                        "evidence": body[:500],
                    })
                else:
                    findings.append({
                        "type": "s3_public_access",
                        "severity": "HIGH",
                        "bucket": bucket,
                        "url": url,
                        "issue": f"S3 bucket '{bucket}' returned 200 (accessible)",
                        "evidence": body[:300],
                    })
            elif resp.status_code == 403:
                # Bucket exists but access denied - still useful info
                findings.append({
                    "type": "s3_bucket_exists",
                    "severity": "LOW",
                    "bucket": bucket,
                    "url": url,
                    "issue": f"S3 bucket '{bucket}' exists (403 Forbidden)",
                })

            # Test for write access on accessible buckets
            if resp.status_code == 200:
                try:
                    test_key = f"__bbscan_write_test_{hashlib.md5(str(time.time()).encode()).hexdigest()[:8]}.txt"
                    put_url = f"{url}/{test_key}"
                    put_resp = httpx.put(
                        put_url,
                        content=b"bbscan write test - safe to delete",
                        timeout=10,
                    )
                    if put_resp.status_code in (200, 204):
                        findings.append({
                            "type": "s3_public_write",
                            "severity": "CRITICAL",
                            "bucket": bucket,
                            "url": put_url,
                            "issue": f"S3 bucket '{bucket}' allows PUBLIC WRITE access",
                        })
                        # Clean up: attempt to delete the test file
                        try:
                            httpx.delete(put_url, timeout=5)
                        except Exception:
                            pass
                except Exception:
                    pass

        except Exception:
            continue

    return {
        "findings": findings,
        "finding_count": len(findings),
        "buckets_tested": len(unique_buckets),
        "domain": domain,
    }


def azure_blob_test(domain: str) -> dict:
    """Test for public Azure Blob Storage containers."""
    base = _domain_to_base(domain)

    # Azure storage account names: 3-24 chars, lowercase letters and numbers only
    account_name = base.replace("-", "").replace("_", "")[:24]
    if len(account_name) < 3:
        account_name = account_name + "storage"

    # Also try variations
    account_names = list(dict.fromkeys([
        account_name,
        base.replace("-", ""),
        f"{base.replace('-', '')}storage",
        f"{base.replace('-', '')}store",
        f"{base.replace('-', '')}data",
        f"{base.replace('-', '')}dev",
        f"{base.replace('-', '')}prod",
    ]))

    container_names = [
        "$web", "assets", "backup", "backups", "data", "files", "images",
        "logs", "media", "public", "static", "uploads", "content", "docs",
        "documents", "archive", "temp", "test", "dev", "staging", "config",
        "deploy", "artifacts", "builds", "release", "cdn",
    ]

    findings = []

    for acct in account_names:
        # Sanitize: Azure storage accounts allow only lowercase alphanumeric, 3-24 chars
        acct_clean = "".join(c for c in acct.lower() if c.isalnum())[:24]
        if len(acct_clean) < 3:
            continue

        for container in container_names:
            url = f"https://{acct_clean}.blob.core.windows.net/{container}?restype=container&comp=list"
            try:
                resp = httpx.get(url, timeout=8, follow_redirects=True)

                if resp.status_code == 200:
                    body = resp.text
                    if "<EnumerationResults" in body or "<Blobs>" in body:
                        findings.append({
                            "type": "azure_public_listing",
                            "severity": "CRITICAL",
                            "account": acct_clean,
                            "container": container,
                            "url": url,
                            "issue": f"Azure container '{acct_clean}/{container}' allows public listing",
                            "evidence": body[:500],
                        })
                    else:
                        findings.append({
                            "type": "azure_public_access",
                            "severity": "HIGH",
                            "account": acct_clean,
                            "container": container,
                            "url": url,
                            "issue": f"Azure container '{acct_clean}/{container}' returned 200",
                            "evidence": body[:300],
                        })
                elif resp.status_code == 404 and "ContainerNotFound" not in resp.text:
                    # Account exists but container doesn't
                    findings.append({
                        "type": "azure_account_exists",
                        "severity": "INFO",
                        "account": acct_clean,
                        "issue": f"Azure storage account '{acct_clean}' exists",
                    })
                    break  # No need to check more containers for this account

            except Exception:
                continue

    return {
        "findings": findings,
        "finding_count": len(findings),
        "accounts_tested": len(account_names),
        "domain": domain,
    }


def gcp_storage_test(domain: str) -> dict:
    """Test for public GCP Storage buckets."""
    base = _domain_to_base(domain)
    domain_clean = domain.lower().strip().replace(".", "-")

    bucket_names_set = set()
    for prefix in [base, domain_clean]:
        for suffix in _default_bucket_suffixes():
            bucket_names_set.add(f"{prefix}{suffix}")
    # Also try the raw domain with dots
    bucket_names_set.add(domain.lower().strip())

    bucket_names = sorted(bucket_names_set)

    findings = []

    for bucket in bucket_names:
        url = f"https://storage.googleapis.com/{bucket}"
        try:
            resp = httpx.get(url, timeout=8, follow_redirects=True)

            if resp.status_code == 200:
                body = resp.text
                if "<ListBucketResult" in body:
                    findings.append({
                        "type": "gcp_public_listing",
                        "severity": "CRITICAL",
                        "bucket": bucket,
                        "url": url,
                        "issue": f"GCP bucket '{bucket}' allows public listing",
                        "evidence": body[:500],
                    })
                else:
                    findings.append({
                        "type": "gcp_public_access",
                        "severity": "HIGH",
                        "bucket": bucket,
                        "url": url,
                        "issue": f"GCP bucket '{bucket}' returned 200 (accessible)",
                        "evidence": body[:300],
                    })
            elif resp.status_code == 403:
                findings.append({
                    "type": "gcp_bucket_exists",
                    "severity": "LOW",
                    "bucket": bucket,
                    "url": url,
                    "issue": f"GCP bucket '{bucket}' exists (403 Forbidden)",
                })

        except Exception:
            continue

    return {
        "findings": findings,
        "finding_count": len(findings),
        "buckets_tested": len(bucket_names),
        "domain": domain,
    }


def cloud_metadata_test(target_url: str) -> dict:
    """Test if cloud metadata endpoints are accessible (for SSRF exploitation)."""
    metadata_endpoints = [
        # AWS IMDSv1
        {
            "name": "AWS IMDSv1 - Instance Identity",
            "url": "http://169.254.169.254/latest/meta-data/",
            "indicators": ["ami-id", "instance-id", "hostname", "local-ipv4", "public-keys"],
            "severity": "CRITICAL",
        },
        {
            "name": "AWS IMDSv1 - IAM Credentials",
            "url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            "indicators": ["AccessKeyId", "SecretAccessKey", "Token", "Expiration"],
            "severity": "CRITICAL",
        },
        {
            "name": "AWS IMDSv1 - User Data",
            "url": "http://169.254.169.254/latest/user-data",
            "indicators": [],  # Any response is interesting
            "severity": "HIGH",
        },
        # GCP
        {
            "name": "GCP Metadata - Project",
            "url": "http://metadata.google.internal/computeMetadata/v1/project/",
            "headers": {"Metadata-Flavor": "Google"},
            "indicators": ["project-id", "numeric-project-id", "attributes"],
            "severity": "CRITICAL",
        },
        {
            "name": "GCP Metadata - Instance",
            "url": "http://metadata.google.internal/computeMetadata/v1/instance/",
            "headers": {"Metadata-Flavor": "Google"},
            "indicators": ["zone", "machine-type", "hostname", "service-accounts"],
            "severity": "CRITICAL",
        },
        {
            "name": "GCP Metadata - Service Account Token",
            "url": "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
            "headers": {"Metadata-Flavor": "Google"},
            "indicators": ["access_token", "token_type"],
            "severity": "CRITICAL",
        },
        # Azure
        {
            "name": "Azure IMDS - Instance",
            "url": "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
            "headers": {"Metadata": "true"},
            "indicators": ["compute", "vmId", "subscriptionId", "resourceGroupName"],
            "severity": "CRITICAL",
        },
        {
            "name": "Azure IMDS - Access Token",
            "url": "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/",
            "headers": {"Metadata": "true"},
            "indicators": ["access_token", "token_type", "expires_in"],
            "severity": "CRITICAL",
        },
    ]

    findings = []

    for endpoint in metadata_endpoints:
        try:
            req_headers = endpoint.get("headers", {})
            resp = httpx.get(
                endpoint["url"],
                headers=req_headers,
                timeout=5,
                follow_redirects=False,
            )

            if resp.status_code == 200:
                body = resp.text
                indicators_found = [
                    ind for ind in endpoint["indicators"]
                    if ind.lower() in body.lower()
                ]

                if indicators_found or (not endpoint["indicators"] and len(body) > 0):
                    findings.append({
                        "type": "cloud_metadata_exposed",
                        "severity": endpoint["severity"],
                        "endpoint": endpoint["name"],
                        "url": endpoint["url"],
                        "issue": f"Cloud metadata accessible: {endpoint['name']}",
                        "indicators_found": indicators_found,
                        "evidence": body[:500],
                    })

            elif resp.status_code in (301, 302):
                findings.append({
                    "type": "cloud_metadata_redirect",
                    "severity": "MEDIUM",
                    "endpoint": endpoint["name"],
                    "url": endpoint["url"],
                    "redirect": resp.headers.get("location", ""),
                    "issue": f"Metadata endpoint redirected: {endpoint['name']}",
                })

        except httpx.ConnectError:
            # Connection refused or unreachable - not on this cloud
            continue
        except httpx.ConnectTimeout:
            continue
        except Exception:
            continue

    # Determine which cloud (if any)
    cloud_detected = None
    for f in findings:
        if "AWS" in f.get("endpoint", ""):
            cloud_detected = "AWS"
            break
        elif "GCP" in f.get("endpoint", ""):
            cloud_detected = "GCP"
            break
        elif "Azure" in f.get("endpoint", ""):
            cloud_detected = "Azure"
            break

    return {
        "findings": findings,
        "finding_count": len(findings),
        "target_url": target_url,
        "cloud_detected": cloud_detected,
    }


def dns_zone_transfer(domain: str) -> dict:
    """Attempt DNS zone transfer (AXFR) on target domain."""
    findings = []
    records = []

    # First, resolve NS records for the domain
    nameservers = []
    try:
        ns_answers = socket.getaddrinfo(domain, None, socket.AF_INET)
        # Try to get NS records by querying for them via a raw DNS query
        nameservers = _resolve_ns_records(domain)
    except Exception:
        pass

    if not nameservers:
        # Fallback: try common NS patterns
        nameservers = [
            f"ns1.{domain}",
            f"ns2.{domain}",
            f"dns1.{domain}",
            f"dns2.{domain}",
        ]

    transfer_successful = False

    for ns in nameservers:
        try:
            ns_ip = socket.gethostbyname(ns)
        except socket.gaierror:
            continue

        try:
            axfr_response = _attempt_axfr(domain, ns_ip)
            if axfr_response:
                transfer_successful = True
                records.extend(axfr_response)
                findings.append({
                    "type": "dns_zone_transfer",
                    "severity": "HIGH",
                    "nameserver": ns,
                    "nameserver_ip": ns_ip,
                    "issue": f"DNS zone transfer (AXFR) successful on {ns}",
                    "records_count": len(axfr_response),
                    "records": axfr_response[:50],  # Limit output
                })
        except Exception:
            continue

    if not transfer_successful:
        # Report that zone transfer was denied (this is the expected secure config)
        findings.append({
            "type": "dns_zone_transfer_denied",
            "severity": "INFO",
            "issue": f"Zone transfer denied on all tested nameservers (secure configuration)",
            "nameservers_tested": nameservers,
        })

    return {
        "findings": findings,
        "finding_count": len(findings),
        "domain": domain,
        "records": records[:100],
    }


def _resolve_ns_records(domain: str) -> list:
    """Resolve NS records for a domain using a raw DNS query over UDP."""
    nameservers = []

    # Build a DNS query for NS records (type 2)
    query = _build_dns_query(domain, qtype=2)  # NS = 2

    # Send to system resolver or 8.8.8.8
    resolvers = ["8.8.8.8", "1.1.1.1"]
    for resolver in resolvers:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(5)
            sock.sendto(query, (resolver, 53))
            data, _ = sock.recvfrom(4096)
            sock.close()

            parsed = _parse_dns_response(data, qtype=2)
            if parsed:
                nameservers.extend(parsed)
                break
        except Exception:
            continue

    return nameservers


def _build_dns_query(domain: str, qtype: int = 1) -> bytes:
    """Build a raw DNS query packet."""
    import random
    transaction_id = random.randint(0, 65535)

    # Header: ID, flags (standard query), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    header = struct.pack(">HHHHHH", transaction_id, 0x0100, 1, 0, 0, 0)

    # Question section
    question = b""
    for label in domain.split("."):
        question += struct.pack("B", len(label)) + label.encode()
    question += b"\x00"  # Root label
    question += struct.pack(">HH", qtype, 1)  # QTYPE, QCLASS (IN)

    return header + question


def _parse_dns_response(data: bytes, qtype: int = 2) -> list:
    """Parse a DNS response and extract records of the given type."""
    results = []
    if len(data) < 12:
        return results

    # Parse header
    _txid, _flags, qdcount, ancount, _nscount, _arcount = struct.unpack(">HHHHHH", data[:12])
    offset = 12

    # Skip question section
    for _ in range(qdcount):
        while offset < len(data):
            length = data[offset]
            offset += 1
            if length == 0:
                break
            if length >= 192:  # Pointer
                offset += 1
                break
            offset += length
        offset += 4  # QTYPE + QCLASS

    # Parse answer section
    for _ in range(ancount):
        if offset >= len(data):
            break
        # Name (may be pointer)
        _name, offset = _read_dns_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack(">HHIH", data[offset : offset + 10])
        offset += 10
        rdata = data[offset : offset + rdlength]
        offset += rdlength

        if rtype == qtype:
            if qtype == 2:  # NS
                ns_name, _ = _read_dns_name(data, offset - rdlength)
                if ns_name:
                    results.append(ns_name)
            elif qtype == 1:  # A
                if len(rdata) == 4:
                    results.append(socket.inet_ntoa(rdata))

    return results


def _read_dns_name(data: bytes, offset: int) -> tuple:
    """Read a DNS name from packet data, handling compression pointers."""
    labels = []
    visited = set()
    original_offset = offset

    while offset < len(data):
        if offset in visited:
            break  # Prevent infinite loops
        visited.add(offset)

        length = data[offset]
        if length == 0:
            offset += 1
            break
        elif length >= 192:  # Compression pointer
            if offset + 1 >= len(data):
                break
            pointer = struct.unpack(">H", data[offset : offset + 2])[0] & 0x3FFF
            if original_offset == offset:
                original_offset = offset + 2
            name_part, _ = _read_dns_name(data, pointer)
            if name_part:
                labels.append(name_part)
            offset += 2
            return ".".join(labels) if not any("." in l for l in labels) else labels[0] if len(labels) == 1 else ".".join(labels), max(offset, original_offset)
        else:
            offset += 1
            if offset + length > len(data):
                break
            labels.append(data[offset : offset + length].decode("ascii", errors="replace"))
            offset += length

    return ".".join(labels), offset


def _attempt_axfr(domain: str, ns_ip: str) -> list:
    """Attempt a DNS zone transfer (AXFR) via TCP."""
    import random

    records = []
    transaction_id = random.randint(0, 65535)

    # Build AXFR query (type 252)
    query = _build_dns_query(domain, qtype=252)
    # Update the transaction ID
    query = struct.pack(">H", transaction_id) + query[2:]

    # TCP DNS: prefix with 2-byte length
    tcp_query = struct.pack(">H", len(query)) + query

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(10)
        sock.connect((ns_ip, 53))
        sock.send(tcp_query)

        # Read response
        response_data = b""
        while True:
            try:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response_data += chunk
                # Basic check: if we have enough data, try to parse
                if len(response_data) > 4:
                    resp_len = struct.unpack(">H", response_data[:2])[0]
                    if len(response_data) >= resp_len + 2:
                        break
            except socket.timeout:
                break

        sock.close()

        if len(response_data) < 14:
            return []

        # Skip 2-byte TCP length prefix
        dns_data = response_data[2:]

        # Check response code (RCODE) in flags
        if len(dns_data) >= 4:
            flags = struct.unpack(">H", dns_data[2:4])[0]
            rcode = flags & 0x000F
            if rcode != 0:
                # Transfer refused or error
                return []

        # Parse answer records
        if len(dns_data) >= 12:
            _txid, _flags, qdcount, ancount, _nscount, _arcount = struct.unpack(
                ">HHHHHH", dns_data[:12]
            )

            if ancount > 0:
                # Zone transfer data present
                records.append({
                    "note": f"Zone transfer returned {ancount} answer records",
                    "raw_size": len(dns_data),
                })

    except (socket.timeout, ConnectionRefusedError, OSError):
        return []

    return records


def cloud_storage_enum(domain: str) -> dict:
    """Enumerate cloud storage across all providers for a given domain."""
    all_findings = []

    # Run S3 check
    s3_result = s3_bucket_test(domain)
    for f in s3_result.get("findings", []):
        f["provider"] = "AWS S3"
        all_findings.append(f)

    # Run Azure check
    azure_result = azure_blob_test(domain)
    for f in azure_result.get("findings", []):
        f["provider"] = "Azure Blob"
        all_findings.append(f)

    # Run GCP check
    gcp_result = gcp_storage_test(domain)
    for f in gcp_result.get("findings", []):
        f["provider"] = "GCP Storage"
        all_findings.append(f)

    # Summary by severity
    severity_counts = {}
    for f in all_findings:
        sev = f.get("severity", "UNKNOWN")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    return {
        "findings": all_findings,
        "finding_count": len(all_findings),
        "domain": domain,
        "severity_summary": severity_counts,
        "providers_tested": ["AWS S3", "Azure Blob", "GCP Storage"],
        "s3_buckets_tested": s3_result.get("buckets_tested", 0),
        "azure_accounts_tested": azure_result.get("accounts_tested", 0),
        "gcp_buckets_tested": gcp_result.get("buckets_tested", 0),
    }


CLOUD_TOOL_HANDLERS = {
    "s3_bucket_test": s3_bucket_test,
    "azure_blob_test": azure_blob_test,
    "gcp_storage_test": gcp_storage_test,
    "cloud_metadata_test": cloud_metadata_test,
    "dns_zone_transfer": dns_zone_transfer,
    "cloud_storage_enum": cloud_storage_enum,
}
