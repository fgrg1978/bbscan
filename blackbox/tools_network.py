"""Network service security tools: test databases, mail, FTP, and other services for misconfigurations."""

import json
import socket
import struct


NETWORK_TOOL_DEFINITIONS = [
    {
        "name": "redis_unauth_test",
        "description": (
            "Test if Redis is accessible without authentication. "
            "Connects to the Redis port and sends INFO and CONFIG commands. "
            "An exposed Redis instance is a critical finding — it allows data theft, "
            "key overwriting, and potentially remote code execution."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "Target host (IP or hostname)",
                },
                "port": {
                    "type": "integer",
                    "description": "Redis port",
                    "default": 6379,
                },
            },
            "required": ["host"],
        },
    },
    {
        "name": "mongo_unauth_test",
        "description": (
            "Test if MongoDB is accessible without authentication. "
            "Connects and tries to list databases. "
            "An exposed MongoDB instance is a critical finding — it allows "
            "full database access, data exfiltration, and potential data destruction."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "Target host (IP or hostname)",
                },
                "port": {
                    "type": "integer",
                    "description": "MongoDB port",
                    "default": 27017,
                },
            },
            "required": ["host"],
        },
    },
    {
        "name": "elasticsearch_test",
        "description": (
            "Test if Elasticsearch is publicly accessible. "
            "Checks /_cluster/health, /_cat/indices, and /_search endpoints via HTTP. "
            "An exposed Elasticsearch instance can leak all indexed data."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "Target host (IP or hostname)",
                },
                "port": {
                    "type": "integer",
                    "description": "Elasticsearch port",
                    "default": 9200,
                },
            },
            "required": ["host"],
        },
    },
    {
        "name": "postgres_test",
        "description": (
            "Test if PostgreSQL accepts connections with default credentials. "
            "Tries to connect with common default credentials (postgres/postgres, postgres/empty). "
            "An exposed PostgreSQL instance with weak credentials is a critical finding."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "Target host (IP or hostname)",
                },
                "port": {
                    "type": "integer",
                    "description": "PostgreSQL port",
                    "default": 5432,
                },
            },
            "required": ["host"],
        },
    },
    {
        "name": "mysql_test",
        "description": (
            "Test if MySQL accepts connections with default or empty credentials. "
            "Connects to the MySQL port and checks if the server responds and allows "
            "authentication with common default users."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "Target host (IP or hostname)",
                },
                "port": {
                    "type": "integer",
                    "description": "MySQL port",
                    "default": 3306,
                },
            },
            "required": ["host"],
        },
    },
    {
        "name": "smtp_test",
        "description": (
            "Test SMTP server for open relay and user enumeration. "
            "Checks if VRFY and EXPN commands are enabled (user enumeration) "
            "and tests for open relay by attempting to relay a message to an external address."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "Target host (IP or hostname)",
                },
                "port": {
                    "type": "integer",
                    "description": "SMTP port",
                    "default": 25,
                },
            },
            "required": ["host"],
        },
    },
    {
        "name": "ftp_test",
        "description": (
            "Test FTP server for anonymous login and directory listing. "
            "Attempts to log in with anonymous credentials and list files. "
            "Anonymous FTP access can expose sensitive files."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "Target host (IP or hostname)",
                },
                "port": {
                    "type": "integer",
                    "description": "FTP port",
                    "default": 21,
                },
            },
            "required": ["host"],
        },
    },
    {
        "name": "service_banner_grab",
        "description": (
            "Connect to a port and read the service banner. "
            "Useful for identifying service versions and technologies. "
            "Banner information can reveal outdated software with known vulnerabilities."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "Target host (IP or hostname)",
                },
                "port": {
                    "type": "integer",
                    "description": "Target port",
                },
            },
            "required": ["host", "port"],
        },
    },
]


def _sock_connect(host: str, port: int, timeout: float = 5) -> socket.socket:
    """Create a TCP socket and connect to host:port with timeout."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect((host, port))
    return sock


def _send_recv(sock: socket.socket, data: bytes, recv_size: int = 4096) -> bytes:
    """Send data and receive response."""
    sock.sendall(data)
    return sock.recv(recv_size)


def redis_unauth_test(host: str, port: int = 6379) -> dict:
    """Test Redis for unauthenticated access."""
    findings = []
    info_data = ""
    config_data = ""

    try:
        sock = _sock_connect(host, port)
        try:
            # Send PING
            resp = _send_recv(sock, b"PING\r\n")
            ping_reply = resp.decode("utf-8", errors="replace").strip()

            if "+PONG" in ping_reply:
                findings.append({
                    "type": "redis_unauth",
                    "severity": "CRITICAL",
                    "issue": "Redis responds to PING without authentication",
                    "evidence": ping_reply,
                })

                # Try INFO command
                try:
                    resp = _send_recv(sock, b"INFO\r\n", 8192)
                    info_data = resp.decode("utf-8", errors="replace")
                    if "redis_version" in info_data or "connected_clients" in info_data:
                        # Extract key details
                        details = {}
                        for line in info_data.split("\r\n"):
                            if ":" in line and not line.startswith("#"):
                                key, _, val = line.partition(":")
                                if key in ("redis_version", "os", "connected_clients",
                                           "used_memory_human", "role", "db0"):
                                    details[key] = val
                        findings.append({
                            "type": "redis_info_exposed",
                            "severity": "CRITICAL",
                            "issue": "Redis INFO command accessible — server details exposed",
                            "details": details,
                        })
                except Exception:
                    pass

                # Try CONFIG GET
                try:
                    resp = _send_recv(sock, b"CONFIG GET dir\r\n", 4096)
                    config_data = resp.decode("utf-8", errors="replace")
                    if "dir" in config_data.lower() or "$" in config_data:
                        findings.append({
                            "type": "redis_config_exposed",
                            "severity": "CRITICAL",
                            "issue": "Redis CONFIG command accessible — server can be reconfigured",
                            "evidence": config_data[:500],
                        })
                except Exception:
                    pass

            elif "-NOAUTH" in ping_reply or "-ERR" in ping_reply:
                findings.append({
                    "type": "redis_auth_required",
                    "severity": "INFO",
                    "issue": "Redis requires authentication (good)",
                    "evidence": ping_reply,
                })
        finally:
            sock.close()

    except socket.timeout:
        return {"host": host, "port": port, "error": "Connection timed out", "findings": [], "finding_count": 0}
    except ConnectionRefusedError:
        return {"host": host, "port": port, "error": "Connection refused", "findings": [], "finding_count": 0}
    except Exception as e:
        return {"host": host, "port": port, "error": str(e), "findings": [], "finding_count": 0}

    return {"host": host, "port": port, "findings": findings, "finding_count": len(findings)}


def mongo_unauth_test(host: str, port: int = 27017) -> dict:
    """Test MongoDB for unauthenticated access."""
    findings = []

    try:
        sock = _sock_connect(host, port)
        try:
            # Build a MongoDB OP_MSG for listDatabases
            # MongoDB wire protocol: OP_MSG (opcode 2013)
            # We send an isMaster command first as a simpler handshake
            ismaster_doc = b'{"isMaster": 1, "$db": "admin"}'

            # OP_MSG structure:
            # header: length(4) + requestID(4) + responseTo(4) + opCode(4)
            # flagBits(4) + section kind 0(1) + document
            request_id = 1
            response_to = 0
            op_code = 2013  # OP_MSG

            section = b'\x00' + _bson_encode({"isMaster": 1, "$db": "admin"})
            flag_bits = struct.pack("<I", 0)

            body = flag_bits + section
            header = struct.pack("<iiiI", 16 + len(body), request_id, response_to, op_code)
            message = header + body

            sock.sendall(message)
            resp = sock.recv(8192)

            if len(resp) > 0:
                resp_text = resp.decode("utf-8", errors="replace")
                # Look for signs of successful connection
                if "ismaster" in resp_text.lower() or "maxbsonobjectsize" in resp_text.lower() or "ok" in resp_text.lower():
                    findings.append({
                        "type": "mongo_unauth",
                        "severity": "CRITICAL",
                        "issue": "MongoDB accepts connections without authentication",
                        "evidence": resp_text[:500],
                    })

                    # Try listDatabases
                    try:
                        request_id = 2
                        section = b'\x00' + _bson_encode({"listDatabases": 1, "$db": "admin"})
                        body = flag_bits + section
                        header = struct.pack("<iiiI", 16 + len(body), request_id, 0, op_code)
                        message = header + body

                        sock.sendall(message)
                        resp2 = sock.recv(16384)
                        resp2_text = resp2.decode("utf-8", errors="replace")

                        if "databases" in resp2_text.lower() or "totalsize" in resp2_text.lower():
                            findings.append({
                                "type": "mongo_databases_exposed",
                                "severity": "CRITICAL",
                                "issue": "MongoDB listDatabases accessible — all databases exposed",
                                "evidence": resp2_text[:1000],
                            })
                    except Exception:
                        pass
                else:
                    findings.append({
                        "type": "mongo_port_open",
                        "severity": "MEDIUM",
                        "issue": "MongoDB port is open but did not return expected handshake",
                        "evidence": resp_text[:300],
                    })

        finally:
            sock.close()

    except socket.timeout:
        return {"host": host, "port": port, "error": "Connection timed out", "findings": [], "finding_count": 0}
    except ConnectionRefusedError:
        return {"host": host, "port": port, "error": "Connection refused", "findings": [], "finding_count": 0}
    except Exception as e:
        return {"host": host, "port": port, "error": str(e), "findings": [], "finding_count": 0}

    return {"host": host, "port": port, "findings": findings, "finding_count": len(findings)}


def _bson_encode(doc: dict) -> bytes:
    """Minimal BSON encoder for simple string-value documents.

    Supports int and string values only — sufficient for MongoDB commands.
    """
    body = b""
    for key, value in doc.items():
        key_bytes = key.encode("utf-8") + b"\x00"
        if isinstance(value, int):
            # BSON int32 type = 0x10
            body += b"\x10" + key_bytes + struct.pack("<i", value)
        elif isinstance(value, str):
            # BSON string type = 0x02
            val_bytes = value.encode("utf-8") + b"\x00"
            body += b"\x02" + key_bytes + struct.pack("<i", len(val_bytes)) + val_bytes
        elif isinstance(value, float):
            # BSON double type = 0x01
            body += b"\x01" + key_bytes + struct.pack("<d", value)
    body += b"\x00"  # document terminator
    return struct.pack("<i", 4 + len(body)) + body


def elasticsearch_test(host: str, port: int = 9200) -> dict:
    """Test Elasticsearch for public access."""
    findings = []

    endpoints = [
        ("/", "root", "Elasticsearch root — cluster name and version exposed"),
        ("/_cluster/health", "cluster_health", "Cluster health endpoint accessible — internal topology exposed"),
        ("/_cat/indices?v", "indices_list", "Index listing accessible — all data stores visible"),
        ("/_search?size=1", "search", "Search endpoint accessible — data can be queried"),
    ]

    for path, check_name, issue_desc in endpoints:
        try:
            sock = _sock_connect(host, port)
            try:
                request = f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
                sock.sendall(request.encode("utf-8"))

                response = b""
                while True:
                    try:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        response += chunk
                    except socket.timeout:
                        break

                resp_text = response.decode("utf-8", errors="replace")

                # Split headers and body
                header_end = resp_text.find("\r\n\r\n")
                status_line = resp_text.split("\r\n", 1)[0] if resp_text else ""
                body = resp_text[header_end + 4:] if header_end > 0 else ""

                if "200 OK" in status_line or "200" in status_line.split(" ")[1:2]:
                    severity = "CRITICAL" if check_name in ("search", "indices_list") else "HIGH"
                    finding = {
                        "type": f"elasticsearch_{check_name}",
                        "severity": severity,
                        "issue": issue_desc,
                        "response_preview": body[:500],
                    }

                    # Extract version from root response
                    if check_name == "root":
                        try:
                            root_json = json.loads(body)
                            finding["cluster_name"] = root_json.get("cluster_name", "")
                            version_info = root_json.get("version", {})
                            finding["version"] = version_info.get("number", "unknown")
                        except (json.JSONDecodeError, ValueError):
                            pass

                    findings.append(finding)

                elif "401" in status_line:
                    if not findings:
                        findings.append({
                            "type": f"elasticsearch_{check_name}_auth",
                            "severity": "INFO",
                            "issue": f"Elasticsearch {check_name} requires authentication (good)",
                        })
            finally:
                sock.close()

        except socket.timeout:
            if not findings:
                return {"host": host, "port": port, "error": "Connection timed out", "findings": [], "finding_count": 0}
        except ConnectionRefusedError:
            return {"host": host, "port": port, "error": "Connection refused", "findings": [], "finding_count": 0}
        except Exception:
            continue

    return {"host": host, "port": port, "findings": findings, "finding_count": len(findings)}


def postgres_test(host: str, port: int = 5432) -> dict:
    """Test PostgreSQL for default credential access."""
    findings = []

    credentials = [
        ("postgres", "postgres"),
        ("postgres", ""),
        ("admin", "admin"),
        ("root", "root"),
    ]

    for username, password in credentials:
        try:
            sock = _sock_connect(host, port)
            try:
                # PostgreSQL startup message
                # Int32 length, Int32 protocol (3.0 = 196608), then key=value pairs
                params = b""
                params += b"user\x00" + username.encode("utf-8") + b"\x00"
                params += b"database\x00postgres\x00"
                params += b"\x00"  # terminator

                length = 4 + 4 + len(params)  # length field + protocol + params
                startup = struct.pack("!II", length, 196608) + params
                sock.sendall(startup)

                resp = sock.recv(4096)

                if len(resp) > 0:
                    msg_type = chr(resp[0]) if resp[0] < 128 else ""

                    if msg_type == "R":
                        # Authentication response
                        auth_type = struct.pack(">I", 0)
                        if len(resp) >= 8:
                            auth_code = struct.unpack("!I", resp[5:9])[0] if len(resp) >= 9 else -1

                            if auth_code == 0:
                                # AuthenticationOk — no password needed
                                findings.append({
                                    "type": "postgres_unauth",
                                    "severity": "CRITICAL",
                                    "issue": f"PostgreSQL accepts connection as '{username}' without password",
                                    "username": username,
                                })
                            elif auth_code == 3:
                                # CleartextPassword requested — try sending password
                                if password:
                                    pwd_msg = b"p" + struct.pack("!I", 4 + len(password) + 1) + password.encode("utf-8") + b"\x00"
                                    sock.sendall(pwd_msg)
                                    resp2 = sock.recv(4096)
                                    if len(resp2) > 0 and chr(resp2[0]) == "R":
                                        if len(resp2) >= 9 and struct.unpack("!I", resp2[5:9])[0] == 0:
                                            findings.append({
                                                "type": "postgres_default_creds",
                                                "severity": "CRITICAL",
                                                "issue": f"PostgreSQL accepts default credentials {username}/{password}",
                                                "username": username,
                                                "password": password,
                                            })
                            elif auth_code == 5:
                                # MD5 password — server expects auth, try with password
                                if password and len(resp) >= 13:
                                    import hashlib
                                    salt = resp[9:13]
                                    # md5(md5(password + username) + salt)
                                    inner = hashlib.md5((password + username).encode("utf-8")).hexdigest()
                                    outer = "md5" + hashlib.md5((inner + salt.decode("latin-1")).encode("latin-1")).hexdigest()
                                    pwd_msg = b"p" + struct.pack("!I", 4 + len(outer) + 1) + outer.encode("utf-8") + b"\x00"
                                    sock.sendall(pwd_msg)
                                    resp2 = sock.recv(4096)
                                    if len(resp2) > 0 and chr(resp2[0]) == "R":
                                        if len(resp2) >= 9 and struct.unpack("!I", resp2[5:9])[0] == 0:
                                            findings.append({
                                                "type": "postgres_default_creds",
                                                "severity": "CRITICAL",
                                                "issue": f"PostgreSQL accepts default credentials {username}/{password}",
                                                "username": username,
                                                "password": password,
                                            })
                                elif not password:
                                    # Port is open, auth required, no password to try
                                    if not findings:
                                        findings.append({
                                            "type": "postgres_port_open",
                                            "severity": "LOW",
                                            "issue": f"PostgreSQL port open, MD5 auth required for user '{username}'",
                                        })
                            else:
                                if not findings:
                                    findings.append({
                                        "type": "postgres_port_open",
                                        "severity": "LOW",
                                        "issue": f"PostgreSQL port open, auth type {auth_code} required",
                                    })

                    elif msg_type == "E":
                        # Error response
                        error_text = resp.decode("utf-8", errors="replace")
                        if "no pg_hba.conf entry" in error_text.lower():
                            if not findings:
                                findings.append({
                                    "type": "postgres_host_rejected",
                                    "severity": "INFO",
                                    "issue": "PostgreSQL rejects connections from this host (pg_hba.conf)",
                                })
            finally:
                sock.close()

        except socket.timeout:
            if not findings:
                return {"host": host, "port": port, "error": "Connection timed out", "findings": [], "finding_count": 0}
        except ConnectionRefusedError:
            return {"host": host, "port": port, "error": "Connection refused", "findings": [], "finding_count": 0}
        except Exception:
            continue

    return {"host": host, "port": port, "findings": findings, "finding_count": len(findings)}


def mysql_test(host: str, port: int = 3306) -> dict:
    """Test MySQL for default/empty credential access."""
    findings = []

    try:
        sock = _sock_connect(host, port)
        try:
            # MySQL sends a handshake greeting on connect
            greeting = sock.recv(4096)

            if len(greeting) < 5:
                return {"host": host, "port": port, "error": "Invalid MySQL greeting", "findings": [], "finding_count": 0}

            # Parse greeting packet
            # Packet: length(3) + seq(1) + protocol(1) + version(null-terminated) + ...
            payload_len = struct.unpack("<I", greeting[0:3] + b"\x00")[0]
            seq_id = greeting[3]
            protocol_version = greeting[4]

            if protocol_version == 0xff:
                # Error packet
                error_msg = greeting[7:].decode("utf-8", errors="replace")
                findings.append({
                    "type": "mysql_error",
                    "severity": "INFO",
                    "issue": f"MySQL returned error on connect: {error_msg[:200]}",
                })
                sock.close()
                return {"host": host, "port": port, "findings": findings, "finding_count": len(findings)}

            # Extract version string
            version_end = greeting.index(b"\x00", 5)
            version = greeting[5:version_end].decode("utf-8", errors="replace")

            findings.append({
                "type": "mysql_version_exposed",
                "severity": "MEDIUM",
                "issue": f"MySQL version exposed: {version}",
                "version": version,
                "protocol": protocol_version,
            })

            # Extract connection info for auth attempt
            # After version: thread_id(4) + auth_plugin_data_part1(8) + filler(1) + caps_lower(2)
            # + charset(1) + status(2) + caps_upper(2) + auth_data_len(1) + reserved(10)
            # + auth_plugin_data_part2
            thread_id_start = version_end + 1
            auth_data_1 = greeting[thread_id_start + 4:thread_id_start + 12]

            # Try native password auth with empty password for root
            # Build a HandshakeResponse41 with empty password
            # This is a simplified attempt
            cap_flags = (
                0x00000001 |  # CLIENT_LONG_PASSWORD
                0x00000200 |  # CLIENT_PROTOCOL_41
                0x00008000 |  # CLIENT_SECURE_CONNECTION
                0x00080000    # CLIENT_PLUGIN_AUTH
            )

            users_to_try = ["root", "mysql", "admin"]
            for username in users_to_try:
                try:
                    test_sock = _sock_connect(host, port)
                    test_greeting = test_sock.recv(4096)

                    if len(test_greeting) < 5 or test_greeting[4] == 0xff:
                        test_sock.close()
                        continue

                    user_bytes = username.encode("utf-8") + b"\x00"
                    # Empty password = \x00 (zero-length hash)
                    auth_response = b"\x00"

                    plugin_name = b"mysql_native_password\x00"

                    # Build packet body
                    body = struct.pack("<I", cap_flags)
                    body += struct.pack("<I", 16777216)  # max packet size
                    body += b"\x21"  # charset utf8
                    body += b"\x00" * 23  # reserved
                    body += user_bytes
                    body += auth_response
                    body += plugin_name

                    # Packet header: length(3) + sequence(1)
                    pkt_len = len(body)
                    packet = struct.pack("<I", pkt_len)[:3] + b"\x01" + body

                    test_sock.sendall(packet)
                    auth_resp = test_sock.recv(4096)

                    if len(auth_resp) > 4:
                        resp_type = auth_resp[4]
                        if resp_type == 0x00:
                            # OK packet — authentication succeeded
                            findings.append({
                                "type": "mysql_empty_password",
                                "severity": "CRITICAL",
                                "issue": f"MySQL user '{username}' has no password set",
                                "username": username,
                            })
                        elif resp_type == 0xfe:
                            # Auth switch request
                            findings.append({
                                "type": "mysql_auth_switch",
                                "severity": "LOW",
                                "issue": f"MySQL user '{username}' requires different auth plugin",
                            })

                    test_sock.close()

                except Exception:
                    continue

        finally:
            try:
                sock.close()
            except Exception:
                pass

    except socket.timeout:
        return {"host": host, "port": port, "error": "Connection timed out", "findings": [], "finding_count": 0}
    except ConnectionRefusedError:
        return {"host": host, "port": port, "error": "Connection refused", "findings": [], "finding_count": 0}
    except Exception as e:
        return {"host": host, "port": port, "error": str(e), "findings": [], "finding_count": 0}

    return {"host": host, "port": port, "findings": findings, "finding_count": len(findings)}


def smtp_test(host: str, port: int = 25) -> dict:
    """Test SMTP server for open relay and user enumeration."""
    import smtplib

    findings = []

    try:
        smtp = smtplib.SMTP(timeout=5)
        code, banner = smtp.connect(host, port)
        banner_text = banner.decode("utf-8", errors="replace")

        findings.append({
            "type": "smtp_banner",
            "severity": "LOW",
            "issue": f"SMTP banner exposed: {banner_text}",
            "banner": banner_text,
        })

        # Check EHLO/HELO
        try:
            ehlo_code, ehlo_resp = smtp.ehlo("test.local")
            ehlo_text = ehlo_resp.decode("utf-8", errors="replace")
            # Check for interesting extensions
            extensions = ehlo_text.split("\n")
            for ext in extensions:
                ext_lower = ext.strip().lower()
                if "auth" not in ext_lower and "starttls" not in ext_lower:
                    continue
        except Exception:
            try:
                smtp.helo("test.local")
            except Exception:
                pass

        # Test VRFY (user enumeration)
        test_users = ["root", "admin", "postmaster", "info", "test"]
        vrfy_enabled = False
        enumerated_users = []

        for user in test_users:
            try:
                code, msg = smtp.vrfy(user)
                msg_text = msg.decode("utf-8", errors="replace") if isinstance(msg, bytes) else str(msg)
                if code in (250, 251, 252):
                    vrfy_enabled = True
                    enumerated_users.append({"user": user, "code": code, "response": msg_text})
            except Exception:
                continue

        if vrfy_enabled:
            findings.append({
                "type": "smtp_vrfy_enabled",
                "severity": "MEDIUM",
                "issue": "SMTP VRFY command enabled — user enumeration possible",
                "users_found": enumerated_users,
            })

        # Test EXPN (mailing list expansion)
        expn_enabled = False
        try:
            code, msg = smtp.docmd("EXPN", "root")
            msg_text = msg.decode("utf-8", errors="replace") if isinstance(msg, bytes) else str(msg)
            if code in (250, 251, 252):
                expn_enabled = True
                findings.append({
                    "type": "smtp_expn_enabled",
                    "severity": "MEDIUM",
                    "issue": "SMTP EXPN command enabled — mailing list enumeration possible",
                    "evidence": msg_text[:300],
                })
        except Exception:
            pass

        # Test open relay
        try:
            smtp.docmd("MAIL FROM:", "<test@test.local>")
            code, msg = smtp.docmd("RCPT TO:", "<openrelay-test@example.com>")
            msg_text = msg.decode("utf-8", errors="replace") if isinstance(msg, bytes) else str(msg)

            if code == 250:
                findings.append({
                    "type": "smtp_open_relay",
                    "severity": "CRITICAL",
                    "issue": "SMTP server is an open relay — accepts mail for external domains",
                    "evidence": msg_text,
                })
            elif code in (451, 452, 550, 551, 552, 553, 554):
                findings.append({
                    "type": "smtp_relay_denied",
                    "severity": "INFO",
                    "issue": "SMTP relay properly denied (good)",
                })

            # Reset the transaction
            smtp.rset()
        except Exception:
            pass

        smtp.quit()

    except socket.timeout:
        return {"host": host, "port": port, "error": "Connection timed out", "findings": [], "finding_count": 0}
    except ConnectionRefusedError:
        return {"host": host, "port": port, "error": "Connection refused", "findings": [], "finding_count": 0}
    except Exception as e:
        return {"host": host, "port": port, "error": str(e), "findings": findings, "finding_count": len(findings)}

    return {"host": host, "port": port, "findings": findings, "finding_count": len(findings)}


def ftp_test(host: str, port: int = 21) -> dict:
    """Test FTP for anonymous login and directory listing."""
    import ftplib

    findings = []

    try:
        ftp = ftplib.FTP()
        ftp.connect(host, port, timeout=5)
        banner = ftp.getwelcome()

        findings.append({
            "type": "ftp_banner",
            "severity": "LOW",
            "issue": f"FTP banner exposed: {banner}",
            "banner": banner,
        })

        # Try anonymous login
        try:
            ftp.login("anonymous", "test@test.com")
            findings.append({
                "type": "ftp_anonymous_login",
                "severity": "HIGH",
                "issue": "FTP allows anonymous login",
            })

            # Try to list directory contents
            try:
                listing = []
                ftp.retrlines("LIST", listing.append)
                if listing:
                    findings.append({
                        "type": "ftp_anonymous_listing",
                        "severity": "HIGH",
                        "issue": "FTP anonymous user can list directory contents",
                        "files": listing[:20],  # limit to 20 entries
                        "total_entries": len(listing),
                    })
            except ftplib.error_perm:
                pass

            # Try to list common sensitive paths
            sensitive_dirs = ["/etc", "/var", "/home", "/root", "/backup", "/backups"]
            for sdir in sensitive_dirs:
                try:
                    dir_listing = []
                    ftp.cwd(sdir)
                    ftp.retrlines("LIST", dir_listing.append)
                    if dir_listing:
                        findings.append({
                            "type": "ftp_sensitive_dir_access",
                            "severity": "CRITICAL",
                            "issue": f"FTP anonymous user can access {sdir}",
                            "path": sdir,
                            "files": dir_listing[:10],
                        })
                except ftplib.error_perm:
                    continue
                except Exception:
                    continue

            # Check write access
            try:
                from io import BytesIO
                test_content = BytesIO(b"write_test")
                ftp.storbinary("STOR .bbscan_write_test", test_content)
                findings.append({
                    "type": "ftp_anonymous_write",
                    "severity": "CRITICAL",
                    "issue": "FTP anonymous user has write access",
                })
                # Clean up
                try:
                    ftp.delete(".bbscan_write_test")
                except Exception:
                    pass
            except ftplib.error_perm:
                pass
            except Exception:
                pass

            ftp.quit()

        except ftplib.error_perm as e:
            findings.append({
                "type": "ftp_anonymous_denied",
                "severity": "INFO",
                "issue": "FTP anonymous login denied (good)",
                "evidence": str(e),
            })

    except socket.timeout:
        return {"host": host, "port": port, "error": "Connection timed out", "findings": [], "finding_count": 0}
    except ConnectionRefusedError:
        return {"host": host, "port": port, "error": "Connection refused", "findings": [], "finding_count": 0}
    except Exception as e:
        return {"host": host, "port": port, "error": str(e), "findings": findings, "finding_count": len(findings)}

    return {"host": host, "port": port, "findings": findings, "finding_count": len(findings)}


def service_banner_grab(host: str, port: int = 0) -> dict:
    """Connect to a port and read the service banner."""
    findings = []

    try:
        sock = _sock_connect(host, port)
        try:
            # Some services send banner immediately, others need a nudge
            banner = b""
            try:
                banner = sock.recv(4096)
            except socket.timeout:
                pass

            # If no banner received, send common probes
            if not banner:
                probes = [
                    b"\r\n",                              # Generic CRLF
                    b"HEAD / HTTP/1.0\r\n\r\n",           # HTTP probe
                    b"HELP\r\n",                          # Generic help
                ]
                for probe in probes:
                    try:
                        sock.close()
                        sock = _sock_connect(host, port)
                        sock.sendall(probe)
                        banner = sock.recv(4096)
                        if banner:
                            break
                    except Exception:
                        continue

            if banner:
                banner_text = banner.decode("utf-8", errors="replace").strip()

                finding = {
                    "type": "service_banner",
                    "severity": "INFO",
                    "issue": f"Service banner retrieved on port {port}",
                    "banner": banner_text[:1000],
                    "banner_hex": banner[:64].hex(),
                    "length": len(banner),
                }

                # Try to identify the service
                service = _identify_service(banner_text, banner, port)
                if service:
                    finding["identified_service"] = service

                findings.append(finding)
            else:
                findings.append({
                    "type": "no_banner",
                    "severity": "INFO",
                    "issue": f"Port {port} is open but no banner received",
                })

        finally:
            sock.close()

    except socket.timeout:
        return {"host": host, "port": port, "error": "Connection timed out", "findings": [], "finding_count": 0}
    except ConnectionRefusedError:
        return {"host": host, "port": port, "error": "Connection refused", "findings": [], "finding_count": 0}
    except Exception as e:
        return {"host": host, "port": port, "error": str(e), "findings": [], "finding_count": 0}

    return {"host": host, "port": port, "findings": findings, "finding_count": len(findings)}


def _identify_service(banner_text: str, banner_raw: bytes, port: int) -> str:
    """Try to identify a service from its banner."""
    text_lower = banner_text.lower()

    signatures = [
        ("ssh", "SSH"),
        ("openssh", "OpenSSH"),
        ("220", "FTP/SMTP" if port in (21, 25, 465, 587) else "FTP/SMTP"),
        ("mysql", "MySQL"),
        ("mariadb", "MariaDB"),
        ("postgresql", "PostgreSQL"),
        ("redis", "Redis"),
        ("mongodb", "MongoDB"),
        ("elastic", "Elasticsearch"),
        ("http/", "HTTP"),
        ("nginx", "Nginx"),
        ("apache", "Apache"),
        ("iis", "Microsoft IIS"),
        ("smtp", "SMTP"),
        ("+ok", "POP3"),
        ("* ok", "IMAP"),
        ("vnc", "VNC"),
        ("rabbitmq", "RabbitMQ"),
        ("memcached", "Memcached"),
    ]

    for sig, service in signatures:
        if sig in text_lower:
            return service

    # Check raw bytes for binary protocols
    if banner_raw[:1] == b"J" and len(banner_raw) > 4:
        return "MySQL (possible)"
    if banner_raw[:3] == b"RFB":
        return "VNC"

    return ""


NETWORK_TOOL_HANDLERS = {
    "redis_unauth_test": redis_unauth_test,
    "mongo_unauth_test": mongo_unauth_test,
    "elasticsearch_test": elasticsearch_test,
    "postgres_test": postgres_test,
    "mysql_test": mysql_test,
    "smtp_test": smtp_test,
    "ftp_test": ftp_test,
    "service_banner_grab": service_banner_grab,
}
