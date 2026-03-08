"""gRPC security testing tools: reflection, auth bypass, fuzzing, plaintext checks."""

import json
import time


GRPC_TOOL_DEFINITIONS = [
    {
        "name": "grpc_reflection_test",
        "description": (
            "Test if gRPC server reflection is enabled. Reflection exposes all services "
            "and methods, similar to GraphQL introspection. An enabled reflection endpoint "
            "in production leaks the full API surface to attackers."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "gRPC server address as host:port (e.g. localhost:50051)",
                },
                "use_tls": {
                    "type": "boolean",
                    "description": "Whether to use TLS for the connection",
                    "default": False,
                },
            },
            "required": ["host"],
        },
    },
    {
        "name": "grpc_auth_test",
        "description": (
            "Test if gRPC endpoints require authentication. Attempts to call discovered "
            "methods without any credentials or tokens. Unauthenticated access to gRPC "
            "services is a critical security issue."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "gRPC server address as host:port",
                },
                "service": {
                    "type": "string",
                    "description": "Fully qualified service name to test (e.g. mypackage.MyService)",
                },
                "method": {
                    "type": "string",
                    "description": "Method name to invoke (e.g. GetUser)",
                },
            },
            "required": ["host"],
        },
    },
    {
        "name": "grpc_fuzz",
        "description": (
            "Fuzz gRPC method parameters. Sends malformed protobuf messages, oversized "
            "fields, negative numbers, deeply nested messages, and invalid types to "
            "discover crashes, panics, or unexpected behavior in gRPC services."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "gRPC server address as host:port",
                },
                "service": {
                    "type": "string",
                    "description": "Fully qualified service name to fuzz",
                },
                "method": {
                    "type": "string",
                    "description": "Method name to fuzz",
                },
            },
            "required": ["host"],
        },
    },
    {
        "name": "grpc_plaintext_test",
        "description": (
            "Check if a gRPC server accepts plaintext (non-TLS) connections. "
            "Plaintext gRPC in production is a security issue since traffic can be "
            "intercepted, including authentication tokens and sensitive data."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "gRPC server address as host:port",
                },
            },
            "required": ["host"],
        },
    },
]


def _check_grpc_installed():
    """Check if grpcio and grpcio-reflection are available."""
    try:
        import grpc  # noqa: F401
        return True
    except ImportError:
        return False


def _get_channel(host, use_tls=False):
    """Create a gRPC channel to the target host."""
    import grpc

    if use_tls:
        credentials = grpc.ssl_channel_credentials()
        channel = grpc.secure_channel(host, credentials)
    else:
        channel = grpc.insecure_channel(host)
    return channel


def _list_services_via_reflection(channel):
    """Use gRPC server reflection to enumerate all services and methods."""
    import grpc
    from grpc_reflection.v1alpha import reflection_pb2, reflection_pb2_grpc

    stub = reflection_pb2_grpc.ServerReflectionStub(channel)

    # Request to list all services
    list_request = reflection_pb2.ServerReflectionRequest(
        list_services=""
    )

    def request_iterator():
        yield list_request

    responses = stub.ServerReflectionInfo(request_iterator())
    services = []
    for response in responses:
        if response.HasField("list_services_response"):
            for svc in response.list_services_response.service:
                services.append(svc.name)
    return services


def _get_service_methods_via_reflection(channel, service_name):
    """Use reflection to get methods for a specific service."""
    import grpc
    from grpc_reflection.v1alpha import reflection_pb2, reflection_pb2_grpc

    stub = reflection_pb2_grpc.ServerReflectionStub(channel)

    file_request = reflection_pb2.ServerReflectionRequest(
        file_containing_symbol=service_name
    )

    def request_iterator():
        yield file_request

    methods = []
    try:
        responses = stub.ServerReflectionInfo(request_iterator())
        for response in responses:
            if response.HasField("file_descriptor_response"):
                from google.protobuf import descriptor_pb2
                for raw_bytes in response.file_descriptor_response.file_descriptor_proto:
                    file_desc = descriptor_pb2.FileDescriptorProto()
                    file_desc.ParseFromString(raw_bytes)
                    for svc in file_desc.service:
                        if svc.name in service_name or service_name.endswith(svc.name):
                            for m in svc.method:
                                methods.append({
                                    "name": m.name,
                                    "input_type": m.input_type,
                                    "output_type": m.output_type,
                                    "client_streaming": m.client_streaming,
                                    "server_streaming": m.server_streaming,
                                })
    except Exception:
        pass
    return methods


def grpc_reflection_test(host: str, use_tls: bool = False) -> dict:
    """Test if gRPC server reflection is enabled."""
    if not _check_grpc_installed():
        return {"error": "grpcio not installed. Run: pip install grpcio grpcio-reflection"}

    import grpc

    try:
        channel = _get_channel(host, use_tls)

        # Try to list services via reflection
        services = _list_services_via_reflection(channel)
        channel.close()

        if services:
            # Reflection is enabled - gather details about each service
            service_details = []
            channel = _get_channel(host, use_tls)
            for svc_name in services:
                if svc_name == "grpc.reflection.v1alpha.ServerReflection":
                    continue  # Skip the reflection service itself
                methods = _get_service_methods_via_reflection(channel, svc_name)
                service_details.append({
                    "service": svc_name,
                    "methods": methods,
                    "method_count": len(methods),
                })
            channel.close()

            return {
                "finding": {
                    "type": "grpc_reflection_enabled",
                    "severity": "HIGH",
                    "issue": (
                        "gRPC server reflection is enabled. All services and methods "
                        "are exposed to anyone who can connect. This is equivalent to "
                        "GraphQL introspection being enabled in production."
                    ),
                },
                "reflection_enabled": True,
                "services": services,
                "service_details": service_details,
                "service_count": len(services),
            }
        else:
            return {
                "reflection_enabled": False,
                "note": "No services returned via reflection (reflection may be disabled).",
            }

    except grpc.RpcError as e:
        code = e.code()
        if code == grpc.StatusCode.UNIMPLEMENTED:
            return {
                "reflection_enabled": False,
                "note": "Reflection is not enabled on this server (UNIMPLEMENTED).",
            }
        elif code == grpc.StatusCode.UNAVAILABLE:
            return {"error": f"Cannot connect to {host}: server unavailable"}
        else:
            return {"error": f"gRPC error: {code.name} - {e.details()}"}
    except Exception as e:
        return {"error": f"Reflection test failed: {str(e)}"}


def grpc_auth_test(host: str, service: str = None, method: str = None) -> dict:
    """Test if gRPC endpoints require authentication."""
    if not _check_grpc_installed():
        return {"error": "grpcio not installed. Run: pip install grpcio grpcio-reflection"}

    import grpc

    findings = []

    try:
        channel = _get_channel(host, use_tls=False)

        # If no service/method specified, try to discover via reflection first
        services_to_test = []
        if service and method:
            services_to_test.append({"service": service, "methods": [{"name": method}]})
        elif service:
            # Try reflection to get methods
            try:
                methods = _get_service_methods_via_reflection(channel, service)
                if methods:
                    services_to_test.append({"service": service, "methods": methods})
                else:
                    services_to_test.append({"service": service, "methods": [{"name": "unknown"}]})
            except Exception:
                services_to_test.append({"service": service, "methods": [{"name": "unknown"}]})
        else:
            # Discover all services via reflection
            try:
                all_services = _list_services_via_reflection(channel)
                for svc_name in all_services:
                    if svc_name == "grpc.reflection.v1alpha.ServerReflection":
                        continue
                    methods = _get_service_methods_via_reflection(channel, svc_name)
                    if methods:
                        services_to_test.append({"service": svc_name, "methods": methods})
                    else:
                        services_to_test.append({"service": svc_name, "methods": [{"name": "unknown"}]})
            except Exception:
                channel.close()
                return {
                    "error": (
                        "Cannot discover services (reflection disabled). "
                        "Provide 'service' and 'method' parameters explicitly."
                    )
                }

        # Test each service/method without credentials
        for svc_info in services_to_test:
            svc_name = svc_info["service"]
            for meth in svc_info["methods"]:
                meth_name = meth["name"] if isinstance(meth, dict) else meth
                full_method = f"/{svc_name}/{meth_name}"

                try:
                    # Call method with empty message (no auth)
                    response = channel.unary_unary(
                        full_method,
                        request_serializer=lambda x: x,
                        response_deserializer=lambda x: x,
                    )(b"", timeout=10)

                    # If we get here, the call succeeded without auth
                    findings.append({
                        "type": "grpc_no_auth",
                        "severity": "CRITICAL",
                        "service": svc_name,
                        "method": meth_name,
                        "issue": (
                            f"Method {full_method} is accessible without authentication. "
                            "Received a successful response with no credentials."
                        ),
                        "response_size": len(response) if response else 0,
                    })

                except grpc.RpcError as e:
                    code = e.code()
                    if code == grpc.StatusCode.UNAUTHENTICATED:
                        # Good - auth is required
                        pass
                    elif code == grpc.StatusCode.PERMISSION_DENIED:
                        # Some auth mechanism exists but might be bypassable
                        pass
                    elif code == grpc.StatusCode.INVALID_ARGUMENT:
                        # Method was reached but input was bad - no auth required
                        findings.append({
                            "type": "grpc_no_auth",
                            "severity": "HIGH",
                            "service": svc_name,
                            "method": meth_name,
                            "issue": (
                                f"Method {full_method} does not require authentication. "
                                "Got INVALID_ARGUMENT (method was reached, only input was wrong)."
                            ),
                            "grpc_code": code.name,
                        })
                    elif code == grpc.StatusCode.INTERNAL:
                        # Server error from empty message - endpoint reachable without auth
                        findings.append({
                            "type": "grpc_no_auth",
                            "severity": "MEDIUM",
                            "service": svc_name,
                            "method": meth_name,
                            "issue": (
                                f"Method {full_method} may not require authentication. "
                                "Got INTERNAL error (server processed the request but crashed "
                                "on empty input)."
                            ),
                            "grpc_code": code.name,
                        })
                    elif code == grpc.StatusCode.UNIMPLEMENTED:
                        pass  # Method doesn't exist
                    else:
                        findings.append({
                            "type": "grpc_auth_unclear",
                            "severity": "LOW",
                            "service": svc_name,
                            "method": meth_name,
                            "issue": f"Unexpected status from unauthenticated call: {code.name}",
                            "grpc_code": code.name,
                            "details": str(e.details()),
                        })

                except Exception as e:
                    findings.append({
                        "type": "grpc_auth_error",
                        "severity": "INFO",
                        "service": svc_name,
                        "method": meth_name,
                        "error": str(e),
                    })

        channel.close()

    except Exception as e:
        return {"error": f"Auth test failed: {str(e)}"}

    return {
        "findings": findings,
        "finding_count": len(findings),
        "services_tested": len(services_to_test),
        "methods_tested": sum(len(s["methods"]) for s in services_to_test),
    }


def grpc_fuzz(host: str, service: str = None, method: str = None) -> dict:
    """Fuzz gRPC method parameters with malformed protobuf messages."""
    if not _check_grpc_installed():
        return {"error": "grpcio not installed. Run: pip install grpcio grpcio-reflection"}

    import grpc
    import struct

    findings = []

    try:
        channel = _get_channel(host, use_tls=False)

        # If no service/method, try reflection
        targets = []
        if service and method:
            targets.append((service, method))
        elif service:
            try:
                methods = _get_service_methods_via_reflection(channel, service)
                for m in methods:
                    targets.append((service, m["name"]))
            except Exception:
                return {
                    "error": (
                        "Cannot discover methods (reflection disabled). "
                        "Provide both 'service' and 'method' parameters."
                    )
                }
        else:
            try:
                all_services = _list_services_via_reflection(channel)
                for svc_name in all_services:
                    if svc_name == "grpc.reflection.v1alpha.ServerReflection":
                        continue
                    methods = _get_service_methods_via_reflection(channel, svc_name)
                    for m in methods:
                        targets.append((svc_name, m["name"]))
            except Exception:
                return {
                    "error": (
                        "Cannot discover services (reflection disabled). "
                        "Provide 'service' and 'method' parameters."
                    )
                }

        if not targets:
            return {"error": "No methods found to fuzz."}

        # Fuzz payloads: various malformed protobuf messages
        fuzz_payloads = [
            # Empty message
            {"name": "empty_message", "data": b""},
            # Single zero byte
            {"name": "single_zero_byte", "data": b"\x00"},
            # Oversized string field (field 1, wire type 2 = length-delimited)
            {"name": "oversized_string_field", "data": b"\x0a" + bytes([0x80, 0x80, 0x04]) + b"A" * 65536},
            # Negative varint (field 1, wire type 0 = varint, value = -1 as signed)
            {"name": "negative_varint", "data": b"\x08\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01"},
            # Max int64 varint
            {"name": "max_int64", "data": b"\x08\xff\xff\xff\xff\xff\xff\xff\xff\x7f"},
            # Invalid wire type (field 1, wire type 7 which is invalid)
            {"name": "invalid_wire_type", "data": b"\x0f\x00"},
            # Deeply nested message (field 1, length-delimited, nested 50 levels deep)
            {"name": "deeply_nested_message", "data": _build_nested_protobuf(50)},
            # Very deeply nested message (100 levels)
            {"name": "very_deeply_nested_message", "data": _build_nested_protobuf(100)},
            # Truncated length-delimited field (says 100 bytes, only has 5)
            {"name": "truncated_field", "data": b"\x0a\x64ABCDE"},
            # Random bytes
            {"name": "random_bytes", "data": bytes(range(256))},
            # Very large varint field number
            {"name": "huge_field_number", "data": b"\xf8\xff\xff\xff\x0f\x00"},
            # Protobuf with string containing null bytes
            {"name": "null_bytes_in_string", "data": b"\x0a\x0aHello\x00\x00\x00\x00\x00"},
            # Float NaN (field 1, wire type 5 = 32-bit)
            {"name": "float_nan", "data": b"\x0d" + struct.pack("<f", float("nan"))},
            # Float infinity
            {"name": "float_infinity", "data": b"\x0d" + struct.pack("<f", float("inf"))},
            # Oversized message (1MB of 'A')
            {"name": "oversized_message_1mb", "data": b"\x0a" + _encode_varint(1048576) + b"A" * 1048576},
        ]

        for svc_name, meth_name in targets:
            full_method = f"/{svc_name}/{meth_name}"

            for payload in fuzz_payloads:
                try:
                    response = channel.unary_unary(
                        full_method,
                        request_serializer=lambda x: x,
                        response_deserializer=lambda x: x,
                    )(payload["data"], timeout=10)

                    # If we get a successful response to a malformed message, that's notable
                    findings.append({
                        "type": "grpc_fuzz_accepted",
                        "severity": "MEDIUM",
                        "service": svc_name,
                        "method": meth_name,
                        "payload_name": payload["name"],
                        "issue": (
                            f"Server accepted malformed payload '{payload['name']}' "
                            f"on {full_method} without error."
                        ),
                        "response_size": len(response) if response else 0,
                    })

                except grpc.RpcError as e:
                    code = e.code()
                    details = str(e.details()) if e.details() else ""

                    if code == grpc.StatusCode.INTERNAL:
                        # Server crashed or panicked
                        findings.append({
                            "type": "grpc_fuzz_crash",
                            "severity": "HIGH",
                            "service": svc_name,
                            "method": meth_name,
                            "payload_name": payload["name"],
                            "issue": (
                                f"Server returned INTERNAL error for payload '{payload['name']}' "
                                f"on {full_method}. This may indicate a crash or panic."
                            ),
                            "grpc_code": code.name,
                            "details": details[:500],
                        })
                    elif code == grpc.StatusCode.UNKNOWN:
                        findings.append({
                            "type": "grpc_fuzz_unknown_error",
                            "severity": "MEDIUM",
                            "service": svc_name,
                            "method": meth_name,
                            "payload_name": payload["name"],
                            "issue": (
                                f"Server returned UNKNOWN error for payload '{payload['name']}' "
                                f"on {full_method}. Unhandled exception in server code."
                            ),
                            "grpc_code": code.name,
                            "details": details[:500],
                        })
                    elif code == grpc.StatusCode.RESOURCE_EXHAUSTED:
                        findings.append({
                            "type": "grpc_fuzz_resource_exhausted",
                            "severity": "MEDIUM",
                            "service": svc_name,
                            "method": meth_name,
                            "payload_name": payload["name"],
                            "issue": (
                                f"Server returned RESOURCE_EXHAUSTED for '{payload['name']}'. "
                                "Message size limits may not be properly configured."
                            ),
                            "grpc_code": code.name,
                            "details": details[:500],
                        })
                    elif code == grpc.StatusCode.DEADLINE_EXCEEDED:
                        findings.append({
                            "type": "grpc_fuzz_timeout",
                            "severity": "HIGH",
                            "service": svc_name,
                            "method": meth_name,
                            "payload_name": payload["name"],
                            "issue": (
                                f"Server timed out processing '{payload['name']}' on {full_method}. "
                                "Malformed input may cause infinite loops or excessive processing."
                            ),
                            "grpc_code": code.name,
                        })
                    # INVALID_ARGUMENT and UNIMPLEMENTED are expected, skip them

                except Exception as e:
                    findings.append({
                        "type": "grpc_fuzz_exception",
                        "severity": "MEDIUM",
                        "service": svc_name,
                        "method": meth_name,
                        "payload_name": payload["name"],
                        "error": str(e)[:500],
                    })

        channel.close()

    except Exception as e:
        return {"error": f"Fuzz test failed: {str(e)}"}

    return {
        "findings": findings,
        "finding_count": len(findings),
        "methods_fuzzed": len(targets),
        "payloads_per_method": len(fuzz_payloads),
        "total_requests": len(targets) * len(fuzz_payloads),
    }


def grpc_plaintext_test(host: str) -> dict:
    """Check if gRPC server accepts plaintext (non-TLS) connections."""
    if not _check_grpc_installed():
        return {"error": "grpcio not installed. Run: pip install grpcio grpcio-reflection"}

    import grpc

    results = {
        "plaintext_accepted": False,
        "tls_accepted": False,
    }

    # Test plaintext connection
    try:
        channel = grpc.insecure_channel(host)
        # Send an HTTP/2 health check or try reflection to verify connectivity
        try:
            services = _list_services_via_reflection(channel)
            results["plaintext_accepted"] = True
            results["plaintext_services"] = services
        except grpc.RpcError as e:
            code = e.code()
            if code == grpc.StatusCode.UNIMPLEMENTED:
                # Server responded but reflection is off - still means plaintext works
                results["plaintext_accepted"] = True
                results["plaintext_note"] = "Connection accepted (reflection disabled)"
            elif code == grpc.StatusCode.UNAVAILABLE:
                results["plaintext_accepted"] = False
            else:
                # Got some other response - server is listening on plaintext
                results["plaintext_accepted"] = True
                results["plaintext_note"] = f"Server responded with: {code.name}"
        channel.close()
    except Exception as e:
        results["plaintext_error"] = str(e)

    # Test TLS connection
    try:
        credentials = grpc.ssl_channel_credentials()
        channel = grpc.secure_channel(host, credentials)
        try:
            services = _list_services_via_reflection(channel)
            results["tls_accepted"] = True
            results["tls_services"] = services
        except grpc.RpcError as e:
            code = e.code()
            if code == grpc.StatusCode.UNAVAILABLE:
                results["tls_accepted"] = False
            elif code == grpc.StatusCode.UNIMPLEMENTED:
                results["tls_accepted"] = True
                results["tls_note"] = "Connection accepted (reflection disabled)"
            else:
                results["tls_accepted"] = True
                results["tls_note"] = f"Server responded with: {code.name}"
        channel.close()
    except Exception as e:
        results["tls_error"] = str(e)

    # Determine findings
    findings = []

    if results["plaintext_accepted"]:
        severity = "HIGH"
        issue = "gRPC server accepts plaintext (non-TLS) connections."
        if results["tls_accepted"]:
            issue += " Server also accepts TLS, but plaintext should be disabled in production."
        else:
            severity = "CRITICAL"
            issue += " Server does NOT support TLS at all. All traffic including credentials is unencrypted."

        findings.append({
            "type": "grpc_plaintext",
            "severity": severity,
            "issue": issue,
        })

    if not results["plaintext_accepted"] and not results["tls_accepted"]:
        return {
            "error": f"Cannot connect to {host} on either plaintext or TLS.",
            "details": results,
        }

    results["findings"] = findings
    results["finding_count"] = len(findings)
    return results


def _build_nested_protobuf(depth):
    """Build a deeply nested protobuf message for fuzzing."""
    # Start with innermost: field 1, varint, value 1
    msg = b"\x08\x01"
    for _ in range(depth):
        # Wrap in field 1, length-delimited (wire type 2)
        length = len(msg)
        msg = b"\x0a" + _encode_varint(length) + msg
    return msg


def _encode_varint(value):
    """Encode an integer as a protobuf varint."""
    result = bytearray()
    while value > 0x7F:
        result.append((value & 0x7F) | 0x80)
        value >>= 7
    result.append(value & 0x7F)
    return bytes(result)


GRPC_TOOL_HANDLERS = {
    "grpc_reflection_test": grpc_reflection_test,
    "grpc_auth_test": grpc_auth_test,
    "grpc_fuzz": grpc_fuzz,
    "grpc_plaintext_test": grpc_plaintext_test,
}
