from __future__ import annotations

import json
import ssl
import socket

_WEAK_CIPHERS = {"RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "anon"}


async def scan_tls(hostname: str, port: int = 443) -> str:
    from src.tools.scope import is_dry_run

    if is_dry_run():
        return json.dumps({"dry_run": True, "would_scan": f"{hostname}:{port}"})

    results = {
        "hostname": hostname,
        "port": port,
        "issues": [],
    }

    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        with socket.create_connection((hostname, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                results["protocol"] = ssock.version()
                results["cipher"] = ssock.cipher()
                cert = ssock.getpeercert(binary_form=False)
                if cert:
                    results["subject"] = dict(x[0] for x in cert.get("subject", ()))
                    results["issuer"] = dict(x[0] for x in cert.get("issuer", ()))
                    results["not_before"] = cert.get("notBefore")
                    results["not_after"] = cert.get("notAfter")
                    results["san"] = [
                        entry[1] for entry in cert.get("subjectAltName", ())
                    ]
    except ssl.SSLError as e:
        results["ssl_error"] = str(e)
    except (socket.error, OSError) as e:
        results["connection_error"] = str(e)
        lines = [f"## TLS Scan: {hostname}:{port}\n"]
        lines.append(f"Connection failed: {e}")
        return "\n".join(lines)

    for proto_name, max_version in [("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)]:
        try:
            ctx_weak = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx_weak.check_hostname = False
            ctx_weak.verify_mode = ssl.CERT_NONE
            ctx_weak.minimum_version = max_version
            ctx_weak.maximum_version = max_version
            with socket.create_connection((hostname, port), timeout=5) as sock:
                with ctx_weak.wrap_socket(sock, server_hostname=hostname):
                    results["issues"].append(f"Server supports {proto_name} (deprecated)")
        except (ssl.SSLError, socket.error, OSError):
            pass

    try:
        ctx_verify = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with ctx_verify.wrap_socket(sock, server_hostname=hostname):
                results["cert_valid"] = True
    except ssl.SSLCertVerificationError as e:
        results["cert_valid"] = False
        results["issues"].append(f"Certificate validation failed: {e}")
    except (socket.error, OSError):
        pass

    cipher = results.get("cipher")
    if cipher:
        cipher_name = cipher[0] if isinstance(cipher, tuple) else str(cipher)
        for weak in _WEAK_CIPHERS:
            if weak.upper() in cipher_name.upper():
                results["issues"].append(f"Weak cipher in use: {cipher_name}")
                break

    lines = [f"## TLS Scan: {hostname}:{port}\n"]
    lines.append(f"Protocol: {results.get('protocol', 'unknown')}")
    if cipher:
        lines.append(f"Cipher: {cipher[0]} ({cipher[2]}-bit)" if isinstance(cipher, tuple) else f"Cipher: {cipher}")
    lines.append(f"Certificate valid: {'yes' if results.get('cert_valid') else 'no'}")

    if results.get("subject"):
        lines.append(f"Subject: {results['subject']}")
    if results.get("issuer"):
        lines.append(f"Issuer: {results['issuer']}")
    if results.get("not_after"):
        lines.append(f"Expires: {results['not_after']}")
    if results.get("san"):
        lines.append(f"SANs: {', '.join(results['san'][:20])}")

    if results["issues"]:
        lines.append(f"\n### Issues ({len(results['issues'])})\n")
        for issue in results["issues"]:
            lines.append(f"- {issue}")
    else:
        lines.append("\nNo TLS issues found.")

    return "\n".join(lines)
