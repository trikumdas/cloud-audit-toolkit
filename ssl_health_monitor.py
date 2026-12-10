#!/usr/bin/env python3
"""
SSL/TLS Certificate Expiry & Endpoint Health Monitor
Checks HTTPS endpoints for certificate expiration, TLS protocol version,
HTTP status code, and response latency using Python's standard library.
"""

import argparse
import json
import socket
import ssl
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from urllib.parse import urlparse


def normalize_url(target: str) -> tuple[str, str, int]:
    """Ensure target has https:// scheme and extract (full_url, hostname, port)."""
    if not target.startswith(("http://", "https://")):
        target = f"https://{target}"
    parsed = urlparse(target)
    hostname = parsed.hostname or target
    port = parsed.port or 443
    return target, hostname, port


def inspect_ssl_certificate(hostname: str, port: int, timeout: float) -> dict:
    """Connect over TLS and extract certificate expiration, issuer, and TLS version."""
    context = ssl.create_default_context()
    try:
        with (
            socket.create_connection((hostname, port), timeout=timeout) as raw_sock,
            context.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock,
        ):
            cert = tls_sock.getpeercert()
            tls_version = tls_sock.version() or "Unknown"

        not_after_raw = cert.get("notAfter", "")
        expires_at = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=UTC
        )
        days_remaining = (expires_at - datetime.now(UTC)).days

        issuer_fields = dict(item[0] for item in cert.get("issuer", ()))
        issuer = issuer_fields.get("organizationName") or issuer_fields.get(
            "commonName", "Unknown"
        )

        return {
            "ssl_valid": True,
            "days_remaining": days_remaining,
            "expires_on": expires_at.strftime("%Y-%m-%d"),
            "tls_version": tls_version,
            "issuer": issuer,
            "ssl_error": None,
        }
    except ssl.SSLCertVerificationError as exc:
        return {
            "ssl_valid": False,
            "days_remaining": -1,
            "expires_on": "Invalid/Expired",
            "tls_version": "-",
            "issuer": "-",
            "ssl_error": exc.verify_message or str(exc),
        }
    except (ssl.SSLError, OSError) as exc:
        return {
            "ssl_valid": False,
            "days_remaining": -1,
            "expires_on": "-",
            "tls_version": "-",
            "issuer": "-",
            "ssl_error": str(exc),
        }


def inspect_http_endpoint(url: str, timeout: float) -> dict:
    """Measure HTTP status code and response time in milliseconds."""
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "CloudAuditToolkit-HealthCheck/1.0"},
        method="GET",
    )
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            latency_ms = round((time.perf_counter() - start) * 1000, 1)
            return {"http_status": resp.status, "latency_ms": latency_ms, "http_error": None}
    except urllib.error.HTTPError as exc:
        latency_ms = round((time.perf_counter() - start) * 1000, 1)
        return {"http_status": exc.code, "latency_ms": latency_ms, "http_error": exc.reason}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        latency_ms = round((time.perf_counter() - start) * 1000, 1)
        return {"http_status": 0, "latency_ms": latency_ms, "http_error": str(exc)}


def check_target(target: str, warn_days: int, crit_days: int, timeout: float) -> dict:
    url, hostname, port = normalize_url(target)
    ssl_info = inspect_ssl_certificate(hostname, port, timeout)
    http_info = inspect_http_endpoint(url, timeout)

    # Determine overall health status
    if (
        not ssl_info["ssl_valid"]
        or ssl_info["days_remaining"] <= crit_days
        or http_info["http_status"] == 0
        or http_info["http_status"] >= 500
    ):
        severity = "CRITICAL"
    elif ssl_info["days_remaining"] <= warn_days or http_info["http_status"] >= 400:
        severity = "WARNING"
    else:
        severity = "OK"

    note = ssl_info["ssl_error"] or http_info["http_error"] or "Healthy"

    return {
        "endpoint": url,
        "severity": severity,
        "http_status": http_info["http_status"],
        "latency_ms": http_info["latency_ms"],
        "days_remaining": ssl_info["days_remaining"],
        "expires_on": ssl_info["expires_on"],
        "tls_version": ssl_info["tls_version"],
        "issuer": ssl_info["issuer"],
        "note": note,
    }


def render_markdown(results: list[dict], warn_days: int) -> str:
    now_utc = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        "# SSL/TLS & Endpoint Health Report",
        "",
        f"- **Checked At:** {now_utc}",
        f"- **Expiry Warning Threshold:** <= {warn_days} days",
        "",
        "| Status | Endpoint | HTTP | Latency | SSL Days Left | Expires On | TLS | Issuer | Note |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- | :--- |",
    ]
    for r in results:
        days_str = str(r["days_remaining"]) if r["days_remaining"] >= 0 else "ERR"
        http_str = str(r["http_status"]) if r["http_status"] > 0 else "DOWN"
        lines.append(
            f"| **{r['severity']}** | `{r['endpoint']}` | {http_str} | {r['latency_ms']} ms | "
            f"{days_str} | {r['expires_on']} | {r['tls_version']} | {r['issuer']} | {r['note']} |"
        )
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Check SSL/TLS certificate expiry and HTTP latency for web endpoints."
    )
    parser.add_argument(
        "targets",
        nargs="+",
        help="One or more domains or URLs (e.g., github.com https://api.example.com)",
    )
    parser.add_argument(
        "--warn-days",
        type=int,
        default=30,
        help="Flag WARNING if SSL expires within N days (default: 30)",
    )
    parser.add_argument(
        "--crit-days",
        type=int,
        default=7,
        help="Flag CRITICAL if SSL expires within N days (default: 7)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=8.0,
        help="Connection timeout in seconds (default: 8.0)",
    )
    parser.add_argument(
        "--format",
        choices=["markdown", "json"],
        default="markdown",
        help="Output format (default: markdown)",
    )
    args = parser.parse_args()

    results = [
        check_target(t, args.warn_days, args.crit_days, args.timeout)
        for t in args.targets
    ]

    if args.format == "json":
        print(json.dumps(results, indent=2))
    else:
        print(render_markdown(results, args.warn_days))


if __name__ == "__main__":
    main()
