#!/usr/bin/env python3
"""Passive subdomain enumeration through Shodan CTL."""

from __future__ import annotations

import argparse
import concurrent.futures
import ctypes
import datetime as dt
import email.utils
import gzip
import http.client
import json
import math
import multiprocessing
import multiprocessing.connection
import os
import random
import re
import shutil
import socket
import ssl
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Iterable


DOMAIN_API_URL = "https://ctl.shodan.io/api/v1/domain/{domain}"
HOSTNAMES_API_URL = "https://ctl.shodan.io/api/v1/domain/{domain}/hostnames"
CERT_API_URL = "https://ctl.shodan.io/api/v1/cert/{sha256}"
CERTSPOTTER_API_URL = (
    "https://api.certspotter.com/v1/issuances"
    "?domain={domain}&include_subdomains=true&expand=dns_names"
)
ANUBIS_API_URL = "https://anubisdb.com/anubis/subdomains/{domain}"
HACKERTARGET_API_URL = "https://api.hackertarget.com/hostsearch/?q={domain}"
CRTSH_API_URL = "https://crt.sh/?q=%25.{domain}&output=json"
API_URL = HOSTNAMES_API_URL  # Backwards-compatible name for integrations.
FALLBACK_SOURCES = ("shodan", "certspotter", "anubis", "hackertarget", "crtsh")
SOURCE_CHOICES = ("auto", *FALLBACK_SOURCES)
SOURCE_LABELS = {
    "shodan": "Shodan CTL",
    "certspotter": "CertSpotter",
    "anubis": "AnubisDB",
    "hackertarget": "HackerTarget",
    "crtsh": "crt.sh",
}
AUTO_PRIMARY_TIMEOUT_CAP = 6.0
__version__ = "1.2.0"
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)
STD_OUTPUT_HANDLE = -11
STD_ERROR_HANDLE = -12
ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
BANNER = r"""
 ██▀███  ▓█████  ▄████▄   ▒█████   ███▄    █   ██████    ████     █████    ████   ▒██   ██▒
▓██ ▒ ██▒▓█   ▀ ▒██▀ ▀█  ▒██▒  ██▒ ██ ▀█   █ ▒██    ▒  ░░███   ███░░░███ ░░███   ▒▒ █ █ ▒░
▓██ ░▄█ ▒▒███   ▒▓█    ▄ ▒██░  ██▒▓██  ▀█ ██▒░ ▓██▄      ░███  ███   ░░███ ░███   ░░  █   ░
▒██▀▀█▄  ▒▓█  ▄ ▒▓▓▄ ▄██▒▒██   ██░▓██▒  ▐▌██▒  ▒   ██▒   ░███ ░███    ░███ ░███    ░ █ █ ▒
░██▓ ▒██▒░▒████▒▒ ▓███▀ ░░ ████▓▒░▒██░   ▓██░▒██████▒▒   ░███ ░███    ░███ ░███   ▒██▒ ▒██▒
░ ▒▓ ░▒▓░░░ ▒░ ░░ ░▒ ▒  ░░ ▒░▒░▒░ ░ ▒░   ▒ ▒ ▒ ▒▓▒ ▒ ░   ░███ ░░███   ███  ░███   ▒▒ ░ ░▓ ░
  ░▒ ░ ▒░ ░ ░  ░  ░  ▒     ░ ▒ ▒░ ░ ░░   ░ ▒░░ ░▒  ░ ░   █████ ░░░█████░   █████  ░░   ░▒ ░
  ░░   ░    ░   ░        ░ ░ ░ ▒     ░   ░ ░ ░  ░  ░    ░░░░░    ░░░░░░   ░░░░░    ░    ░
   ░        ░  ░░ ░          ░ ░           ░       ░                       ░    ░
                ░
"""


def _enable_windows_ansi() -> None:
    """Enable ANSI escape processing on Windows consoles without invoking a shell."""
    if os.name != "nt":
        return
    try:
        kernel32 = ctypes.windll.kernel32
        for handle_id in (STD_OUTPUT_HANDLE, STD_ERROR_HANDLE):
            handle = kernel32.GetStdHandle(handle_id)
            if not handle or handle == -1:
                continue
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING)
    except (AttributeError, OSError):
        pass


def print_banner(no_color: bool = False) -> None:
    use_color = not no_color and color_enabled(stream=sys.stderr)
    if os.name == "nt":
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8")
        if use_color:
            _enable_windows_ansi()
    if use_color:
        print(f"\033[1;31m{BANNER}\033[0m", file=sys.stderr)
    else:
        print(BANNER, file=sys.stderr)


def normalize_domain(value: str) -> str:
    domain = value.strip().rstrip(".").lower()
    if not domain or "://" in domain or "/" in domain:
        raise ValueError(f"invalid domain: {value!r}")

    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"invalid domain: {value!r}") from exc

    labels = domain.split(".")
    if len(domain) > 253 or len(labels) < 2 or any(not LABEL_RE.fullmatch(label) for label in labels):
        raise ValueError(f"invalid domain: {value!r}")
    return domain


def normalize_hostname(value: str, domain: str) -> str:
    """Validate and normalize a hostname returned for a requested domain."""
    candidate = value.strip()
    if candidate.startswith("*."):
        candidate = candidate[2:]
    try:
        hostname = normalize_domain(candidate)
    except ValueError as exc:
        raise ValueError(f"invalid hostname returned by CTL: {value!r}") from exc
    if hostname != domain and not hostname.endswith(f".{domain}"):
        raise ValueError(f"hostname returned outside {domain}: {value!r}")
    return hostname


def filter_hostnames(items: Iterable[str], domain: str) -> tuple[list[str], int]:
    """Return sorted valid in-scope hostnames and count of skipped invalid/out-of-scope entries."""
    valid: set[str] = set()
    skipped = 0
    for item in items:
        try:
            valid.add(normalize_hostname(item, domain))
        except ValueError:
            skipped += 1
    return sorted(valid), skipped


class _NonRetryableResponseError(ValueError):
    """Response failure that will not improve on immediate retry (e.g., cached empty body)."""


def _get_header_ci(headers: object, name: str) -> str | None:
    if headers is None:
        return None
    if hasattr(headers, "get"):
        value = headers.get(name)
        if isinstance(value, str):
            return value
    if hasattr(headers, "items"):
        target = name.lower()
        for key, value in headers.items():
            if isinstance(key, str) and key.lower() == target and isinstance(value, str):
                return value
    return None


def _fetch_shodan_raw_hostnames(domain: str, timeout: float, retries: int) -> list[str]:
    payload = fetch_json(
        HOSTNAMES_API_URL.format(domain=domain), timeout=timeout, retries=retries
    )
    if not isinstance(payload, list) or not all(isinstance(item, str) for item in payload):
        raise RuntimeError(f"could not query {domain}: unexpected API response")
    return payload


def _fetch_certspotter_raw_hostnames(domain: str, timeout: float, retries: int) -> list[str]:
    payload = fetch_json(
        CERTSPOTTER_API_URL.format(domain=domain), timeout=timeout, retries=retries
    )
    if not isinstance(payload, list):
        raise RuntimeError(f"could not query {domain} via CertSpotter: unexpected API response")
    names: list[str] = []
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        dns_names = entry.get("dns_names")
        if isinstance(dns_names, list):
            names.extend(item for item in dns_names if isinstance(item, str))
    return names


def _fetch_anubis_raw_hostnames(domain: str, timeout: float, retries: int) -> list[str]:
    payload = fetch_json(
        ANUBIS_API_URL.format(domain=domain), timeout=timeout, retries=retries
    )
    if not isinstance(payload, list) or not all(isinstance(item, str) for item in payload):
        raise RuntimeError(f"could not query {domain} via AnubisDB: unexpected API response")
    return payload


def _fetch_hackertarget_raw_hostnames(domain: str, timeout: float, retries: int) -> list[str]:
    text = fetch_text(
        HACKERTARGET_API_URL.format(domain=domain),
        timeout=timeout,
        retries=retries,
        accept="text/plain",
    )
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return []
    first_lower = lines[0].lower()
    if "," not in lines[0] and (
        first_lower.startswith("error")
        or "api count exceeded" in first_lower
        or "invalid" in first_lower
    ):
        raise RuntimeError(f"could not query {domain} via HackerTarget: {lines[0]}")
    if len(lines) == 1 and "," not in lines[0] and "no dns" in first_lower:
        return []
    return [line.split(",", 1)[0].strip() for line in lines if "," in line]


def _fetch_crtsh_raw_hostnames(domain: str, timeout: float, retries: int) -> list[str]:
    payload = fetch_json(
        CRTSH_API_URL.format(domain=domain), timeout=timeout, retries=retries
    )
    if not isinstance(payload, list):
        raise RuntimeError(f"could not query {domain} via crt.sh: unexpected API response")
    names: list[str] = []
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        for key in ("name_value", "common_name"):
            value = entry.get(key)
            if isinstance(value, str):
                names.extend(part.strip() for part in value.splitlines() if part.strip())
    return names


HOSTNAME_FETCHERS = {
    "shodan": _fetch_shodan_raw_hostnames,
    "certspotter": _fetch_certspotter_raw_hostnames,
    "anubis": _fetch_anubis_raw_hostnames,
    "hackertarget": _fetch_hackertarget_raw_hostnames,
    "crtsh": _fetch_crtsh_raw_hostnames,
}


def fetch_hostnames(
    domain: str,
    timeout: float,
    retries: int,
    skipped: list[int] | None = None,
    source: str = "auto",
    source_order: tuple[str, ...] | None = None,
    used_source: list[str] | None = None,
    fallback_errors: list[tuple[str, str]] | None = None,
) -> list[str]:
    if source == "auto":
        candidates = source_order or FALLBACK_SOURCES
    elif source in HOSTNAME_FETCHERS:
        candidates = (source,)
    else:
        raise ValueError(f"unsupported source: {source!r}")

    failures: list[tuple[str, str]] = []
    for index, candidate in enumerate(candidates):
        is_last = index == len(candidates) - 1
        candidate_retries = retries if (source != "auto" or is_last) else 0
        candidate_timeout = (
            min(timeout, AUTO_PRIMARY_TIMEOUT_CAP)
            if (source == "auto" and not is_last)
            else timeout
        )
        try:
            raw_items = HOSTNAME_FETCHERS[candidate](
                domain, candidate_timeout, candidate_retries
            )
        except RuntimeError as exc:
            failures.append((candidate, str(exc)))
            if fallback_errors is not None:
                fallback_errors.append((candidate, str(exc)))
            continue
        hostnames, skipped_count = filter_hostnames(raw_items, domain)
        if skipped is not None:
            skipped.append(skipped_count)
        if used_source is not None:
            used_source.append(candidate)
        return hostnames

    if len(failures) == 1:
        raise RuntimeError(failures[0][1])
    summary = "; ".join(f"{SOURCE_LABELS[name]}: {err}" for name, err in failures)
    raise RuntimeError(f"all passive sources failed for {domain} ({summary})")


def retry_delay(error: Exception, attempt: int) -> float:
    """Return a bounded retry delay, honoring numeric or HTTP-date Retry-After values."""
    if isinstance(error, urllib.error.HTTPError):
        retry_after = error.headers.get("Retry-After") if error.headers else None
        if retry_after:
            try:
                seconds = float(retry_after)
                if math.isfinite(seconds):
                    return min(60.0, max(0.0, seconds))
            except ValueError:
                try:
                    retry_at = email.utils.parsedate_to_datetime(retry_after)
                    if retry_at is not None:
                        if retry_at.tzinfo is None:
                            retry_at = retry_at.replace(tzinfo=dt.timezone.utc)
                        return min(
                            60.0,
                            max(0.0, (retry_at - dt.datetime.now(dt.timezone.utc)).total_seconds()),
                        )
                except (TypeError, ValueError):
                    pass
    base = min(float(2**attempt), 30.0)
    return base + random.uniform(0.0, min(1.0, base * 0.1))  # nosec B311


def retryable_http_error(error: urllib.error.HTTPError) -> bool:
    return error.code in {408, 425, 429} or 500 <= error.code <= 599


def _read_response_text(response: object) -> str:
    raw = response.read()
    headers = getattr(response, "headers", None)
    encoding = _get_header_ci(headers, "Content-Encoding")
    if isinstance(encoding, str) and encoding.lower() == "gzip" and raw:
        raw = gzip.decompress(raw)
    if not raw or not raw.strip():
        status = getattr(response, "status", 200)
        cf_cache = _get_header_ci(headers, "cf-cache-status")
        if isinstance(cf_cache, str) and cf_cache.upper() == "HIT":
            raise _NonRetryableResponseError(
                f"empty cached response body (HTTP {status}, cf-cache-status: HIT)"
            )
        raise ValueError(f"empty response body (HTTP {status})")
    return raw.decode("utf-8")


def fetch_text(
    url: str,
    timeout: float,
    retries: int,
    accept: str = "text/plain",
) -> str:
    """Fetch and decode one UTF-8 response with the shared retry policy."""
    request = urllib.request.Request(
        url,
        headers={
            "Accept": accept,
            "Accept-Encoding": "gzip",
            "User-Agent": f"shodan-domain-recon/{__version__}",
        },
    )
    last_error: Exception | None = None

    for attempt in range(retries + 1):
        try:
            # URLs are assembled only from validated domains or SHA-256 hashes.
            with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310
                return _read_response_text(response)
        except urllib.error.HTTPError as exc:
            last_error = exc
            should_retry = attempt < retries and retryable_http_error(exc)
            delay = retry_delay(exc, attempt) if should_retry else 0.0
            exc.close()
            if not should_retry:
                break
            time.sleep(delay)
        except _NonRetryableResponseError as exc:
            last_error = exc
            break
        except (OSError, http.client.HTTPException, ValueError) as exc:
            last_error = exc
            if attempt < retries:
                time.sleep(retry_delay(exc, attempt))

    raise RuntimeError(f"could not query {url}: {last_error}")


def fetch_json(url: str, timeout: float, retries: int) -> object:
    """Fetch and decode one JSON response with the shared retry policy."""
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "Accept-Encoding": "gzip",
            "User-Agent": f"shodan-domain-recon/{__version__}",
        },
    )
    last_error: Exception | None = None

    for attempt in range(retries + 1):
        try:
            # URLs are assembled only from validated domains or SHA-256 hashes.
            with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310
                payload = json.loads(_read_response_text(response))
            return payload
        except urllib.error.HTTPError as exc:
            last_error = exc
            should_retry = attempt < retries and retryable_http_error(exc)
            delay = retry_delay(exc, attempt) if should_retry else 0.0
            exc.close()
            if not should_retry:
                break
            time.sleep(delay)
        except _NonRetryableResponseError as exc:
            last_error = exc
            break
        except (OSError, http.client.HTTPException, ValueError) as exc:
            last_error = exc
            if attempt < retries:
                time.sleep(retry_delay(exc, attempt))

    raise RuntimeError(f"could not query {url}: {last_error}")


def _certificate_hash(item: object) -> str | None:
    if isinstance(item, str):
        candidate = item.strip().lower()
    elif isinstance(item, dict):
        candidate = next(
            (
                str(item[key]).strip().lower()
                for key in ("sha256", "sha-256", "hash", "id")
                if item.get(key)
            ),
            "",
        )
    else:
        candidate = ""
    return candidate if SHA256_RE.fullmatch(candidate) else None


def fetch_certificate_hashes(domain: str, timeout: float, retries: int) -> list[str]:
    payload = fetch_json(
        DOMAIN_API_URL.format(domain=domain), timeout=timeout, retries=retries
    )
    items: object = payload
    if isinstance(payload, dict):
        for key in ("certificates", "hashes", "data", "results"):
            if isinstance(payload.get(key), list):
                items = payload[key]
                break
    if not isinstance(items, list):
        raise RuntimeError(f"could not query certificates for {domain}: unexpected API response")
    return sorted({certificate_hash for item in items if (certificate_hash := _certificate_hash(item))})


def fetch_certificate(sha256: str, timeout: float, retries: int) -> object:
    if not SHA256_RE.fullmatch(sha256):
        raise ValueError("invalid certificate SHA-256")
    return fetch_json(CERT_API_URL.format(sha256=sha256.lower()), timeout=timeout, retries=retries)


def resolve_hostname(hostname: str) -> list[str]:
    try:
        addresses = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except OSError:
        return []
    return sorted({address[4][0] for address in addresses})


def probe_hostname(
    hostname: str, timeout: float, ips: list[str] | None = None
) -> list[int]:
    """Return reachable web ports; this is opt-in because it makes network probes."""
    targets = ips if ips else [hostname]
    reachable_ports = []
    for port in (443, 80):
        for target in targets:
            try:
                with socket.create_connection((target, port), timeout=timeout):
                    reachable_ports.append(port)
                    break
            except (OSError, TimeoutError):
                continue
    return reachable_ports


def _build_http_opener(insecure: bool = False) -> urllib.request.OpenerDirector:
    if not insecure:
        return urllib.request.build_opener(NoRedirectHandler)
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return urllib.request.build_opener(
        NoRedirectHandler, urllib.request.HTTPSHandler(context=context)
    )


def probe_http_services(
    hostname: str,
    ports: list[int],
    timeout: float,
    insecure: bool = False,
    tls_errors: dict[str, str] | None = None,
) -> dict[str, int]:
    """Return HTTP status codes for reachable HTTPS/HTTP services."""
    statuses: dict[str, int] = {}
    if not ports:
        return statuses
    # Do not follow redirects: the destination may be outside the authorized scope.
    opener = _build_http_opener(insecure=insecure)
    for port in ports:
        scheme = "https" if port == 443 else "http"
        request = urllib.request.Request(
            f"{scheme}://{hostname}/",
            method="HEAD",
            headers={"User-Agent": f"shodan-domain-recon/{__version__}"},
        )
        try:
            with opener.open(request, timeout=timeout) as response:  # nosec B310
                statuses[scheme] = int(getattr(response, "status", 200))
        except urllib.error.HTTPError as exc:
            # An HTTP error still proves that an HTTP server answered.
            statuses[scheme] = exc.code
            exc.close()
        except urllib.error.URLError as exc:
            if tls_errors is not None and isinstance(exc.reason, ssl.SSLError):
                tls_errors[scheme] = str(exc.reason)
            continue
        except (OSError, http.client.HTTPException, ValueError) as exc:
            if tls_errors is not None and isinstance(exc, ssl.SSLError):
                tls_errors[scheme] = str(exc)
            continue
    return statuses


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def classify_state(ips: list[str], ports: list[int], http: dict[str, int]) -> str:
    if http:
        return "HTTP_REACHABLE"
    if ports:
        return "TCP_REACHABLE"
    if ips:
        return "DNS_ONLY"
    return "STALE"


def summarize_entries(entries: list[dict[str, object]]) -> dict[str, int]:
    states = [str(entry.get("state", "STALE")) for entry in entries]
    return {
        "total": len(entries),
        "dns": sum(state != "STALE" for state in states),
        "tcp": sum(state in {"TCP_REACHABLE", "HTTP_REACHABLE"} for state in states),
        "http": sum(state == "HTTP_REACHABLE" for state in states),
        "stale": sum(state == "STALE" for state in states),
    }


def build_hostname_entry(
    hostname: str,
    ips: list[str],
    ports: list[int],
    http: dict[str, int],
    include_ips: bool,
    resolve: bool,
    probe: bool,
    tls_errors: dict[str, str] | None = None,
) -> dict[str, object]:
    entry: dict[str, object] = {
        "hostname": hostname,
        "ips": ips if include_ips else [],
    }
    if resolve or probe:
        state = classify_state(ips, ports, http)
        entry["state"] = state
        entry["active"] = (
            state in {"TCP_REACHABLE", "HTTP_REACHABLE"}
            if probe
            else bool(ips)
        )
    if probe:
        entry["ports"] = ports
        entry["http"] = http
        if tls_errors:
            entry["tls_error"] = tls_errors.get("https") or next(iter(tls_errors.values()))
    return entry


def check_hostname(
    hostname: str,
    resolve: bool,
    probe: bool,
    timeout: float,
    insecure: bool = False,
) -> dict[str, object]:
    ips = resolve_hostname(hostname) if resolve or probe else []
    ports = probe_hostname(hostname, timeout, ips=ips) if probe and ips else []
    tls_errors: dict[str, str] = {}
    if ports:
        if insecure:
            http = probe_http_services(
                hostname, ports, timeout, insecure=True, tls_errors=tls_errors
            )
        else:
            http = probe_http_services(hostname, ports, timeout, tls_errors=tls_errors)
    else:
        http = {}
    return build_hostname_entry(
        hostname,
        ips,
        ports,
        http,
        resolve,
        resolve,
        probe,
        tls_errors=tls_errors or None,
    )


def report_progress(label: str, completed: int, total: int, enabled: bool) -> None:
    if enabled and (completed == 1 or completed == total or completed % 10 == 0):
        print(f"[+] {label}: {completed}/{total}", file=sys.stderr, flush=True)


def read_domains(values: Iterable[str], input_file: Path | None) -> list[str]:
    candidates = list(values)
    if input_file:
        try:
            candidates.extend(
                line.strip()
                for line in input_file.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.lstrip().startswith("#")
            )
        except OSError as exc:
            raise ValueError(f"could not read {input_file}: {exc}") from exc

    if not candidates:
        raise ValueError("provide at least one domain or use --input")
    return list(dict.fromkeys(normalize_domain(value) for value in candidates))


def format_text(
    results: list[dict[str, object]],
    include_ips: bool,
    include_status: bool = False,
    color: bool = False,
    pretty: bool = False,
    width: int = 120,
) -> str:
    if pretty:
        return format_pretty(results, include_ips, include_status, color, width)

    lines = []
    for result in results:
        domain = str(result["domain"])
        for entry in result["hostnames"]:
            hostname = str(entry["hostname"])
            fields = [domain, hostname]
            if include_ips:
                fields.append(",".join(entry["ips"]))
            if include_status:
                active = bool(entry.get("active"))
                status = str(entry.get("state", "ACTIVE" if active else "INACTIVE"))
                state_colors = {
                    "HTTP_REACHABLE": "1;32",
                    "TCP_REACHABLE": "1;32",
                    "DNS_ONLY": "1;33",
                    "STALE": "2;31",
                    "ACTIVE": "1;32",
                    "INACTIVE": "2;31",
                }
                if color and status in state_colors:
                    status = f"\033[{state_colors[status]}m{status}\033[0m"
                fields.append(status)
            lines.append("\t".join(fields))
    return "\n".join(lines) + ("\n" if lines else "")


def shorten(value: str, width: int) -> str:
    if width <= 0:
        return ""
    if len(value) <= width:
        return value
    if width <= 3:
        return value[:width]
    return value[: width - 3] + "..."


def _format_ip_port(entry: dict[str, object], include_ips: bool) -> str:
    raw_ips = [str(ip) for ip in entry.get("ips", [])] if include_ips else []
    ip_text = ""
    if raw_ips:
        ip_text = raw_ips[0] + (",..." if len(raw_ips) > 1 else "")
    raw_ports = entry.get("ports")
    ports_text = (
        ",".join(str(port) for port in raw_ports)
        if isinstance(raw_ports, list) and raw_ports
        else ""
    )
    if ip_text and ports_text:
        return f"{ip_text}:{ports_text}"
    if ip_text:
        return ip_text
    if ports_text:
        return ports_text
    return "-"


def format_pretty(
    results: list[dict[str, object]],
    include_ips: bool,
    include_status: bool,
    color: bool,
    width: int,
) -> str:
    """Render a fixed-width human table without wrapping long hostnames/IPs."""
    rows: list[tuple[str, str, str, str]] = []
    for result in results:
        domain = str(result["domain"])
        for entry in result["hostnames"]:
            ip_port = _format_ip_port(entry, include_ips)
            status = ""
            if include_status:
                active = bool(entry.get("active"))
                status = str(entry.get("state", "ACTIVE" if active else "INACTIVE"))
            rows.append((domain, str(entry["hostname"]), ip_port, status))

    if not rows:
        return ""

    effective_width = max(40, width)
    separators = 6 if include_status else 4
    state_width = max(len("STATE"), max(len(row[3]) for row in rows)) if include_status else 0
    domain_width = min(24, max(len("DOMAIN"), max(len(row[0]) for row in rows)))
    ip_width = min(38, max(len("IP / PORT"), max(len(row[2]) for row in rows)))
    available = effective_width - separators - state_width
    min_host = 12
    if domain_width + ip_width + min_host > available:
        excess = domain_width + ip_width + min_host - available
        shrink_ip = min(excess, max(0, ip_width - len("IP / PORT")))
        ip_width -= shrink_ip
        excess -= shrink_ip
        shrink_domain = min(excess, max(0, domain_width - len("DOMAIN")))
        domain_width -= shrink_domain
        excess -= shrink_domain
        if excess > 0 and include_status:
            shrink_state = min(excess, max(0, state_width - len("STATE")))
            state_width -= shrink_state
            available = effective_width - separators - state_width
    host_width = max(8, available - domain_width - ip_width)
    if include_status:
        header = (
            f"{'DOMAIN':<{domain_width}}  {'HOSTNAME':<{host_width}}  "
            f"{'IP / PORT':<{ip_width}}  {'STATE':<{state_width}}"
        )
    else:
        header = f"{'DOMAIN':<{domain_width}}  {'HOSTNAME':<{host_width}}  {'IP / PORT':<{ip_width}}"

    lines = [header, "-" * min(effective_width, len(header))]
    state_colors = {
        "HTTP_REACHABLE": "1;32",
        "TCP_REACHABLE": "1;32",
        "DNS_ONLY": "1;33",
        "STALE": "2;31",
        "ACTIVE": "1;32",
        "INACTIVE": "2;31",
    }
    for domain, hostname, ip_port, status in rows:
        fields = [
            shorten(domain, domain_width).ljust(domain_width),
            shorten(hostname, host_width).ljust(host_width),
            shorten(ip_port, ip_width).ljust(ip_width),
        ]
        if include_status:
            visible_status = shorten(status, state_width).ljust(state_width)
            if color and status in state_colors:
                visible_status = f"\033[{state_colors[status]}m{visible_status}\033[0m"
            fields.append(visible_status)
        lines.append("  ".join(fields).rstrip())
    return "\n".join(lines) + "\n"


def color_enabled(force: bool = False, stream: object | None = None) -> bool:
    stream = sys.stdout if stream is None else stream
    return bool(
        "NO_COLOR" not in os.environ
        and (force or (hasattr(stream, "isatty") and stream.isatty()))
    )


def colorize(text: str, code: str, enabled: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if enabled else text


def validate_output_path(path: Path) -> None:
    """Verify early that the output destination can be created and written."""
    if path.exists() and path.is_dir():
        raise ValueError(f"output path is a directory: {path}")
    parent = path.parent if str(path.parent) else Path(".")
    if not parent.exists() or not parent.is_dir():
        raise ValueError(f"output directory does not exist: {parent}")
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=True,
        ):
            pass
    except OSError as exc:
        raise ValueError(f"output path is not writable ({path}): {exc}") from exc


def write_output_atomic(path: Path, content: str) -> None:
    """Replace an output file only after its complete contents are written."""
    parent = path.parent if str(path.parent) else Path(".")
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temporary = Path(handle.name)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            try:
                temporary.unlink()
            except OSError:
                pass


def utc_timestamp() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Enumerate hostnames for one or more domains through Shodan CTL."
    )
    parser.add_argument("domains", nargs="*", metavar="DOMAIN")
    parser.add_argument("-i", "--input", type=Path, help="file containing one domain per line")
    parser.add_argument("-o", "--output", type=Path, help="output file (default: stdout)")
    parser.add_argument("-f", "--format", choices=("txt", "json"), default="txt")
    parser.add_argument(
        "--source",
        choices=SOURCE_CHOICES,
        default="auto",
        help="passive hostname source (default: auto; Shodan CTL with automatic fallbacks)",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="show only hostnames with TCP or HTTP reachability on ports 443/80",
    )
    parser.add_argument("--resolve", action="store_true", help="resolve A/AAAA records for each hostname")
    parser.add_argument(
        "--probe",
        action="store_true",
        help="probe TCP and HTTP(S) on ports 443/80 (opt-in)",
    )
    parser.add_argument(
        "-k",
        "--insecure",
        action="store_true",
        help="skip TLS certificate verification during HTTPS probes (requires --probe or --live)",
    )
    parser.add_argument(
        "--active-only",
        action="store_true",
        help="output only active hostnames (requires --resolve or --probe)",
    )
    parser.add_argument(
        "--status",
        action="store_true",
        help="add reachability state to text output (requires --resolve or --probe)",
    )
    parser.add_argument(
        "--certificates",
        action="store_true",
        help="include matching certificate hashes and CTL certificate data in JSON output",
    )
    color = parser.add_mutually_exclusive_group()
    color.add_argument("--color", action="store_true", help="force color in text status output")
    color.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    parser.add_argument("--workers", type=int, default=10, help="concurrent hostname checks (10)")
    parser.add_argument(
        "--certificate-workers", type=int, default=4,
        help="concurrent certificate detail requests (4)",
    )
    parser.add_argument("--timeout", type=float, default=15, help="HTTP timeout in seconds (15)")
    parser.add_argument(
        "--probe-timeout",
        type=float,
        default=3,
        help="network timeout per probe in seconds (3)",
    )
    parser.add_argument("--retries", type=int, default=2, help="HTTP retries (2)")
    parser.add_argument("--max-hosts", type=int, help="maximum hostnames per domain (default: all)")
    parser.add_argument(
        "--max-certificates", type=int,
        help="maximum certificate details per domain (default: all; requires --certificates to fetch)",
    )
    parser.add_argument(
        "--max-time", type=float,
        help="maximum scan duration in seconds, including DNS and retries (default: unlimited)",
    )
    parser.add_argument("--progress", action="store_true", help="report completed checks on stderr")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def apply_mode(args: argparse.Namespace) -> argparse.Namespace:
    """Expand user-facing modes into the existing low-level switches."""
    if args.live:
        args.resolve = True
        args.probe = True
        args.active_only = True
        args.status = True
    return args


def main(argv: list[str] | None = None) -> int:
    args = apply_mode(build_parser().parse_args(argv))
    timeouts = [args.timeout, args.probe_timeout]
    if args.max_time is not None:
        timeouts.append(args.max_time)
    if args.workers < 1 or args.certificate_workers < 1 or args.retries < 0:
        print(
            "error: workers and certificate-workers must be >= 1 and retries >= 0",
            file=sys.stderr,
        )
        return 2
    if any(not math.isfinite(value) or not 0 < value <= threading.TIMEOUT_MAX for value in timeouts):
        print(
            f"error: timeouts must be finite and > 0, up to {threading.TIMEOUT_MAX:g} seconds",
            file=sys.stderr,
        )
        return 2
    if any(value is not None and value < 1 for value in (args.max_hosts, args.max_certificates)):
        print("error: --max-hosts and --max-certificates must be >= 1", file=sys.stderr)
        return 2
    if args.status and not (args.resolve or args.probe):
        print("error: --status requires --resolve or --probe", file=sys.stderr)
        return 2
    if args.active_only and not (args.resolve or args.probe):
        print("error: --active-only requires --resolve or --probe", file=sys.stderr)
        return 2
    if args.insecure and not args.probe:
        print("error: --insecure requires --probe or --live", file=sys.stderr)
        return 2

    try:
        domains = read_domains(args.domains, args.input)
        if args.output is not None:
            validate_output_path(args.output)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print_banner(args.no_color)
    process = None
    try:
        if args.max_time is None:
            return scan_domains(args, domains)
        # A separate process can stop blocked system DNS calls and all worker threads.
        process = multiprocessing.get_context("spawn").Process(
            target=_scan_process, args=(args, domains)
        )
        process.start()
        remaining = args.max_time
        deadline = time.monotonic() + remaining
        while True:
            # Some platforms cannot represent very large process-wait timeouts.
            process.join(timeout=min(remaining, 3600))
            if not process.is_alive():
                return process.exitcode or 0
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                print(f"error: scan exceeded --max-time {args.max_time:g} seconds", file=sys.stderr)
                return 1
    except KeyboardInterrupt:
        print("error: scan interrupted", file=sys.stderr)
        return 130
    finally:
        if process is not None and process.is_alive():
            process.kill()
            process.join()


def _watch_parent() -> None:
    parent = multiprocessing.parent_process()
    if parent is not None:
        multiprocessing.connection.wait([parent.sentinel])
        # Do not leave probes running if the supervisor is forcibly terminated.
        os._exit(1)


def _scan_process(args: argparse.Namespace, domains: list[str]) -> None:
    threading.Thread(target=_watch_parent, daemon=True).start()
    try:
        raise SystemExit(scan_domains(args, domains))
    except KeyboardInterrupt:
        raise SystemExit(130)


def scan_domains(args: argparse.Namespace, domains: list[str]) -> int:
    results: list[dict[str, object]] = []
    failed = False
    requested_source = getattr(args, "source", "auto")
    auto_order: tuple[str, ...] = FALLBACK_SOURCES
    for domain in domains:
        domain_started = time.monotonic()
        errors: list[str] = []
        timings: dict[str, float] = {}
        print(f"[+] Querying {domain}", file=sys.stderr)
        if args.progress:
            print(f"[+] {domain} CTL hostname index: requesting", file=sys.stderr, flush=True)
        hostname_query_started = time.monotonic()
        skipped_counts: list[int] = []
        used_source_list: list[str] = []
        fallback_errors: list[tuple[str, str]] = []
        try:
            hostnames = fetch_hostnames(
                domain,
                args.timeout,
                args.retries,
                skipped=skipped_counts,
                source=requested_source,
                source_order=auto_order if requested_source == "auto" else None,
                used_source=used_source_list,
                fallback_errors=fallback_errors,
            )
        except TypeError:
            # Compatibility with tests/callers patching fetch_hostnames(domain, timeout, retries).
            hostnames = fetch_hostnames(domain, args.timeout, args.retries)
        except RuntimeError as exc:
            print(f"[-] {exc}", file=sys.stderr)
            failed = True
            errors.append(str(exc))
            timings["hostname_index_seconds"] = round(time.monotonic() - hostname_query_started, 3)
            if args.progress:
                print(
                    f"[!] {domain} CTL hostname index failed after "
                    f"{timings['hostname_index_seconds']:.3f}s",
                    file=sys.stderr,
                    flush=True,
                )
            timings["total_seconds"] = round(time.monotonic() - domain_started, 3)
            results.append({
                "domain": domain,
                "source": SOURCE_LABELS.get(requested_source, "Shodan CTL"),
                "queried_at": utc_timestamp(),
                "complete": False,
                "errors": errors,
                "timings": timings,
                "hostnames": [],
            })
            continue
        source_key = (
            used_source_list[0]
            if used_source_list
            else (requested_source if requested_source in SOURCE_LABELS else "shodan")
        )
        source_label = SOURCE_LABELS.get(source_key, "Shodan CTL")
        if fallback_errors:
            failed_names = ", ".join(SOURCE_LABELS[name] for name, _ in fallback_errors)
            print(
                f"[!] {failed_names} unavailable for {domain}; using {source_label}",
                file=sys.stderr,
            )
            if requested_source == "auto":
                # Keep healthy sources ahead of sources that just failed for remaining domains.
                failed_set = {name for name, _ in fallback_errors}
                auto_order = tuple(
                    [name for name in auto_order if name not in failed_set]
                    + [name for name in auto_order if name in failed_set]
                )
        timings["hostname_index_seconds"] = round(time.monotonic() - hostname_query_started, 3)
        skipped_hostnames = skipped_counts[0] if skipped_counts else 0
        if skipped_hostnames:
            print(
                f"[!] Skipped {skipped_hostnames} invalid or out-of-scope hostnames for {domain}",
                file=sys.stderr,
            )
        if args.progress:
            print(
                f"[+] {domain} {source_label} hostname index: {len(hostnames)} names in "
                f"{timings['hostname_index_seconds']:.3f}s",
                file=sys.stderr,
                flush=True,
            )

        discovered_hostnames = len(hostnames)
        truncated_hostnames = False
        if args.max_hosts is not None and len(hostnames) > args.max_hosts:
            print(
                f"[!] Limiting {domain} to {args.max_hosts} of {len(hostnames)} hostnames",
                file=sys.stderr,
            )
            hostnames = hostnames[:args.max_hosts]
            truncated_hostnames = True

        hostname_checks_started = time.monotonic()
        if (args.resolve or args.probe) and hostnames:
            entries_by_hostname = {}
            with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
                futures = {
                    executor.submit(
                        check_hostname,
                        hostname,
                        args.resolve,
                        args.probe,
                        args.probe_timeout,
                        args.insecure,
                    ): hostname
                    for hostname in hostnames
                }
                for completed, future in enumerate(concurrent.futures.as_completed(futures), 1):
                    hostname = futures[future]
                    try:
                        entries_by_hostname[hostname] = future.result()
                    except Exception as exc:
                        message = f"hostname {hostname}: {exc}"
                        print(f"[!] Could not check {message}", file=sys.stderr)
                        errors.append(message)
                        failed = True
                        entries_by_hostname[hostname] = build_hostname_entry(
                            hostname, [], [], {}, args.resolve, args.resolve, args.probe
                        )
                    report_progress(
                        f"{domain} hostnames", completed, len(hostnames), args.progress
                    )
            all_hostname_entries = [entries_by_hostname[hostname] for hostname in hostnames]
        else:
            all_hostname_entries = [
                build_hostname_entry(hostname, [], [], {}, args.resolve, args.resolve, args.probe)
                for hostname in hostnames
            ]
        timings["hostname_checks_seconds"] = round(time.monotonic() - hostname_checks_started, 3)
        summary = summarize_entries(all_hostname_entries)
        active_count = sum(1 for entry in all_hostname_entries if entry.get("active"))
        hostname_entries = (
            [entry for entry in all_hostname_entries if entry.get("active")]
            if args.active_only
            else all_hostname_entries
        )
        result: dict[str, object] = {
            "domain": domain,
            "source": source_label,
            "queried_at": utc_timestamp(),
            "complete": True,
            "discovered_hostnames": discovered_hostnames,
            "truncated": truncated_hostnames,
            "errors": errors,
            "timings": timings,
            "hostnames": hostname_entries,
        }
        if skipped_hostnames:
            result["skipped_hostnames"] = skipped_hostnames
        if args.resolve or args.probe:
            result["summary"] = summary

        if args.certificates:
            if args.format == "txt":
                print(
                    "[!] --certificates data is only included in --format json output",
                    file=sys.stderr,
                )
            certificate_started = time.monotonic()
            if args.progress:
                print(f"[+] {domain} CTL certificate index: requesting", file=sys.stderr, flush=True)
            try:
                certificate_hashes = fetch_certificate_hashes(domain, args.timeout, args.retries)
                discovered_certificates = len(certificate_hashes)
                certificates_truncated = False
                if args.progress:
                    print(
                        f"[+] {domain} CTL certificate index: {len(certificate_hashes)} hashes in "
                        f"{time.monotonic() - certificate_started:.3f}s",
                        file=sys.stderr,
                        flush=True,
                    )
                if args.max_certificates is not None and len(certificate_hashes) > args.max_certificates:
                    print(
                        f"[!] Limiting {domain} to {args.max_certificates} of "
                        f"{len(certificate_hashes)} certificates",
                        file=sys.stderr,
                    )
                    certificate_hashes = certificate_hashes[:args.max_certificates]
                    certificates_truncated = True
                certificate_data: dict[str, object] = {}
                if certificate_hashes:
                    with concurrent.futures.ThreadPoolExecutor(
                        max_workers=min(args.certificate_workers, len(certificate_hashes))
                    ) as executor:
                        futures = {
                            executor.submit(
                                fetch_certificate, certificate_hash, args.timeout, args.retries
                            ): certificate_hash
                            for certificate_hash in certificate_hashes
                        }
                        for completed, future in enumerate(
                            concurrent.futures.as_completed(futures), 1
                        ):
                            certificate_hash = futures[future]
                            try:
                                certificate_data[certificate_hash] = future.result()
                            except (RuntimeError, ValueError) as exc:
                                message = f"certificate {certificate_hash}: {exc}"
                                print(f"[!] Could not fetch {message}", file=sys.stderr)
                                errors.append(message)
                                failed = True
                            report_progress(
                                f"{domain} certificates", completed, len(certificate_hashes), args.progress
                            )
                certificates = [
                    {"sha256": certificate_hash, "data": certificate_data[certificate_hash]}
                    for certificate_hash in certificate_hashes
                    if certificate_hash in certificate_data
                ]
                result["discovered_certificates"] = discovered_certificates
                result["certificates_truncated"] = certificates_truncated
                result["certificates"] = certificates
                print(f"[+] Found {len(certificates)} related certificates", file=sys.stderr)
            except RuntimeError as exc:
                print(f"[!] Certificate enrichment failed for {domain}: {exc}", file=sys.stderr)
                result["discovered_certificates"] = 0
                result["certificates_truncated"] = False
                result["certificates"] = []
                errors.append(f"certificate index: {exc}")
                failed = True
                if args.progress:
                    print(
                        f"[!] {domain} CTL certificate index failed after "
                        f"{time.monotonic() - certificate_started:.3f}s",
                        file=sys.stderr,
                        flush=True,
                    )
            timings["certificate_stage_seconds"] = round(time.monotonic() - certificate_started, 3)

        result["complete"] = not errors
        result["errors"] = errors
        timings["total_seconds"] = round(time.monotonic() - domain_started, 3)
        results.append(result)
        if args.resolve or args.probe:
            active_label = colorize(
                f"{active_count} active",
                "1;32",
                not args.no_color and color_enabled(args.color, sys.stderr),
            )
            filtered_label = (
                f"; kept {len(hostname_entries)}"
                if args.active_only
                else ""
            )
            print(
                f"[+] Found {len(hostnames)} hostnames ({active_label}{filtered_label})",
                file=sys.stderr,
            )
            print(
                "[+] Summary: "
                f"{summary['dns']} DNS | {summary['tcp']} TCP | "
                f"{summary['http']} HTTP | {summary['stale']} stale",
                file=sys.stderr,
            )
        else:
            print(f"[+] Found {len(hostnames)} hostnames", file=sys.stderr)

    content = (
        json.dumps(results, ensure_ascii=True, indent=2) + "\n"
        if args.format == "json"
        else format_text(
            results,
            args.resolve,
            include_status=args.status,
            color=not args.no_color and color_enabled(args.color),
            pretty=(args.output is None and args.status and sys.stdout.isatty()),
            width=shutil.get_terminal_size(fallback=(120, 24)).columns,
        )
    )
    if args.output:
        try:
            write_output_atomic(args.output, content)
        except OSError as exc:
            print(f"error: could not write {args.output}: {exc}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(content)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
