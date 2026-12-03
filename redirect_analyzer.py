#!/usr/bin/env python3
"""redirect_analyzer.py - follow and inspect the redirect chain of one URL.

A small defensive inspection tool for Kali Linux. It accepts a single
http:// or https:// URL, follows redirects manually (one hop at a time) and
reports heuristic warning signs such as HTTPS downgrades, redirect loops,
unusually long chains, host changes, IP-literal destinations and nested or
percent-encoded redirect URLs.

Safety model
------------
* HTTP GET only. Response bodies are never read, stored or executed.
* No forms, no credentials, no cookies, no scripts, no crawling or scanning.
* Only http:// and https:// are accepted, for the input and for every hop.
* Loopback, private, link-local, multicast and reserved destinations are
  refused by default (the input and every redirect target). ``--allow-private``
  lifts this for authorized local lab testing and prints a warning.
* TLS certificate and host-name verification always stay enabled.
* Redirects are bounded (``--max-redirects``) and loops are detected.

Findings are heuristic indicators for review. They are not proof that a URL
is safe or malicious.

Usage
-----
    python3 redirect_analyzer.py https://example.com
    python3 redirect_analyzer.py --timeout 5 --max-redirects 5 https://example.com
    python3 redirect_analyzer.py --json https://example.com
"""

from __future__ import annotations

import argparse
import csv
import io
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, quote, unquote, urljoin, urlsplit, urlunsplit

__version__ = "1.1.0"
TOOL_NAME = "redirect-analyzer"
AUTHOR = "Dinesh Patro (@mrdineshpathro)"
USER_AGENT = f"{TOOL_NAME}/{__version__} (+https://github.com/mrdineshpathro/redirect-analyzer)"

# Printed exactly as plain text at the start of every analysis. They are never
# opened or visited by this program.
BANNER_LINKS = (
    "GitHub: [https://github.com/mrdineshpathro](https://github.com/mrdineshpathro)",
    "Instagram: [https://www.instagram.com/mr_dineshpatro](https://www.instagram.com/mr_dineshpatro)",
    "Buy Me a Coffee: [https://buymeacoffee.com/mrdineshpathro](https://buymeacoffee.com/mrdineshpathro)",
)

DISCLAIMER = (
    "Flags are heuristic indicators for review, not proof. "
    "This tool does not decide whether a URL is safe or malicious."
)

DEFAULT_TIMEOUT = 10.0
MAX_TIMEOUT = 300.0
DEFAULT_MAX_REDIRECTS = 10
MAX_REDIRECT_LIMIT = 100
DEFAULT_LONG_CHAIN = 5
MAX_URL_LENGTH = 8192

ALLOWED_SCHEMES = ("http", "https")
STANDARD_PORTS = {"http": 80, "https": 443}
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})

EXIT_OK = 0
EXIT_STOPPED = 1
EXIT_USAGE = 2
EXIT_FLAGGED = 3
EXIT_INTERRUPTED = 130

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}

# Exact hosts only; this list is not a reputation verdict or an exhaustive list.
LINK_SHORTENERS = frozenset("bit.ly bitly.com t.co tinyurl.com is.gd v.gd ow.ly buff.ly rebrand.ly rb.gy cutt.ly t.ly shorturl.at youtu.be lnkd.in amzn.to aka.ms".split())


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------
class AnalysisError(Exception):
    """Base class for problems that stop the analysis of a chain."""

    code = "ANALYSIS_ERROR"
    severity = "medium"


class URLRejected(AnalysisError):
    """A URL was rejected before any request was made."""

    code = "INVALID_URL"
    severity = "medium"

    def __init__(self, message: str, code: Optional[str] = None, severity: Optional[str] = None):
        super().__init__(message)
        if code is not None:
            self.code = code
        if severity is not None:
            self.severity = severity


class BlockedDestinationError(AnalysisError):
    code = "BLOCKED_DESTINATION"
    severity = "high"


class DNSError(AnalysisError):
    code = "DNS_ERROR"


class RequestTimeoutError(AnalysisError):
    code = "TIMEOUT"


class ConnectionFailedError(AnalysisError):
    code = "CONNECTION_ERROR"


class TLSVerificationError(AnalysisError):
    code = "TLS_VERIFICATION_FAILED"
    severity = "high"


class TLSError(AnalysisError):
    code = "TLS_ERROR"


class HTTPProtocolError(AnalysisError):
    code = "HTTP_PROTOCOL_ERROR"


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Options:
    timeout: float = DEFAULT_TIMEOUT
    max_redirects: int = DEFAULT_MAX_REDIRECTS
    long_chain: int = DEFAULT_LONG_CHAIN
    allow_private: bool = False


@dataclass
class Hop:
    index: int
    url: str
    status: Optional[int] = None
    reason: str = ""
    location: Optional[str] = None
    next_url: Optional[str] = None
    address: Optional[str] = None
    elapsed_ms: float = 0.0
    note: str = ""


@dataclass
class Finding:
    severity: str
    code: str
    message: str
    hop: Optional[int] = None


@dataclass
class AnalysisResult:
    input_url: str
    options: Options
    started_at: str
    hops: List[Hop] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    final_url: Optional[str] = None
    completed: bool = False
    stop_reason: str = ""
    error: Optional[str] = None
    redirect_count: int = 0
    duration_ms: float = 0.0


@dataclass(frozen=True)
class Target:
    """A validated, normalized http(s) destination."""

    url: str            # absolute URL without fragment (loop-detection key)
    scheme: str
    host: str           # ASCII / IDNA host, no brackets
    port: int
    request_target: str  # origin-form request target: path plus query
    host_header: str
    ip_literal: bool
    obfuscated_ip: bool
    punycode: bool


@dataclass(frozen=True)
class ResolvedAddress:
    ip: Any             # ipaddress.IPv4Address or ipaddress.IPv6Address
    family: int
    sockaddr: tuple


@dataclass
class ResponseInfo:
    status: int
    reason: str
    location: Optional[str]
    refresh: Optional[str]
    address: str
    elapsed_ms: float


# ---------------------------------------------------------------------------
# Destination policy
# ---------------------------------------------------------------------------
BLOCKED_RANGES = tuple(
    (ipaddress.ip_network(cidr), reason)
    for cidr, reason in (
        ("0.0.0.0/8", "this-network address"),
        ("10.0.0.0/8", "private address"),
        ("100.64.0.0/10", "carrier-grade NAT address"),
        ("127.0.0.0/8", "loopback address"),
        ("169.254.0.0/16", "link-local address"),
        ("172.16.0.0/12", "private address"),
        ("192.0.0.0/24", "IETF protocol-assignment address"),
        ("192.0.2.0/24", "documentation address"),
        ("192.88.99.0/24", "6to4 relay anycast address"),
        ("192.168.0.0/16", "private address"),
        ("198.18.0.0/15", "benchmarking address"),
        ("198.51.100.0/24", "documentation address"),
        ("203.0.113.0/24", "documentation address"),
        ("224.0.0.0/4", "multicast address"),
        ("240.0.0.0/4", "reserved address"),
        ("::/128", "unspecified address"),
        ("::1/128", "loopback address"),
        ("64:ff9b::/96", "NAT64 translation address"),
        ("100::/64", "discard-only address"),
        ("2001::/32", "Teredo tunneling address"),
        ("2001:db8::/32", "documentation address"),
        ("2002::/16", "6to4 tunneling address"),
        ("fc00::/7", "unique-local address"),
        ("fe80::/10", "link-local address"),
        ("ff00::/8", "multicast address"),
    )
)


def blocked_reason(ip: Any) -> Optional[str]:
    """Return why an address is refused, or None when it is allowed."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        inner = blocked_reason(ip.ipv4_mapped)
        return f"IPv4-mapped {inner}" if inner else None
    for network, reason in BLOCKED_RANGES:
        if ip.version == network.version and ip in network:
            return reason
    for attribute, reason in (
        ("is_loopback", "loopback address"),
        ("is_link_local", "link-local address"),
        ("is_multicast", "multicast address"),
        ("is_unspecified", "unspecified address"),
        ("is_reserved", "reserved address"),
        ("is_private", "private address"),
    ):
        if getattr(ip, attribute):
            return reason
    return None


def resolve_addresses(host: str, port: int) -> List[ResolvedAddress]:
    """Resolve a host name to the socket addresses that would be used."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise DNSError(f"DNS lookup failed for {host!r}: {exc.strerror or exc}") from None
    except OSError as exc:
        raise DNSError(f"DNS lookup failed for {host!r}: {exc}") from None

    addresses: List[ResolvedAddress] = []
    seen = set()
    for family, _socktype, _proto, _canonname, sockaddr in infos:
        text = sockaddr[0]
        if text in seen:
            continue
        try:
            ip = ipaddress.ip_address(text.split("%", 1)[0])
        except ValueError:
            continue
        seen.add(text)
        addresses.append(ResolvedAddress(ip=ip, family=family, sockaddr=sockaddr))
    if not addresses:
        raise DNSError(f"DNS lookup returned no usable addresses for {host!r}")
    return addresses


# ---------------------------------------------------------------------------
# URL validation and normalization
# ---------------------------------------------------------------------------
_CONTROL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_WHITESPACE_RE = re.compile(r"\s")
_HOST_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_NUMERIC_LABEL_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
_SCHEME_WITHOUT_AUTHORITY_RE = re.compile(r"^(https?):(?!//)(.*)$", re.IGNORECASE)
_PATH_SAFE = "/:@!$&'()*+,;=-._~%"
_QUERY_SAFE = _PATH_SAFE + "[]"


def _normalize_host(host: str) -> str:
    host = host.rstrip(".").lower()
    if not host:
        raise URLRejected("URL has an empty host name")
    if host.isascii():
        return host
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        raise URLRejected(f"host name {host!r} cannot be converted to IDNA form") from None


def _format_netloc(host: str, port: int, scheme: str) -> str:
    literal = f"[{host}]" if ":" in host else host
    if port == STANDARD_PORTS[scheme]:
        return literal
    return f"{literal}:{port}"


def build_target(raw_url: str, *, from_redirect: bool = False) -> Target:
    """Validate one absolute http(s) URL and normalize it.

    ``from_redirect`` relaxes the whitespace rule: some servers send a Location
    header containing a raw space, which is percent-encoded on the way out.
    """
    candidate = raw_url.strip()
    if not candidate:
        raise URLRejected("URL is empty")
    if len(candidate) > MAX_URL_LENGTH:
        raise URLRejected(f"URL is too long ({len(candidate)} characters; limit {MAX_URL_LENGTH})")
    if _CONTROL_RE.search(candidate):
        raise URLRejected("URL contains control characters")
    if not from_redirect and _WHITESPACE_RE.search(candidate):
        raise URLRejected("URL contains whitespace; percent-encode it first")

    # "https:example.com/x" and "https:/example.com/x" mean "https://example.com/x".
    match = _SCHEME_WITHOUT_AUTHORITY_RE.match(candidate)
    if match:
        candidate = f"{match.group(1).lower()}://{match.group(2).lstrip('/')}"

    try:
        parts = urlsplit(candidate)
    except ValueError as exc:
        raise URLRejected(f"URL cannot be parsed: {exc}") from None

    scheme = parts.scheme.lower()
    if not scheme:
        raise URLRejected(
            "URL has no scheme; use http:// or https://", code="UNSUPPORTED_SCHEME"
        )
    if scheme not in ALLOWED_SCHEMES:
        raise URLRejected(
            f"unsupported scheme {scheme!r}; only http:// and https:// are accepted",
            code="UNSUPPORTED_SCHEME",
            severity="high",
        )
    if parts.username is not None or parts.password is not None:
        raise URLRejected(
            "URL contains embedded credentials (user:pass@); they are never sent",
            code="CREDENTIALS_IN_URL",
            severity="high",
        )
    try:
        port = parts.port
    except ValueError:
        raise URLRejected("URL has an invalid port") from None
    if not parts.hostname:
        raise URLRejected("URL has no host name")

    host = _normalize_host(parts.hostname)
    try:
        ipaddress.ip_address(host)
        ip_literal, obfuscated_ip = True, False
    except ValueError:
        ip_literal = False
        obfuscated_ip = bool(_NUMERIC_LABEL_RE.match(host.rsplit(".", 1)[-1]))
        labels = host.split(".")
        if len(host) > 253 or any(not _HOST_LABEL_RE.match(label) for label in labels):
            raise URLRejected(f"host name {host!r} contains invalid characters") from None

    if port is None:
        port = STANDARD_PORTS[scheme]
    elif port == 0:
        raise URLRejected("URL has an invalid port (0)")

    path = parts.path or "/"
    query = parts.query
    request_target = quote(path, safe=_PATH_SAFE)
    if query:
        request_target += "?" + quote(query, safe=_QUERY_SAFE)
    netloc = _format_netloc(host, port, scheme)

    return Target(
        url=urlunsplit((scheme, netloc, path, query, "")),
        scheme=scheme,
        host=host,
        port=port,
        request_target=request_target,
        host_header=netloc,
        ip_literal=ip_literal,
        obfuscated_ip=obfuscated_ip,
        punycode=host.startswith("xn--") or ".xn--" in host,
    )


# ---------------------------------------------------------------------------
# HTTP: one GET per hop, headers only
# ---------------------------------------------------------------------------
class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Plain HTTP connection to a socket address that was already validated."""

    def __init__(self, family: int, sockaddr: tuple, timeout: float):
        super().__init__(sockaddr[0], sockaddr[1], timeout=timeout)
        self._family = family
        self._sockaddr = sockaddr

    def connect(self) -> None:
        sock = socket.socket(self._family, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(self._sockaddr)
        except BaseException:
            sock.close()
            raise
        self.sock = sock


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """TLS connection to a validated address, with SNI and certificate checks
    still performed against the real host name."""

    def __init__(self, family: int, sockaddr: tuple, server_hostname: str,
                 context: ssl.SSLContext, timeout: float):
        super().__init__(sockaddr[0], sockaddr[1], timeout=timeout, context=context)
        self._family = family
        self._sockaddr = sockaddr
        self._server_hostname = server_hostname

    def connect(self) -> None:
        sock = socket.socket(self._family, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(self._sockaddr)
            sock = self._context.wrap_socket(sock, server_hostname=self._server_hostname)
        except BaseException:
            sock.close()
            raise
        self.sock = sock


def _tls_context() -> ssl.SSLContext:
    # Default context: certificate chain and host name are verified.
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _request_headers(target: Target) -> Dict[str, str]:
    return {
        "Host": target.host_header,
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "Connection": "close",
    }


def fetch_headers(target: Target, addresses: Sequence[ResolvedAddress],
                  timeout: float) -> ResponseInfo:
    """Send one GET and return the status line plus a few headers.

    The response body is never read: the response is closed as soon as the
    headers have been parsed.
    """
    deadline = time.monotonic() + timeout
    failures: List[Tuple[str, str]] = []
    context = _tls_context() if target.scheme == "https" else None

    for address in addresses:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            failures.append(("timeout", f"{address.ip}: timed out"))
            break
        started = time.monotonic()
        try:
            if context is not None:
                connection: http.client.HTTPConnection = _PinnedHTTPSConnection(
                    address.family, address.sockaddr, target.host, context, remaining
                )
            else:
                connection = _PinnedHTTPConnection(address.family, address.sockaddr, remaining)
            try:
                connection.request("GET", target.request_target, headers=_request_headers(target))
                response = connection.getresponse()
                try:
                    return ResponseInfo(
                        status=response.status,
                        reason=response.reason or "",
                        location=response.getheader("Location"),
                        refresh=response.getheader("Refresh"),
                        address=str(address.ip),
                        elapsed_ms=(time.monotonic() - started) * 1000.0,
                    )
                finally:
                    response.close()
            finally:
                connection.close()
        except (socket.timeout, TimeoutError):
            failures.append(("timeout", f"{address.ip}: timed out"))
        except ssl.SSLCertVerificationError as exc:
            raise TLSVerificationError(
                f"TLS certificate verification failed for {target.host!r}: {exc}"
            ) from None
        except ssl.SSLError as exc:
            failures.append(("tls", f"{address.ip}: TLS error ({exc})"))
        except http.client.HTTPException as exc:
            failures.append(("protocol", f"{address.ip}: malformed HTTP response ({exc})"))
        except OSError as exc:
            failures.append(("connection", f"{address.ip}: {exc.strerror or exc}"))

    kinds = {kind for kind, _ in failures}
    detail = "; ".join(message for _, message in failures[:3])
    if kinds == {"timeout"}:
        raise RequestTimeoutError(f"request to {target.host!r} timed out after {timeout:g}s ({detail})")
    if kinds == {"tls"}:
        raise TLSError(f"TLS handshake with {target.host!r} failed ({detail})")
    if kinds == {"protocol"}:
        raise HTTPProtocolError(f"malformed HTTP response from {target.host!r} ({detail})")
    raise ConnectionFailedError(f"could not get a response from {target.host!r} ({detail})")


# ---------------------------------------------------------------------------
# Heuristics
# ---------------------------------------------------------------------------
# Approximate list of common two-label public suffixes. No public suffix list
# is bundled, so cross-domain detection is a best-effort heuristic.
MULTI_LABEL_SUFFIXES = frozenset("""
    ac.uk co.uk gov.uk me.uk net.uk org.uk
    ac.in co.in edu.in firm.in gen.in gov.in ind.in net.in org.in res.in
    com.au edu.au gov.au net.au org.au
    co.nz govt.nz net.nz org.nz
    ac.jp co.jp go.jp ne.jp or.jp
    co.kr go.kr or.kr
    com.br gov.br net.br org.br
    com.cn edu.cn gov.cn net.cn org.cn
    com.mx gob.mx org.mx
    com.sg edu.sg gov.sg
    com.hk edu.hk gov.hk org.hk
    com.tw gov.tw org.tw
    co.za gov.za org.za
    com.tr edu.tr gov.tr net.tr org.tr
    co.id go.id or.id
    com.my gov.my net.my org.my
    com.ph gov.ph net.ph org.ph
    co.th go.th in.th
    com.vn gov.vn net.vn org.vn
    com.pk edu.pk gov.pk net.pk org.pk
    com.bd edu.bd gov.bd net.bd org.bd
    com.ar gob.ar net.ar org.ar
    com.co gov.co net.co org.co
    com.pl gov.pl net.pl org.pl
    co.il gov.il org.il
    com.ua gov.ua net.ua org.ua
    com.eg com.gh com.ke com.ng com.sa
""".split())

_SCHEME_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://[^\s/?#]+")
_PROTOCOL_RELATIVE_RE = re.compile(r"//([^\s/?#]+)")
_ENCODED_URL_RE = re.compile(r"(?:https?|ftp)%(?:25)?3a|%(?:25)?2f%(?:25)?2f", re.IGNORECASE)


def registrable_domain(host: str) -> str:
    """Best-effort registrable domain, used only to compare two host names."""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    labels = host.rstrip(".").split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _plausible_host(text: str) -> bool:
    host = text.rsplit("@", 1)[-1]
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    else:
        host = host.split(":", 1)[0]
    if "." in host:
        return True
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _find_url(value: str, *, anchored: bool) -> Optional[str]:
    """Return the URL-like part of a value, if there is one."""
    match = _SCHEME_URL_RE.match(value) if anchored else _SCHEME_URL_RE.search(value)
    if match:
        return value[match.start():]
    for match in _PROTOCOL_RELATIVE_RE.finditer(value):
        if _plausible_host(match.group(1)):
            return value[match.start():]
    return None


def _decoded_variants(value: str) -> List[str]:
    """The value itself plus up to two percent-decoding steps."""
    variants = [value]
    for _ in range(2):
        decoded = unquote(variants[-1])
        if decoded == variants[-1]:
            break
        variants.append(decoded)
    return variants


def find_embedded_urls(url: str, max_depth: int = 3) -> Tuple[List[str], int]:
    """Find URL-like values nested in the query string, path or fragment.

    Returns a list of short descriptions and the deepest nesting level found.
    """
    examples: List[str] = []
    deepest = 0

    def consider(value: str, label: str, depth: int, *, anchored: bool) -> None:
        nonlocal deepest
        if not value:
            return
        for variant in _decoded_variants(value):
            found = _find_url(variant.strip(), anchored=anchored)
            if not found:
                continue
            examples.append(f"{label} -> {_shorten(found, 80)}")
            deepest = max(deepest, depth)
            if depth < max_depth:
                try:
                    nested = urlsplit(found)
                except ValueError:
                    return
                for key, nested_value in parse_qsl(nested.query, keep_blank_values=True):
                    consider(nested_value, f"{label} > {key}", depth + 1, anchored=True)
                consider(nested.fragment, f"{label} > fragment", depth + 1, anchored=True)
            return

    try:
        parts = urlsplit(url)
    except ValueError:
        return examples, deepest
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        consider(value, f"?{key}", 1, anchored=True)
    consider(parts.path, "path", 1, anchored=False)
    consider(parts.fragment, "fragment", 1, anchored=True)
    return examples, deepest


def _shorten(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _inspect_destination(target: Target, hop: Optional[int], findings: List[Finding]) -> None:
    if len(target.url) > 2000:
        findings.append(Finding("low", "URL_TOO_LONG",
                                f"URL has {len(target.url)} characters", hop))
    if not target.ip_literal and len(target.host.split(".")) >= 5:
        findings.append(Finding("info", "DEEP_SUBDOMAIN",
                                f"host has {len(target.host.split('.'))} labels ({target.host})", hop))
    if target.host in LINK_SHORTENERS:
        findings.append(Finding("low", "LINK_SHORTENER",
                                f"destination is a known link shortener ({target.host})", hop))
    if target.ip_literal:
        findings.append(Finding(
            "medium", "IP_LITERAL_DESTINATION",
            f"destination is a raw IP address ({target.host}) rather than a host name", hop))
    elif target.obfuscated_ip:
        findings.append(Finding(
            "medium", "OBFUSCATED_IP_HOST",
            f"host name {target.host!r} is numeric and may be an obfuscated IP address", hop))
    if target.punycode:
        findings.append(Finding(
            "low", "PUNYCODE_HOST",
            f"host name uses punycode ({target.host}); check it for look-alike characters", hop))
    if target.port not in STANDARD_PORTS.values():
        findings.append(Finding(
            "low", "NON_STANDARD_PORT", f"destination uses non-standard port {target.port}", hop))


def _inspect_transition(source: Target, destination: Target, resolved_url: str,
                        hop: int, findings: List[Finding]) -> None:
    """Flag warning signs for one redirect: source -> destination."""
    if source.scheme == "https" and destination.scheme == "http":
        findings.append(Finding(
            "high", "HTTPS_DOWNGRADE",
            f"HTTPS page redirects to plain HTTP: {destination.url}", hop))
    if destination.host != source.host:
        if registrable_domain(source.host) == registrable_domain(destination.host):
            findings.append(Finding(
                "low", "HOST_CHANGE",
                f"host changes from {source.host} to {destination.host} (same registrable domain)", hop))
        else:
            findings.append(Finding(
                "medium", "CROSS_DOMAIN_REDIRECT",
                f"redirects to a different domain: {source.host} -> {destination.host}", hop))
    _inspect_destination(destination, hop, findings)

    examples, depth = find_embedded_urls(resolved_url)
    if examples:
        message = "redirect target embeds another URL (" + "; ".join(examples[:3])
        if len(examples) > 3:
            message += f"; +{len(examples) - 3} more"
        message += ")"
        if depth > 1:
            message += f"; nesting depth {depth}"
        if _ENCODED_URL_RE.search(resolved_url):
            message += "; the embedded URL is percent-encoded"
        findings.append(Finding("medium", "NESTED_OR_ENCODED_URL", message, hop))


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------
def _enforce_address_policy(host: str, addresses: Sequence[ResolvedAddress],
                            allow_private: bool, hop: int, findings: List[Finding]) -> None:
    # "localhost" and "*.localhost" are reserved for loopback (RFC 6761), so
    # they are refused by name even if a resolver maps them somewhere else.
    if not allow_private and (host == "localhost" or host.endswith(".localhost")):
        raise BlockedDestinationError(
            f"refusing {host!r}: loopback host name; "
            "use --allow-private only for authorized local lab testing")
    blocked = [(address.ip, blocked_reason(address.ip)) for address in addresses]
    blocked = [(ip, reason) for ip, reason in blocked if reason]
    if not blocked:
        return
    listed = ", ".join(f"{ip} ({reason})" for ip, reason in blocked[:3])
    if not allow_private:
        raise BlockedDestinationError(
            f"refusing {host!r}: destination resolves to {listed}; "
            "use --allow-private only for authorized local lab testing")
    findings.append(Finding(
        "info", "PRIVATE_DESTINATION_ALLOWED",
        f"destination resolves to {listed}; allowed by --allow-private", hop))


def analyze(raw_url: str, options: Options) -> AnalysisResult:
    """Follow the redirect chain of one URL and collect heuristic findings."""
    started = time.monotonic()
    result = AnalysisResult(
        input_url=raw_url.strip(),
        options=options,
        started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
    findings = result.findings

    current = build_target(raw_url)
    if current.scheme == "http":
        findings.append(Finding(
            "low", "PLAIN_HTTP_INPUT", "input URL uses plain HTTP; the first hop is not encrypted"))
    _inspect_destination(current, None, findings)

    visited: Dict[str, int] = {}

    while True:
        index = len(result.hops) + 1
        if current.url in visited:
            findings.append(Finding(
                "high", "REDIRECT_LOOP",
                f"redirect loops back to hop {visited[current.url]}: {current.url}", index - 1))
            result.stop_reason = "redirect loop detected"
            break
        visited[current.url] = index

        hop = Hop(index=index, url=current.url)
        result.hops.append(hop)
        hop_started = time.monotonic()
        try:
            addresses = resolve_addresses(current.host, current.port)
            _enforce_address_policy(current.host, addresses, options.allow_private, index, findings)
            response = fetch_headers(current, addresses, options.timeout)
        except AnalysisError as exc:
            hop.elapsed_ms = (time.monotonic() - hop_started) * 1000.0
            hop.note = str(exc)
            findings.append(Finding(exc.severity, exc.code, str(exc), index))
            result.error = str(exc)
            result.stop_reason = f"chain stopped: {exc.code.lower().replace('_', ' ')}"
            break

        hop.status = response.status
        hop.reason = response.reason
        hop.address = response.address
        hop.elapsed_ms = round(response.elapsed_ms, 2)

        location = (response.location or "").strip()
        if response.status in REDIRECT_STATUSES and location:
            result.redirect_count += 1
            hop.location = location
            try:
                resolved = urljoin(current.url, location)
                destination = build_target(resolved, from_redirect=True)
            except URLRejected as exc:
                hop.note = "redirect target rejected; chain stopped"
                findings.append(Finding(
                    exc.severity, exc.code, f"redirect target rejected: {exc}", index))
                result.stop_reason = "chain stopped: redirect target rejected"
                break
            hop.next_url = destination.url
            _inspect_transition(current, destination, resolved, index, findings)
            # An observed match is only an indicator: it does not prove that an
            # arbitrary destination can be supplied to this endpoint.
            for _, value in parse_qsl(urlsplit(current.url).query, keep_blank_values=True):
                try:
                    embedded = urlsplit(value if not value.startswith("//") else "https:" + value)
                    embedded_host = (embedded.hostname or "").rstrip(".").lower()
                    if embedded.scheme in ALLOWED_SCHEMES and embedded_host == destination.host and embedded_host != current.host:
                        findings.append(Finding("medium", "POSSIBLE_OPEN_REDIRECT",
                            "redirect destination matches a URL in the current query; this observation does not prove arbitrary redirection", index))
                        break
                except ValueError:
                    continue

            if result.redirect_count > options.max_redirects:
                findings.append(Finding(
                    "medium", "REDIRECT_LIMIT",
                    f"redirect limit of {options.max_redirects} reached; "
                    f"{destination.url} was not requested", index))
                result.stop_reason = "chain stopped: redirect limit reached"
                break
            current = destination
            continue

        # Nothing to follow: this response ends the chain.
        if response.status in REDIRECT_STATUSES:
            hop.note = "redirect status without a usable Location header; end of chain"
            findings.append(Finding(
                "low", "REDIRECT_WITHOUT_LOCATION",
                f"{response.status} response has no usable Location header", index))
        else:
            hop.note = "final response; no further redirect"
        if response.refresh:
            findings.append(Finding(
                "low", "REFRESH_HEADER",
                f"Refresh header present ({_shorten(response.refresh, 100)}); "
                "reported, not followed", index))
        result.final_url = current.url
        result.completed = True
        result.stop_reason = "chain completed"
        break

    if result.redirect_count > options.long_chain:
        findings.append(Finding(
            "medium", "LONG_CHAIN",
            f"{result.redirect_count} redirects in one chain "
            f"(threshold: {options.long_chain})"))
    findings.sort(key=lambda finding: (SEVERITY_RANK[finding.severity], finding.hop or 0))
    result.duration_ms = round((time.monotonic() - started) * 1000.0, 2)
    return result


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------
class _Style:
    """Minimal ANSI styling that degrades to plain text."""

    CODES = {"high": "31", "medium": "33", "low": "36", "info": "2"}

    def __init__(self, enabled: bool):
        self.enabled = enabled

    def _apply(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def bold(self, text: str) -> str:
        return self._apply("1", text)

    def dim(self, text: str) -> str:
        return self._apply("2", text)

    def cyan(self, text: str) -> str:
        return self._apply("36", text)

    def severity(self, name: str) -> str:
        return self._apply(self.CODES[name], name.upper().ljust(6))


def _color_enabled(stream: Any, disabled: bool) -> bool:
    if disabled or os.environ.get("NO_COLOR") is not None or os.environ.get("TERM") == "dumb":
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


def print_banner(stream: Any, style: _Style) -> None:
    rule = style.cyan("=" * 72)
    print(rule, file=stream)
    print(f" {style.bold(TOOL_NAME)} v{__version__}  |  {AUTHOR}", file=stream)
    print(f" {style.dim('Defensive redirect-chain inspection. Indicators only, not proof.')}",
          file=stream)
    print(rule, file=stream)
    for link in BANNER_LINKS:
        print(link, file=stream)
    print(rule, file=stream)


def render_text(result: AnalysisResult, style: _Style) -> str:
    lines: List[str] = []
    for hop in result.hops:
        if hop.status is None:
            status = "request failed"
        else:
            status = f"{hop.status} {hop.reason}".strip()
        lines.append(
            f"{style.bold(f'Hop {hop.index}')}  {style.cyan(status)}  "
            f"{style.dim(f'({hop.elapsed_ms:.0f} ms)')}")
        if hop.next_url:
            lines.append(f"  From : {hop.url}")
            lines.append(f"  To   : {hop.next_url}")
            if hop.location and hop.location != hop.next_url:
                lines.append(f"  Location header : {_shorten(hop.location, 200)}")
        else:
            lines.append(f"  URL  : {hop.url}")
        if hop.address:
            lines.append(f"  IP   : {hop.address}")
        if hop.note:
            lines.append(f"  Note : {hop.note}")
        lines.append("")

    lines.append(style.bold("Findings"))
    grouped: Dict[Tuple[str, str, str], List[Optional[int]]] = {}
    for finding in result.findings:
        # Findings that are identical except for the hop are listed once.
        grouped.setdefault((finding.severity, finding.code, finding.message), []).append(finding.hop)
    if grouped:
        for (severity, code, message), hops in grouped.items():
            numbers = sorted({hop for hop in hops if hop})
            if len(numbers) == 1:
                where = f" (hop {numbers[0]})"
            elif numbers:
                where = " (hops " + ", ".join(str(number) for number in numbers) + ")"
            else:
                where = ""
            lines.append(f"  [{style.severity(severity)}] {style.bold(code)}{where}")
            lines.append(f"           {message}")
    else:
        lines.append("  none")
    lines.append("")

    counts: Dict[str, int] = {}
    for severity, _code, _message in grouped:
        counts[severity] = counts.get(severity, 0) + 1
    breakdown = ", ".join(f"{counts[name]} {name}" for name in SEVERITY_RANK if name in counts)

    lines.append(style.bold("Summary"))
    lines.append(f"  Redirects in chain : {result.redirect_count}")
    lines.append(f"  Final URL          : {result.final_url or 'not reached'}")
    lines.append(f"  Chain status       : {result.stop_reason}")
    lines.append(f"  Findings           : {len(grouped)}"
                 + (f" ({breakdown})" if breakdown else ""))
    lines.append(f"  Total time         : {result.duration_ms:.0f} ms")
    lines.append("")
    lines.append(style.dim(DISCLAIMER))
    return "\n".join(lines)


def render_json(result: AnalysisResult) -> str:
    document = {
        "tool": TOOL_NAME,
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "input_url": result.input_url,
        "options": {
            "timeout": result.options.timeout,
            "max_redirects": result.options.max_redirects,
            "long_chain_threshold": result.options.long_chain,
            "allow_private": result.options.allow_private,
        },
        "completed": result.completed,
        "stop_reason": result.stop_reason,
        "error": result.error,
        "final_url": result.final_url,
        "redirect_count": result.redirect_count,
        "hops": [asdict(hop) for hop in result.hops],
        "findings": [asdict(finding) for finding in result.findings],
        "disclaimer": DISCLAIMER,
    }
    return json.dumps(document, indent=2)


def render_json_error(message: str) -> str:
    """JSON document for an input URL that was rejected before any request."""
    document = {
        "tool": TOOL_NAME,
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "completed": False,
        "error": message,
        "disclaimer": DISCLAIMER,
    }
    return json.dumps(document, indent=2)


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------
def _timeout_argument(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a number") from None
    if not 0 < value <= MAX_TIMEOUT:
        raise argparse.ArgumentTypeError(f"must be greater than 0 and at most {MAX_TIMEOUT:g}")
    return value


def _count_argument(maximum: int):
    def parse(text: str) -> int:
        try:
            value = int(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"{text!r} is not an integer") from None
        if not 0 <= value <= maximum:
            raise argparse.ArgumentTypeError(f"must be between 0 and {maximum}")
        return value
    return parse


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="redirect_analyzer.py",
        description=(
            "Follow the redirect chain of one URL and report heuristic warning signs. "
            "Defensive inspection only: one HTTP GET per hop, response bodies are never read."
        ),
        epilog=DISCLAIMER,
    )
    parser.add_argument("url", nargs="?", help="the http:// or https:// URL to analyze")
    parser.add_argument(
        "--timeout", type=_timeout_argument, default=DEFAULT_TIMEOUT, metavar="SECONDS",
        help=f"timeout for each connect and read operation of a hop (default: {DEFAULT_TIMEOUT:g})")
    parser.add_argument(
        "--max-redirects", type=_count_argument(MAX_REDIRECT_LIMIT),
        default=DEFAULT_MAX_REDIRECTS, metavar="N",
        help=f"maximum number of redirects to follow (default: {DEFAULT_MAX_REDIRECTS})")
    parser.add_argument(
        "--long-chain", type=_count_argument(MAX_REDIRECT_LIMIT),
        default=DEFAULT_LONG_CHAIN, metavar="N",
        help=f"flag chains with more than N redirects (default: {DEFAULT_LONG_CHAIN})")
    parser.add_argument(
        "--allow-private", action="store_true",
        help="allow localhost, private, loopback, link-local and reserved destinations "
             "(authorized local lab testing only)")
    parser.add_argument(
        "--json", action="store_true",
        help="print a JSON report on stdout (banner and warnings go to stderr)")
    parser.add_argument("--format", choices=("text", "table", "csv", "json", "jsonl"), default="text",
                        help="report format (default: text)")
    parser.add_argument("--output", metavar="FILE", help="write the report to a UTF-8 file")
    parser.add_argument("--explain", metavar="CODE", help="explain a finding code without making requests")
    parser.add_argument("--no-banner", action="store_true", help="suppress the banner")
    parser.add_argument("--fail-on", choices=tuple(SEVERITY_RANK), metavar="SEVERITY",
                        help="exit 3 when a completed analysis has a finding at or above this severity")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


EXPLANATIONS = {
    "POSSIBLE_OPEN_REDIRECT": "A redirect destination matches a URL in the current query. This is an observation, not proof that arbitrary redirects are possible.",
    "HTTPS_DOWNGRADE": "An HTTPS response redirects to HTTP, exposing the next request to network observers and modification.",
    "BLOCKED_DESTINATION": "The destination is private, loopback, link-local, reserved, or localhost; it was not contacted without --allow-private.",
    "REDIRECT_LOOP": "A URL already requested in this chain was reached again; the chain was stopped.",
    "CROSS_DOMAIN_REDIRECT": "The chain changes registrable domain. Domain comparison uses an approximate suffix list.",
    "LINK_SHORTENER": "The host matches a known link shortener; the list is incomplete and is not a reputation verdict.",
    "URL_TOO_LONG": "The URL exceeds 2000 characters; review it for hidden or unexpected components.",
    "DEEP_SUBDOMAIN": "The hostname contains at least five labels; review which part is the registrable domain.",
    "TLS_VERIFICATION_FAILED": "Certificate verification failed; the connection was not continued without verification.",
    "NESTED_OR_ENCODED_URL": "The URL contains another URL, possibly encoded; review the embedded destination.",
}


def format_report(result: AnalysisResult, kind: str, style: _Style) -> str:
    if kind == "text":
        return render_text(result, style)
    if kind == "json":
        return render_json(result)
    if kind == "jsonl":
        return json.dumps(json.loads(render_json(result)), ensure_ascii=True)
    if kind == "table":
        rows = ["Hop  Status  URL  Next URL"]
        rows += [f"{h.index}  {h.status if h.status is not None else '-'}  {h.url}  {h.next_url or '-'}" for h in result.hops]
        rows += ["", "Findings:"] + [f"[{f.severity}] {f.code}: {f.message}" for f in result.findings]
        rows += ["", result.stop_reason, DISCLAIMER]
        return "\n".join(rows)
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow(("record_type", "hop", "status", "url", "next_url", "severity", "code", "message"))
    for h in result.hops:
        writer.writerow(("hop", h.index, h.status, h.url, h.next_url, "", "", h.note))
    for f in result.findings:
        writer.writerow(("finding", f.hop, "", "", "", f.severity, f.code, f.message))
    return stream.getvalue().rstrip("\r\n")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.explain:
        code = args.explain.upper()
        if code not in EXPLANATIONS:
            print(f"Unknown or undocumented finding code: {code}", file=sys.stderr)
            return EXIT_USAGE
        print(f"{code}: {EXPLANATIONS[code]}")
        return EXIT_OK
    if not args.url:
        parser.error("the following arguments are required: url")
    if args.json and args.format not in ("text", "json"):
        parser.error("--json cannot be combined with a different --format")
    kind = "json" if args.json else args.format
    for stream in (sys.stdout, sys.stderr):
        # Never crash on a terminal that cannot encode a non-ASCII URL.
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="backslashreplace")

    # The banner goes to stderr in JSON mode so stdout stays machine-readable.
    notice_stream = sys.stderr if kind != "text" or args.output else sys.stdout
    notice_style = _Style(_color_enabled(notice_stream, args.no_color))
    if not args.no_banner:
        print_banner(notice_stream, notice_style)
        print(notice_style.dim(f"Analyzing {args.url.strip()} ..."), file=notice_stream)

    options = Options(
        timeout=args.timeout,
        max_redirects=args.max_redirects,
        long_chain=args.long_chain,
        allow_private=args.allow_private,
    )
    if options.allow_private:
        sys.stdout.flush()  # keep the warning next to the banner when both are redirected
        print(
            "WARNING: --allow-private is enabled. Localhost, private, loopback, link-local "
            "and reserved destinations are allowed. Use this only in an authorized lab.",
            file=sys.stderr,
        )

    try:
        result = analyze(args.url, options)
    except URLRejected as exc:
        print(f"Error: invalid URL: {exc}", file=sys.stderr)
        if kind in ("json", "jsonl"):
            print(render_json_error(f"invalid URL: {exc}"))
        return EXIT_USAGE
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return EXIT_INTERRUPTED

    report = format_report(result, kind, _Style(_color_enabled(sys.stdout, args.no_color) and not args.output))
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8", newline="") as output:
                output.write(report + "\n")
        except OSError as exc:
            print(f"Error writing report: {exc}", file=sys.stderr)
            return EXIT_STOPPED
    else:
        print(report)
    if not result.completed:
        return EXIT_STOPPED
    if args.fail_on and any(SEVERITY_RANK[f.severity] <= SEVERITY_RANK[args.fail_on]
                            for f in result.findings):
        return EXIT_FLAGGED
    return EXIT_OK


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        # Output was piped to a program that closed early (for example `| head`).
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(EXIT_STOPPED)
    except KeyboardInterrupt:
        sys.exit(EXIT_INTERRUPTED)
