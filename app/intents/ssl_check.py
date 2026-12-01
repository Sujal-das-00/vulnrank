"""SSL_VERIFICATION_CERT: is the TLS certificate of a public host currently valid and trusted?

A real TLS handshake with the platform trust store (chain, expiry and hostname are all verified by the standard library). The handshake goes
to an address this service resolved and checked itself, so a caller cannot aim it at a private network. An unreachable host is reported as
"could not check" (certificate_valid null), never as an invalid certificate.
"""
from __future__ import annotations

import asyncio
import re
import socket
import ssl
import time
from typing import Any
from urllib.parse import urlsplit

from app.intents.common import first, free_text, ok, soft
from app.review.netguard import ip_is_public, resolve_host

PORTS = {443, 8443}
CONNECT_TIMEOUT = 5.0
_HOST = re.compile(r"(?<![\w.@-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63})(?::(\d{2,5}))?(?![\w-])")
VERIFY_REASONS = {10: "the certificate has expired", 9: "the certificate is not yet valid", 18: "the certificate is self-signed",
                  19: "the certificate chain ends in an untrusted self-signed root", 20: "the issuer of the certificate is not trusted",
                  21: "the certificate chain is incomplete", 62: "the certificate does not match the hostname", 64: "the certificate does not match the hostname",
                  23: "the certificate has been revoked"}


def parse_host(params: dict[str, Any]) -> tuple[str | None, int]:
    explicit = first(params, "host", "hostname", "domain", "url", "site")
    for text in (explicit, free_text(params)):
        if not text:
            continue
        t = text.strip()
        if "://" in t:
            try:
                u = urlsplit(t)
                if u.hostname:
                    return u.hostname.lower().rstrip("."), u.port or 443
            except ValueError:
                pass
        m = _HOST.search(t)
        if m:
            return m.group(1).lower(), int(m.group(2) or 443)
        if text is explicit and re.fullmatch(r"[A-Za-z0-9.-]+", t) and "." in t:
            return t.lower().rstrip("."), 443
    return None, 443


def _probe(host: str, ip: str, port: int, timeout: float) -> dict[str, Any]:
    """Blocking TLS handshake to `ip` presenting `host` for SNI and hostname checking. Runs in a worker thread."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection((ip, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            cert = s.getpeercert()
            return {"cert": cert, "tls_version": s.version()}


def _name(rdns) -> str | None:
    flat = {k: v for rdn in rdns or () for k, v in rdn}
    return flat.get("organizationName") or flat.get("commonName")


async def check(params: dict[str, Any], *, timeout: float = CONNECT_TIMEOUT, probe=_probe, resolver=resolve_host) -> dict[str, Any]:
    host, port = parse_host(params)
    if not host:
        return soft("no_host", "No hostname was found in the request, so no certificate check was made. Supply host (for example example.com).",
                    certificate_valid=None, host=None)
    if port not in PORTS:
        return soft("port_not_allowed", f"Only ports {', '.join(map(str, sorted(PORTS)))} are checked, not {port}.", certificate_valid=None, host=host)
    try:
        ips = await resolver(host)
    except (socket.gaierror, OSError):
        return soft("unresolvable", f"{host} did not resolve in DNS, so no certificate could be checked.", certificate_valid=None, host=host)
    public = [ip for ip in ips if ip_is_public(ip)]
    if not public:
        return soft("blocked", f"{host} does not resolve to a public internet address, so it was not contacted.", certificate_valid=None, host=host)
    ip = public[0]
    try:
        res = await asyncio.wait_for(asyncio.to_thread(probe, host, ip, port, timeout), timeout + 2)
    except ssl.SSLCertVerificationError as e:
        reason = VERIFY_REASONS.get(getattr(e, "verify_code", None), (getattr(e, "verify_message", "") or "certificate verification failed").lower())
        msg = f"The TLS certificate for {host} is NOT valid: {reason}."
        return ok(msg, 1.0, certificate_valid=False, host=host, port=port, valid=False, verdict="invalid", reason=reason, days_remaining=None,
                  checked_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    except (ssl.SSLError, ConnectionError, socket.timeout, TimeoutError, asyncio.TimeoutError, OSError) as e:
        msg = f"A TLS connection to {host}:{port} could not be completed ({type(e).__name__}), so the certificate could not be checked."
        return soft("unreachable", msg, certificate_valid=None, host=host, port=port)
    cert = res["cert"] or {}
    try:
        expires = ssl.cert_time_to_seconds(cert["notAfter"])
        starts = ssl.cert_time_to_seconds(cert["notBefore"])
    except (KeyError, ValueError):
        return soft("malformed", f"{host} presented a certificate without readable validity dates.", certificate_valid=None, host=host)
    now = time.time()
    days = int((expires - now) // 86400)
    valid = starts <= now <= expires
    issuer = _name(cert.get("issuer"))
    sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:10]
    iso = lambda t: time.strftime("%Y-%m-%d", time.gmtime(t))  # noqa: E731
    msg = (f"The TLS certificate for {host} is valid and trusted: issued by {issuer or 'an unnamed issuer'}, valid {iso(starts)} to {iso(expires)} "
           f"({days} days remaining), chain and hostname verified, {res['tls_version']}.") if valid else \
          f"The TLS certificate for {host} is NOT currently valid (valid {iso(starts)} to {iso(expires)})."
    return ok(msg, 1.0, certificate_valid=valid, host=host, port=port, valid=valid, verdict="valid" if valid else "invalid", issuer=issuer,
              valid_from=iso(starts), valid_to=iso(expires), days_remaining=days, expires_soon=valid and days < 14, tls_version=res["tls_version"],
              subject_alt_names=sans, chain_verified=True, hostname_verified=True, checked_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
