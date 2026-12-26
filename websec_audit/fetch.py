"""Network access. A run sends a handful of ordinary GET requests, nothing more."""

from __future__ import annotations

import socket
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

from . import __version__
from .models import Snapshot, TLSInfo

USER_AGENT = f"websec-audit/{__version__} (+https://github.com/HosamDyab/websec-audit)"


class FetchError(Exception):
    """The target could not be reached."""


class _RedirectRecorder(urllib.request.HTTPRedirectHandler):
    def __init__(self) -> None:
        self.chain: list[str] = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.chain.append(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def normalise_url(target: str) -> str:
    if "://" not in target:
        target = f"https://{target}"
    parts = urlsplit(target)
    if parts.scheme not in ("http", "https"):
        raise ValueError(f"unsupported scheme: {parts.scheme}")
    if not parts.hostname:
        raise ValueError(f"no host in target: {target}")
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))


def _get(url: str, timeout: float) -> tuple[str, int, list[tuple[str, str]], list[str]]:
    recorder = _RedirectRecorder()
    opener = urllib.request.build_opener(recorder)
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.url, response.status, response.headers.items(), recorder.chain
    except urllib.error.HTTPError as exc:
        # An error page still carries the headers we want to look at.
        with exc:
            return exc.url, exc.code, exc.headers.items(), recorder.chain
    except (urllib.error.URLError, OSError) as exc:
        raise FetchError(str(getattr(exc, "reason", exc))) from exc


def inspect_tls(host: str, port: int, timeout: float) -> TLSInfo:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as conn:
                expiry = ssl.cert_time_to_seconds(conn.getpeercert()["notAfter"])
                return TLSInfo(
                    protocol=conn.version(),
                    cipher=conn.cipher()[0],
                    not_after=datetime.fromtimestamp(expiry, timezone.utc),
                )
    except (OSError, ssl.SSLError) as exc:
        return TLSInfo(error=str(exc))


def take_snapshot(target: str, timeout: float = 10.0) -> Snapshot:
    url, status, headers, redirects = _get(normalise_url(target), timeout)
    snapshot = Snapshot(url=url, status=status, headers=list(headers), redirects=redirects)
    parts = urlsplit(url)

    if snapshot.is_https:
        snapshot.tls = inspect_tls(parts.hostname, parts.port or 443, timeout)
        if parts.port in (None, 443):
            try:
                snapshot.http_final_url = _get(f"http://{parts.hostname}/", timeout)[0]
            except FetchError:
                pass  # Port 80 closed: there is no plaintext entry point to judge.

    try:
        well_known = f"{parts.scheme}://{parts.netloc}/.well-known/security.txt"
        _, code, found_headers, _ = _get(well_known, timeout)
        content_type = {k.lower(): v for k, v in found_headers}.get("content-type", "")
        # Single-page apps answer 200 with HTML for any path, so check the type too.
        snapshot.has_security_txt = code == 200 and content_type.startswith("text/plain")
    except FetchError:
        pass
    return snapshot
