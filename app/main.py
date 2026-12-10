
from datetime import datetime, timezone
from urllib.parse import urlparse
import ipaddress
import socket

import requests
from requests.adapters import HTTPAdapter
from requests.exceptions import InvalidURL, InvalidProxyURL

from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import NewConnectionError
from urllib3.util import connection as urllib3_connection

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, HttpUrl


app = FastAPI(title="REST API Security Assessment", version="1.0.0")
app.mount("/static", StaticFiles(directory="app/static"), name="static")

TIMEOUT = 8
MAX_RESPONSE_BYTES = 1024 * 1024

SECURITY_HEADERS = {
    "Strict-Transport-Security": "Helps enforce HTTPS in supporting browsers.",
    "Content-Security-Policy": "Restricts the sources browsers may load content from.",
    "X-Content-Type-Options": "Helps prevent MIME-type sniffing.",
    "X-Frame-Options": "Helps mitigate clickjacking in browser-rendered content.",
    "Referrer-Policy": "Controls how much referrer information is sent.",
    "Permissions-Policy": "Controls access to selected browser features.",
}


class ScanRequest(BaseModel):
    url: HttpUrl


class PinnedConnectionMixin:
    def __init__(self, *args, pinned_ip, **kwargs):
        self.pinned_ip = pinned_ip
        super().__init__(*args, **kwargs)

    def _new_conn(self):
        try:
            return urllib3_connection.create_connection(
                (self.pinned_ip, self.port),
                self.timeout,
                source_address=self.source_address,
                socket_options=self.socket_options,
            )
        except OSError as exc:
            raise NewConnectionError(
                self,
                f"Connection to pinned IP {self.pinned_ip} failed."
            ) from exc


class PinnedHTTPConnection(PinnedConnectionMixin, HTTPConnection):
    pass


class PinnedHTTPSConnection(PinnedConnectionMixin, HTTPSConnection):
    pass


class PinnedHTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = PinnedHTTPConnection


class PinnedHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = PinnedHTTPSConnection


class PinnedIPAdapter(HTTPAdapter):
    def __init__(self, hostname, pinned_ip, scheme, port):
        self.hostname = hostname
        self.pinned_ip = pinned_ip
        self.scheme = scheme
        self.port = port
        super().__init__(max_retries=0)

    def get_connection_with_tls_context(
        self, request, verify, proxies=None, cert=None
    ):
        parsed = urlparse(request.url)
        request_port = parsed.port or (
            443 if parsed.scheme == "https" else 80
        )

        if (
            parsed.hostname is None
            or parsed.hostname.lower() != self.hostname
            or parsed.scheme != self.scheme
            or request_port != self.port
        ):
            raise InvalidURL("Request does not match the validated target.")

        if proxies and any(proxies.values()):
            raise InvalidProxyURL("Proxies are disabled for pinned connections.")

        if self.scheme == "https":
            return PinnedHTTPSConnectionPool(
                host=self.hostname,
                port=self.port,
                pinned_ip=self.pinned_ip,
            )

        return PinnedHTTPConnectionPool(
            host=self.hostname,
            port=self.port,
            pinned_ip=self.pinned_ip,
        )


def validate_target(url: str):
    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(
            status_code=400,
            detail="Enter a valid HTTP or HTTPS URL."
        )

    if parsed.username or parsed.password:
        raise HTTPException(
            status_code=400,
            detail="URLs containing credentials are not allowed."
        )

    host = parsed.hostname.lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    if host == "localhost" or host.endswith(".localhost"):
        raise HTTPException(
            status_code=400,
            detail="Localhost targets are blocked."
        )

    try:
        infos = socket.getaddrinfo(
            host,
            port,
            type=socket.SOCK_STREAM
        )

        ips = {
            ipaddress.ip_address(info[4][0].split("%")[0])
            for info in infos
        }

        if not ips or any(not ip.is_global for ip in ips):
            raise HTTPException(
                status_code=400,
                detail="Non-public IP addresses are blocked."
            )

        pinned_ip = str(next(iter(ips)))

    except socket.gaierror:
        raise HTTPException(
            status_code=400,
            detail="Hostname could not be resolved."
        )
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="Invalid IP address."
        )

    return url, pinned_ip


def finding(title, severity, detail, recommendation):
    return {
        "title": title,
        "severity": severity,
        "detail": detail,
        "recommendation": recommendation,
    }


@app.get("/")
def home():
    return FileResponse("app/static/index.html")


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "app": "REST API Security Assessment"
    }


@app.post("/api/scan")
def scan(payload: ScanRequest):
    target, pinned_ip = validate_target(str(payload.url))
    parsed = urlparse(target)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    adapter = PinnedIPAdapter(
        hostname=parsed.hostname.lower(),
        pinned_ip=pinned_ip,
        scheme=parsed.scheme,
        port=port,
    )

    try:
        with requests.Session() as session:
            session.trust_env = False
            session.mount(f"{parsed.scheme}://", adapter)

            with session.get(
                target,
                timeout=TIMEOUT,
                allow_redirects=False,
                stream=True,
                headers={
                    "User-Agent": (
                        "REST-API-Security-Assessment/1.0 "
                        "(authorized passive review)"
                    )
                },
            ) as response:
                response.raw.read(
                    MAX_RESPONSE_BYTES,
                    decode_content=True
                )
                headers = dict(response.headers)
                status_code = response.status_code
                final_url = response.url

    except requests.RequestException as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Could not reach target: {exc.__class__.__name__}"
        )

    findings = []

    if parsed.scheme != "https":
        findings.append(finding(
            "HTTPS not used",
            "High",
            "The submitted URL uses HTTP rather than HTTPS.",
            "Use HTTPS with a valid TLS certificate for APIs transmitting sensitive data."
        ))
    else:
        findings.append(finding(
            "HTTPS used",
            "Info",
            "The submitted URL uses HTTPS. This check does not validate the full TLS configuration.",
            "Periodically review TLS versions, certificate validity, and cipher configuration."
        ))

    for header, purpose in SECURITY_HEADERS.items():
        if header not in headers:
            severity = (
                "Medium"
                if header in (
                    "Strict-Transport-Security",
                    "X-Content-Type-Options",
                )
                else "Low"
            )
            findings.append(finding(
                f"Missing {header}",
                severity,
                f"Response does not include {header}. {purpose}",
                f"Review whether {header} is appropriate for this API."
            ))

    cors = headers.get("Access-Control-Allow-Origin")

    if cors == "*":
        findings.append(finding(
            "Wildcard CORS origin",
            "Medium",
            "Access-Control-Allow-Origin is set to '*'.",
            "Restrict allowed origins where browser-based access is required."
        ))
    elif cors:
        findings.append(finding(
            "CORS origin declared",
            "Info",
            f"Access-Control-Allow-Origin is set to '{cors}'.",
            "Compare allowed origins with trusted frontend origins."
        ))
    else:
        findings.append(finding(
            "No CORS allow-origin header",
            "Info",
            "No Access-Control-Allow-Origin header was observed.",
            "Configure a narrowly scoped CORS policy if required."
        ))

    server = headers.get("Server")
    if server:
        findings.append(finding(
            "Server banner disclosed",
            "Low",
            f"The response exposes a Server header: '{server}'.",
            "Consider minimizing unnecessary technology disclosure."
        ))

    powered = headers.get("X-Powered-By")
    if powered:
        findings.append(finding(
            "Technology banner disclosed",
            "Low",
            f"The response exposes X-Powered-By: '{powered}'.",
            "Remove unnecessary technology-identifying headers."
        ))

    allow = headers.get("Allow")
    if allow:
        findings.append(finding(
            "HTTP methods advertised",
            "Info",
            f"Allow header reports: {allow}.",
            "Confirm that only required methods are enabled."
        ))

    counts = {
        level: sum(
            1 for item in findings if item["severity"] == level
        )
        for level in ("Critical", "High", "Medium", "Low", "Info")
    }

    return {
        "target": target,
        "final_url": final_url,
        "status_code": status_code,
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
        "findings": findings,
        "summary": counts,
        "note": (
            "Passive, single-request assessment only. "
            "Findings require manual validation."
        ),
    }
