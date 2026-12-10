from datetime import datetime, timezone
from urllib.parse import urlparse
import ipaddress
import socket

import requests
from requests.adapters import HTTPAdapter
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

def validate_target(url: str) -> str:
    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(
            status_code=400,
            detail="Enter a valid http:// or https:// URL."
        )

    if parsed.username or parsed.password:
        raise HTTPException(
            status_code=400,
            detail="URLs containing credentials are not allowed."
        )

    host = parsed.hostname.lower()

    if host in ("localhost",) or host.endswith(".localhost"):
        raise HTTPException(
            status_code=400,
            detail="Localhost targets are blocked."
        )

    try:
        infos = socket.getaddrinfo(
            host,
            parsed.port or (443 if parsed.scheme == "https" else 80),
            type=socket.SOCK_STREAM
        )

        if not infos:
            raise HTTPException(
                status_code=400,
                detail="Hostname could not be resolved."
            )

        for info in infos:
            ip = ipaddress.ip_address(info[4][0].split("%")[0])

            if not ip.is_global:
                raise HTTPException(
                    status_code=400,
                    detail="Non-public IP addresses are blocked."
                )

    except socket.gaierror:
        raise HTTPException(
            status_code=400,
            detail="Hostname could not be resolved."
        )

    return url

def finding(title, severity, detail, recommendation):
    return {
        "title": title, "severity": severity,
        "detail": detail, "recommendation": recommendation
    }

@app.get("/")
def home():
    return FileResponse("app/static/index.html")

@app.get("/api/health")
def health():
    return {"status": "ok", "app": "REST API Security Assessment"}

@app.post("/api/scan")
def scan(payload: ScanRequest):
    target = validate_target(str(payload.url))
    try:
        with requests.get(
            target,
            timeout=TIMEOUT,
            allow_redirects=False,
            stream=True,
            headers={"User-Agent": "REST-API-Security-Assessment/1.0 (authorized passive review)"}
        ) as response:
            response.raw.read(MAX_RESPONSE_BYTES, decode_content=True)
            headers = dict(response.headers)
            status_code = response.status_code
            final_url = response.url

    except requests.RequestException as exc:
        raise HTTPException(status_code=502, detail=f"Could not reach target: {exc.__class__.__name__}")

    
    findings = []

    if urlparse(target).scheme != "https":
        findings.append(finding(
            "HTTPS not used", "High",
            "The submitted URL uses HTTP rather than HTTPS.",
            "Use HTTPS with a valid TLS certificate for APIs that transmit credentials or sensitive data."
        ))
    else:
        findings.append(finding(
            "HTTPS used", "Info",
            "The submitted URL uses HTTPS. This check does not validate the full TLS configuration.",
            "Periodically review TLS versions, certificate validity, and cipher configuration."
        ))

    for header, purpose in SECURITY_HEADERS.items():
        if header not in headers:
            severity = "Medium" if header in ("Strict-Transport-Security", "X-Content-Type-Options") else "Low"
            findings.append(finding(
                f"Missing {header}", severity,
                f"Response does not include {header}. {purpose}",
                f"Review whether {header} is appropriate for this API and configure it at the application or gateway."
            ))

    cors = headers.get("Access-Control-Allow-Origin")
    if cors == "*":
        findings.append(finding(
            "Wildcard CORS origin", "Medium",
            "Access-Control-Allow-Origin is set to '*'. This may be unsuitable for APIs handling sensitive data.",
            "Restrict allowed origins to trusted domains where browser-based access is required."
        ))
    elif cors:
        findings.append(finding(
            "CORS origin declared", "Info",
            f"Access-Control-Allow-Origin is set to '{cors}'. This value alone does not establish whether the policy is safe.",
            "Compare allowed origins with the application's intended trusted frontend origins."
        ))
    else:
        findings.append(finding(
            "No CORS allow-origin header", "Info",
            "No Access-Control-Allow-Origin header was observed in this response.",
            "If browser clients need cross-origin access, configure a narrowly scoped CORS policy."
        ))

    server = headers.get("Server")
    if server:
        findings.append(finding(
            "Server banner disclosed", "Low",
            f"The response exposes a Server header: '{server}'.",
            "Consider minimizing unnecessary version or technology disclosure."
        ))

    powered = headers.get("X-Powered-By")
    if powered:
        findings.append(finding(
            "Technology banner disclosed", "Low",
            f"The response exposes X-Powered-By: '{powered}'.",
            "Remove unnecessary technology-identifying response headers."
        ))

    allow = headers.get("Allow")
    if allow:
        findings.append(finding(
            "HTTP methods advertised", "Info",
            f"Allow header reports: {allow}.",
            "Confirm that only required methods are enabled and enforce authorization server-side."
        ))

    counts = {level: sum(1 for item in findings if item["severity"] == level)
              for level in ("Critical", "High", "Medium", "Low", "Info")}
    return {
        "target": target,
        "final_url": final_url,
        "status_code": status_code,
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
        "findings": findings,
        "summary": counts,
        "note": "Passive, single-request assessment only. Findings require manual validation."
    }
