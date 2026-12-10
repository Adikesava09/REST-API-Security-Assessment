# REST API Security Assessment and Vulnerability Detection Framework

A Python-based REST API security assessment tool built using FastAPI. It performs passive security checks on API endpoints, identifies potential security misconfigurations, and generates a JSON assessment report.

## Project Overview

This project helps identify common REST API security configuration issues through a passive, single-request assessment.

It provides a simple web dashboard where users can submit an API endpoint and review security observations, severity levels, and remediation recommendations.

## Features

- **HTTPS Check:** Identifies whether the API endpoint uses HTTPS.
- **Security Header Analysis:** Checks for important security headers.
- **CORS Observation:** Checks the `Access-Control-Allow-Origin` response header.
- **Server Information Disclosure:** Identifies exposed server technology information.
- **HTTP Methods Observation:** Reviews the `Allow` response header when available.
- **Severity Classification:** Categorizes findings by severity.
- **Remediation Recommendations:** Provides suggestions for improving API security.
- **JSON Report Export:** Downloads assessment results in JSON format.
- **Web Dashboard:** Provides a simple interface for running assessments.

## Security Checks

The tool checks for the presence of:

- Strict-Transport-Security (HSTS)
- Content-Security-Policy (CSP)
- X-Content-Type-Options
- X-Frame-Options
- Referrer-Policy
- Permissions-Policy
- Access-Control-Allow-Origin

It also observes server-related response headers and available HTTP method information.

## Technologies Used

- Python
- FastAPI
- HTML
- CSS
- JavaScript
- HTTP Requests
- JSON

## Screenshots

### Dashboard
![REST API Security Assessment Dashboard](screenshots/dashboard.png)

### Scan Results
![REST API Security Assessment Results](screenshots/scan-results.png)

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/Adikesava09/REST-API-Security-Assessment.git
```

### 2. Open the project directory

```bash
cd REST-API-Security-Assessment
```

### 3. Install dependencies

```bash
py -m pip install -r requirements.txt
```

### 4. Start the application

```bash
py -m uvicorn app.main:app --host 127.0.0.1 --port 8001
```

### 5. Open the dashboard

Visit:

```text
http://127.0.0.1:8001
```

Enter an API endpoint and start the assessment.

## Sample Assessment

A test assessment was performed against:

```text
https://jsonplaceholder.typicode.com/posts/1
```

Observed results:

| Finding Category | Count |
|---|---:|
| Critical | 0 |
| High | 0 |
| Medium | 1 |
| Low | 6 |
| Informational | 2 |

The assessment identified missing or undisclosed security headers and server information.

**Note:** These are automated observations, not confirmed exploitable vulnerabilities. Findings should be manually validated in the context of the API.

## Project Limitations

- Performs passive, single-request GET assessments.
- Does not perform brute-force attacks or fuzzing.
- Does not test SQL injection or other exploit payloads.
- Does not perform authenticated access-control testing.
- Does not provide complete OWASP API Security Top 10 coverage.
- Some security headers may not be applicable to every API endpoint.
- Automatic HTTP redirects are disabled in this MVP.

## Responsible Use

Use this tool only against APIs that you own or have explicit permission to assess.

Do not scan systems without authorization. The developer is not responsible for unauthorized use.

## Future Enhancements

- More detailed API security checks.
- Authentication and authorization assessment in authorized test environments.
- Improved finding validation and severity classification.
- PDF assessment report generation.
- Educational mapping to OWASP API Security Top 10.

## Author

**Adikesava Vadde**

GitHub: https://github.com/Adikesava09

---

*Built as a practical cybersecurity project to understand REST API security assessment, HTTP response analysis, and security misconfiguration detection.*
