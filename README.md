# api-guardian

A production-ready CLI tool for **passive API security analysis**. api-guardian inspects HTTP responses and gateway behavior to detect misconfigurations, exposure risks, and missing protections — without exploitation or intrusive testing.

```
api-guardian https://api.example.com
```

---

## Table of Contents

- [Features](#features)
- [Security Modules](#security-modules)
- [Risk Scoring](#risk-scoring)
- [Installation](#installation)
- [Usage](#usage)
- [CLI Options](#cli-options)
- [Output Examples](#output-examples)
- [CI/CD Integration](#cicd-integration)
- [Architecture](#architecture)
- [Safety Constraints](#safety-constraints)
- [Development](#development)
- [Contributing](#contributing)
- [License](#license)

---

## Features

| Module | What it checks |
|--------|----------------|
| Rate Limiting | HTTP 429, Retry-After, rate-limit headers, burst behavior |
| CORS Policy | Wildcard origins, credential misconfigurations, origin reflection |
| Exposed Headers | Server version, framework leaks, debug/internal headers |
| Data Leaks | Emails, JWTs, passwords, internal IPs, DB errors, stack traces |
| Security Headers | CSP, HSTS, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| Bonus | OpenAPI/Swagger detection, GraphQL endpoints, API version tracking |

Additional capabilities:

- JSON export for automation and dashboards
- Postman collection export from discovered endpoints
- CI/CD security gate (`--fail-on-high-risk`)
- Async HTTP with safe, low-volume probing (13 requests max per scan)

---

## Security Modules

### 1. Rate Limit Detection

Sends a controlled number of requests (8 sequential + 5 burst) and observes:

- `429 Too Many Requests` responses
- `Retry-After` headers
- `X-RateLimit-Limit` / `X-RateLimit-*` headers

| Result | Risk |
|--------|------|
| No rate limiting detected | HIGH |
| Weak rate limiting (late 429) | MEDIUM |
| Proper rate limiting (early 429 or headers) | LOW / SAFE |

### 2. CORS Security Analysis

Inspects `Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials`, and `Access-Control-Allow-Methods`.

| Condition | Classification |
|-----------|----------------|
| No CORS headers (default deny) | Secure |
| Wildcard `*` without credentials | Misconfigured |
| Wildcard `*` with credentials | Critical Exposure |
| Origin reflection without validation | Critical Exposure |

### 3. Exposed Headers Analysis

Flags version disclosure and framework leaks in response headers:

- `Server` (nginx, Apache, IIS, etc.)
- `X-Powered-By` (Express, PHP, etc.)
- Framework-specific headers (Laravel, ASP.NET, Symfony)
- Debug/internal headers (`X-Debug`, `X-Runtime`, `X-Backend-Server`)

### 4. Sensitive Data Leak Detection

Regex-based scanning of API response bodies for:

- Email addresses
- Phone numbers
- API keys and AWS access keys
- JWT tokens
- Password fields in JSON
- Internal IP addresses (10.x, 172.16–31.x, 192.168.x)
- Database error messages
- Stack traces and debug mode indicators

Also probes common error paths (`/error`, `/debug`, `/api/error`) passively.

### 5. Security Headers Validation

Checks presence and reports missing:

| Header | Purpose |
|--------|---------|
| `Content-Security-Policy` | XSS and injection prevention |
| `Strict-Transport-Security` | HTTPS enforcement |
| `X-Content-Type-Options` | MIME sniffing prevention |
| `Referrer-Policy` | Referrer leakage control |
| `Permissions-Policy` | Browser feature restrictions |
| `X-Frame-Options` | Clickjacking prevention |

---

## Risk Scoring

Score starts at **100** and deductions are applied:

| Finding | Deduction |
|---------|-----------|
| No rate limiting | -30 |
| Weak rate limiting | -15 |
| CORS wildcard + credentials | -25 |
| CORS misconfiguration | -12 |
| Critical sensitive data leak | -30 |
| High severity data exposure | -20 |
| Minor data exposure | -10 |
| Server version exposed | -10 |
| Framework header leak | -8 |
| Debug headers exposed | -8 |
| Missing critical security headers | -10 |
| OpenAPI schema exposed | -5 |
| GraphQL endpoint detected | -3 |

| Score Range | Level |
|-------------|-------|
| 85–100 | SAFE |
| 70–84 | LOW RISK |
| 50–69 | MEDIUM RISK |
| 30–49 | HIGH RISK |
| 0–29 | CRITICAL RISK |

---

## Installation

### From source

```bash
git clone https://github.com/TurkerAlbayrak/api-guardian.git
cd api-guardian
npm install
```

### Run directly

```bash
node cli/index.js https://api.example.com
```

### Global install (local)

```bash
npm link
api-guardian https://api.example.com
```

**Requirements:** Node.js 18+ (uses native `fetch`)

---

## Usage

### Basic scan

```bash
api-guardian https://api.example.com
api-guardian https://api.example.com/v1/users
```

URLs without a protocol default to `https://`.

### JSON output

```bash
api-guardian https://api.example.com --json
api-guardian https://api.example.com --json > report.json
```

### Postman collection export

```bash
api-guardian https://api.example.com --postman collection.postman.json
```

Exports a Postman v2.1 collection with baseline request, discovered OpenAPI paths, GraphQL endpoints, and API versions.

### Skip bonus modules (faster scan)

```bash
api-guardian https://api.example.com --no-bonus
```

### Quiet mode (no progress output)

```bash
api-guardian https://api.example.com --quiet
```

---

## CLI Options

| Option | Description |
|--------|-------------|
| `<url>` | Target API URL (required) |
| `--json` | Output results as JSON |
| `--fail-on-high-risk` | Exit code 1 if risk exceeds threshold (CI gate) |
| `--fail-threshold <level>` | Threshold: `CRITICAL`, `HIGH`, or `MEDIUM` (default: `HIGH`) |
| `--postman <file>` | Export Postman collection to file |
| `--no-bonus` | Skip OpenAPI, GraphQL, and version detection |
| `--quiet` | Suppress progress messages |
| `--version` | Show version |
| `--help` | Show help |

---

## Output Examples

### Terminal report

```
⚙️  API-GUARDIAN REPORT

Target: https://api.example.com
━━━━━━━━━━━━━━━━━━━━━━━
🚦 RATE LIMITING
- Status: NOT DETECTED ❌
- Risk: HIGH
- Limit type: missing
- Observation: No rate limiting detected across 13 requests
━━━━━━━━━━━━━━━━━━━━━━━
🌐 CORS POLICY
- Access-Control-Allow-Origin: *
- Credentials: TRUE ⚠️
- Status: CRITICAL MISCONFIGURATION
- Risk: CRITICAL
━━━━━━━━━━━━━━━━━━━━━━━
📊 FINAL RISK SCORE: 28/100 (CRITICAL RISK)

💡 RECOMMENDATIONS:
- Implement rate limiting (IP + token based)
- Fix CORS policy (avoid wildcard with credentials, validate origins)
```

### JSON structure

```json
{
  "target": "https://api.example.com",
  "timestamp": "2026-06-13T12:00:00.000Z",
  "durationMs": 45000,
  "rateLimit": { "status": "NOT DETECTED", "risk": "HIGH", ... },
  "cors": { "status": "CRITICAL MISCONFIGURATION", "risk": "CRITICAL", ... },
  "headers": { "status": "INCOMPLETE", "securityHeaders": [...], ... },
  "leaks": { "status": "CLEAN", "findings": [], ... },
  "bonus": { "openapi": {...}, "graphql": {...}, "versions": {...} },
  "score": {
    "score": 28,
    "level": "CRITICAL RISK",
    "recommendations": [...]
  }
}
```

---

## CI/CD Integration

Use api-guardian as a security gate in your pipeline. The command exits with code `1` when risk exceeds the configured threshold.

### GitHub Actions

```yaml
name: API Security Scan

on:
  push:
    branches: [main]
  pull_request:

jobs:
  api-security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-node@v4
        with:
          node-version: '20'

      - name: Install api-guardian
        run: |
          git clone https://github.com/TurkerAlbayrak/api-guardian.git /tmp/api-guardian
          cd /tmp/api-guardian && npm install

      - name: Run security scan
        run: |
          node /tmp/api-guardian/cli/index.js https://api.example.com \
            --fail-on-high-risk \
            --json > scan-results.json

      - name: Upload scan report
        uses: actions/upload-artifact@v4
        with:
          name: api-security-report
          path: scan-results.json
```

### GitLab CI

```yaml
api-security:
  image: node:20
  script:
    - git clone https://github.com/TurkerAlbayrak/api-guardian.git /tmp/api-guardian
    - cd /tmp/api-guardian && npm install
    - node /tmp/api-guardian/cli/index.js $API_URL --fail-on-high-risk --json > scan-results.json
  artifacts:
    paths:
      - scan-results.json
```

### Strict gate (fail on MEDIUM risk or above)

```bash
api-guardian https://api.example.com --fail-on-high-risk --fail-threshold MEDIUM
```

---

## Architecture

```
api-guardian/
├── cli/
│   └── index.js              # CLI entry point (commander)
├── core/
│   ├── fetcher.js            # Async HTTP client, URL normalization
│   ├── analyzer.js           # Orchestrates all scan modules
│   └── scorer.js             # Risk scoring and CI gate logic
├── scanners/
│   ├── rate_limit.js         # Rate limiting detection
│   ├── cors.js               # CORS policy analysis
│   ├── headers.js            # Security headers + exposure
│   └── leaks.js              # Sensitive data leak scanning
├── detectors/
│   ├── sensitive_data.js     # Regex patterns for data leaks
│   └── exposure.js           # Header version/framework detection
├── bonus/
│   ├── openapi.js            # OpenAPI/Swagger discovery
│   ├── graphql.js            # GraphQL endpoint detection
│   ├── version.js            # API version path tracking
│   └── postman.js            # Postman collection export
├── report/
│   └── formatter.js          # CLI and JSON formatters
├── test/
│   └── unit.test.js          # Unit tests
├── index.js                  # Library entry point
└── package.json
```

### Scan flow

```
URL Input → normalizeUrl() → fetchUrl() (baseline)
                ↓
    ┌───────────┼───────────┬───────────┐
    ↓           ↓           ↓           ↓
 rate_limit   cors    headers    leaks
    ↓           ↓           ↓           ↓
    └───────────┼───────────┴───────────┘
                ↓
         bonus (openapi, graphql, versions)
                ↓
         calculateScore()
                ↓
    formatReport() / formatJson()
```

---

## Safety Constraints

api-guardian is designed for **passive, non-invasive** security auditing:

| Allowed | Not allowed |
|---------|-------------|
| Low-volume HTTP GET/POST | Brute force attacks |
| Header inspection | Payload injection |
| Response body pattern matching | Exploitation attempts |
| Common path probing (`/graphql`, `/openapi.json`) | Authentication bypass attempts |
| Max ~13 requests per rate-limit probe | High-volume flooding |

The default `User-Agent` identifies the tool: `api-guardian/1.0.0 (security-audit; passive)`.

---

## Development

### Run tests

```bash
npm test
```

### Run against a target

```bash
node cli/index.js https://httpbin.org/get
```

### Use as a library

```javascript
const { analyze, formatReport } = require('api-guardian');

const results = await analyze('https://api.example.com');
console.log(formatReport(results));
console.log(results.score);
```

---

## Contributing

Contributions are welcome. Please ensure:

1. All tests pass: `npm test`
2. Changes maintain passive-only scanning behavior
3. New detectors include unit tests
4. No secrets or credentials in commits

---

## License

MIT License — see [LICENSE](LICENSE).

---

## Disclaimer

api-guardian performs passive security observation only. Results are indicative, not a substitute for professional penetration testing or compliance audits. Always obtain authorization before scanning APIs you do not own.
