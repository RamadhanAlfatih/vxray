<p align="center">
  <img src="https://img.shields.io/badge/python-3.10+-blue.svg" alt="Python">
  <img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License">
  <img src="https://img.shields.io/badge/modules-17-orange.svg" alt="Modules">
  <img src="https://img.shields.io/badge/payloads-323+-red.svg" alt="Payloads">
  <img src="https://img.shields.io/badge/OWASP-Top%2010%202025-blueviolet.svg" alt="OWASP">
</p>

<h1 align="center">VXRay</h1>
<h3 align="center">Modern Web Vulnerability Scanner</h3>

<p align="center">
  A comprehensive CLI-based web penetration testing tool with 17 detection modules, 323+ payloads, async crawling, deep endpoint discovery, subdomain enumeration, and false-positive reduction.<br>
  Inspired by <a href="https://github.com/chaitin/xray">xray</a> and <a href="https://github.com/projectdiscovery/nuclei">Nuclei</a>.
</p>

```
 ██╗   ██╗██╗  ██╗██████╗  █████╗ ██╗   ██╗
 ██║   ██║╚██╗██╔╝██╔══██╗██╔══██╗╚██╗ ██╔╝
 ██║   ██║ ╚███╔╝ ██████╔╝███████║ ╚████╔╝
 ╚██╗ ██╔╝ ██╔██╗ ██╔══██╗██╔══██║  ╚██╔╝
  ╚████╔╝ ██╔╝ ██╗██║  ██║██║  ██║   ██║
   ╚═══╝  ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝
```

---

## ✨ Features

- **17 Detection Modules** — SQLi, XSS, RCE, SSTI, XXE, LFI, SSRF, CRLF, CORS, JWT, Open Redirect, Security Headers, Directory Brute-force, Info Disclosure, File Upload, Tech Fingerprinting, Default Credentials
- **323+ Payloads** — including WAF bypass techniques, encoding tricks, and multi-engine support
- **Deep Endpoint Discovery** — crawls HTML, parses JS files, extracts from robots.txt/sitemap.xml, HTML comments, and `data-*` attributes
- **Authenticated Scanning** — pass cookies and custom headers to crawl and test behind login
- **Live Subdomain Probing** — discovers subdomains via crt.sh, probes each one, and shows a color-coded status table
- **Default Credential Testing** — tests 8 common products (WordPress, Tomcat, Jenkins, phpMyAdmin, Grafana, etc.) with 43 credential pairs
- **False Positive Reduction** — canary tests, baseline comparison, natural variance detection, double verification
- **3 Scan Modes** — `passive` (safe, no injection), `normal` (balanced), `aggressive` (all payloads, faster)
- **xray-Style Process Logging** — real-time payload execution, error reporting, and periodic stats
- **Professional Reports** — HTML (dark dashboard), JSON, Markdown
- **Async Engine** — concurrent scanning with `aiohttp`, configurable threads and delays

---

## 🚀 Quick Start

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/vxray.git
cd vxray

# Install dependencies
pip install -r requirements.txt

# Run your first scan
python vxray.py -u https://target.com
```

---

## 📦 Installation

**Requirements:** Python 3.10+ and `aiohttp`

```bash
pip install -r requirements.txt
```

That's it — single dependency, no complex setup.

---

## 📖 Usage

### Basic Scan (all 17 modules)
```bash
python vxray.py -u https://target.com
```

### Scan with Subdomain Discovery
```bash
python vxray.py -u https://target.com --subdomain
```

### Specific Modules Only
```bash
python vxray.py -u https://target.com --modules sqli,xss,rce,ssti,lfi
```

### Authenticated Scan (as logged-in user)
```bash
python vxray.py -u https://target.com \
  --cookies "session=abc123; csrf_token=xyz789" \
  --headers '{"Authorization": "Bearer eyJhbGciOi..."}'
```

### Aggressive Mode (full power)
```bash
python vxray.py -u https://target.com --aggressive
```

### Passive Mode (safe, no injection)
```bash
python vxray.py -u https://target.com --passive
```

### Stealth Mode with Proxy
```bash
python vxray.py -u https://target.com --stealth --proxy http://127.0.0.1:8080 --delay 2.0
```

### Generate Reports
```bash
python vxray.py -u https://target.com -o report.html
python vxray.py -u https://target.com --json-output results.json --html-output report.html
```

---

## 🖥️ Process Output

VXRay displays real-time xray-style process information during scanning:

```
[INFO] 2026-04-13 16:01:20 script vxray-sqli run payload error-single_quote -> https://target.com/page?id=1
[INFO] 2026-04-13 16:01:20 script vxray-sqli run payload error-or_true_sq -> https://target.com/page?id=1
[ERRO] 2026-04-13 16:01:21 script vxray-rce run payload linux_newline_expr err: timeout
[INFO] 2026-04-13 16:01:22 script vxray-lfi run payload linux_double_dot_bypass -> https://target.com/dl?f=x
[*] scanned: 12, pending: 34, requestSent: 847, latency: 124.50ms, failedRatio: 2.15%, findings: 3

[VULN] 2026-04-13 16:01:23  CRITICAL  SQL Injection (Error-Based) - MySQL
       URL:      https://target.com/page?id=1
       Param:    id
       Evidence: You have an error in your SQL syntax; check the manual...

[VULN] 2026-04-13 16:01:24 script vxray-rce payload linux_pipe_expr HIT https://target.com/api/ping?h=1
[*] scanned: 18, pending: 28, requestSent: 1203, latency: 118.92ms, failedRatio: 1.87%, findings: 5
```

### Subdomain Probe Table
```
  Subdomain                                    Status   Title
  ───────────────────────────────────────────── ──────── ──────────────────────────────
  ◉ api.target.com                              200      API Gateway v2
  ◎ staging.target.com                          302      Redirect to login
  ◎ admin.target.com                            403      Forbidden
  ○ old.target.com                              503      Service Unavailable

[INFO] Live subdomains: 3 / 47
```

### Scan Summary
```
═════════════════════════════════════════════════════════════════
  SCAN COMPLETE
═════════════════════════════════════════════════════════════════

  Target:          https://target.com
  Duration:        14.3s
  URLs Crawled:    47
  Requests Sent:   1203
  Avg Latency:     118.92ms
  Failed Ratio:    1.87%
  Technologies:    Nginx 1.24, PHP 8.2, Laravel, React

  ┌─────────────────────────────┐
  │  Findings: 13               │
  ├─────────────────────────────┤
  │  ● Critical:  4             │
  │  ● High:      4             │
  │  ● Medium:    3             │
  │  ● Info:      2             │
  └─────────────────────────────┘

  ⚠ CRITICAL RISK — Immediate action required
```

---

## 🔍 Detection Modules

### 17 Modules — 323+ Payloads

| # | Module | Key | Payloads | OWASP 2025 |
|---|--------|-----|----------|------------|
| 1 | SQL Injection | `sqli` | 46 (error/boolean/time-blind, 7 DB engines) | A05: Injection |
| 2 | Cross-Site Scripting | `xss` | 26 reflected + 30 DOM patterns | A05: Injection |
| 3 | Command Injection | `rce` | 43 (Linux/Windows/code, bypass tricks) | A05: Injection |
| 4 | Template Injection | `ssti` | 14 (Jinja2, Twig, FreeMarker, Pebble, ERB, Velocity) | A05: Injection |
| 5 | XML External Entity | `xxe` | 8 (file read, PHP filter, content-type switch) | A05: Injection |
| 6 | Path Traversal / LFI | `lfi` | 34 (encoding, null-byte, PHP wrappers, Java) | A01: Broken Access Control |
| 7 | SSRF | `ssrf` | 10 (localhost, AWS/GCP metadata, IP bypass) | A01: Broken Access Control |
| 8 | Open Redirect | `redirect` | 12 bypass techniques | A01: Broken Access Control |
| 9 | CRLF Injection | `crlf` | 5 (header injection, response splitting, Unicode) | A05: Injection |
| 10 | CORS Misconfiguration | `cors` | 5 (origin reflection, null, prefix bypass) | A02: Misconfiguration |
| 11 | JWT Misconfiguration | `jwt` | 4 checks (alg:none, weak alg, sensitive data, no exp) | A07: Auth Failures |
| 12 | Security Headers | `headers` | 15+ checks (HSTS, CSP, cookies, CORS, Referrer) | A02: Misconfiguration |
| 13 | Directory Brute-force | `dirbrute` | 60 sensitive paths (.env, .git, admin, actuator) | A02: Misconfiguration |
| 14 | Info Disclosure | `info` | 15 patterns (AWS keys, tokens, IPs, stack traces) | A02: Misconfiguration |
| 15 | File Upload | `upload` | 4 (double ext, null byte, SVG XSS, PHTML) | A01: Broken Access Control |
| 16 | Tech Fingerprint | `techdetect` | 40+ signatures (servers, frameworks, CMS, WAFs) | A02: Misconfiguration |
| 17 | Default Credentials | `defaultcreds` | 43 cred pairs across 8 products | A07: Auth Failures |

### Default Credential Targets

| Product | Detection | Credentials Tested |
|---------|-----------|-------------------|
| WordPress | `/wp-login.php` | admin/admin, admin/password, admin/123456, etc. |
| Apache Tomcat | `/manager/html` (401) | tomcat/tomcat, tomcat/s3cret, admin/admin, etc. |
| Jenkins | `/login` | admin/admin, admin/jenkins, admin/password, etc. |
| phpMyAdmin | `/phpmyadmin/` | root/(empty), root/root, root/password, etc. |
| Grafana | `/login` | admin/admin, admin/grafana, admin/password |
| Spring Actuator | `/actuator` | admin/admin, user/password, actuator/actuator |
| Adminer | `/adminer.php` | root/(empty), root/root, admin/admin |
| Generic Basic Auth | `/admin/` (401) | admin/admin, root/root, test/test, etc. |

---

## ⚡ Scan Modes

| Feature | `--passive` | Normal (default) | `--aggressive` |
|---------|-------------|-----------------|----------------|
| Header analysis | ✅ | ✅ | ✅ |
| Tech detection | ✅ | ✅ | ✅ |
| Directory brute | ✅ | ✅ | ✅ |
| Info disclosure | ✅ | ✅ | ✅ |
| CORS / JWT | ✅ | ✅ | ✅ |
| Default creds | ✅ | ✅ | ✅ |
| SQLi (error/boolean) | ❌ | ✅ | ✅ |
| SQLi (time-based) | ❌ | ✅ | ✅ |
| XSS / RCE / LFI | ❌ | ✅ | ✅ |
| SSTI / XXE / SSRF | ❌ | ✅ | ✅ |
| Request delay | Normal | Normal | 0.3x (faster) |
| Thread count | Normal | Normal | 2x (max 30) |

---

## 🛡️ False Positive Reduction

VXRay uses multiple techniques to minimize false positives:

1. **Canary Verification** — After detecting a potential vuln, sends a clean request to confirm the marker doesn't appear naturally
2. **Natural Variance Detection** — For boolean-based checks, measures natural response variance before flagging differences as injection
3. **Double Pair Verification** — Boolean SQLi uses two independent true/false condition pairs
4. **Context-Aware Detection** — XSS checks reflection context (HTML body, attribute, JS, comment) before testing context-appropriate payloads
5. **Custom 404 Baseline** — DirBrute module requests a known-nonexistent path first and compares against it
6. **Content Pattern Matching** — Sensitive file detection verifies actual file content, not just HTTP 200

---

## 🗂️ Project Structure

```
vxray/
├── vxray.py                    # CLI entry point
├── requirements.txt            # Dependencies (aiohttp)
├── LICENSE                     # MIT License
├── DISCLAIMER.md               # Legal disclaimer
├── CONTRIBUTING.md              # Contribution guide
│
├── core/
│   ├── engine.py               # Scan orchestrator + stats + live subdomain probe
│   ├── config.py               # Data models (ScanConfig, Finding, ScanResults)
│   ├── crawler.py              # Deep endpoint discovery crawler
│   └── subdomain.py            # Subdomain discovery (crt.sh + common prefixes)
│
├── modules/
│   ├── base.py                 # Base module + FP verification helpers
│   ├── sqli.py                 # SQL Injection (46 payloads, 7 DB engines)
│   ├── xss.py                  # XSS (26 payloads + DOM analysis)
│   ├── rce.py                  # RCE (43 payloads, Linux/Windows/code)
│   ├── lfi.py                  # LFI (34 payloads, encoding bypasses)
│   ├── ssrf.py                 # SSRF (cloud metadata, IP bypass)
│   ├── ssti.py                 # SSTI (8 template engines)
│   ├── xxe.py                  # XXE (file read, PHP wrappers)
│   ├── redirect.py             # Open Redirect (12 bypass techniques)
│   ├── crlf.py                 # CRLF Injection
│   ├── cors.py                 # CORS Misconfiguration
│   ├── jwt.py                  # JWT Analysis
│   ├── security_headers.py     # Security Headers + Cookie flags
│   ├── dir_brute.py            # Directory Brute-force (60 paths)
│   ├── info_disclosure.py      # Secret/Key/IP detection
│   ├── upload.py               # File Upload testing
│   ├── tech_detect.py          # Tech fingerprinting (40+ techs)
│   └── default_creds.py        # Default credentials (8 products)
│
├── utils/
│   ├── http_client.py          # Async HTTP client + stats tracking
│   ├── logger.py               # xray-style logging + ScanStats
│   └── banner.py               # CLI banner and summary
│
└── reports/
    └── generator.py            # HTML / JSON / Markdown reports
```

---

## 📋 CLI Reference

```
Target:
  -u, --url URL            Target URL (required)
  --subdomain              Enable subdomain discovery + live probing

Scan Options:
  --modules MODULES        Comma-separated modules (default: all)
  --depth N                Crawl depth (default: 3)
  --max-urls N             Max URLs to crawl (default: 200)
  --timeout N              Request timeout seconds (default: 15)
  --delay N                Delay between requests seconds (default: 0.1)
  --threads N              Concurrent threads (default: 10)
  --js-crawl               Enable JS rendering (requires playwright)
  --stealth                Random User-Agent, increased delays
  --aggressive             All payloads, 2x threads, faster
  --passive                Safe mode: no injection, headers/info/creds only

Output:
  -o, --output FILE        Output file (.html / .json / .md)
  --json-output FILE       JSON report path
  --html-output FILE       HTML report path
  -v, --verbose            Verbose debug output
  -q, --quiet              Only show findings

Advanced:
  --headers JSON           Custom headers: '{"Authorization": "Bearer xxx"}'
  --cookies STRING         Cookies: 'session=abc; token=xyz'
  --proxy URL              HTTP proxy: http://127.0.0.1:8080
  --user-agent STRING      Custom User-Agent
  --scope MODE             strict | subdomain | loose
  --no-verify-ssl          Skip SSL verification
```

---

## 🌐 OWASP Top 10 2025 Coverage

| OWASP 2025 Category | VXRay Modules |
|---------------------|---------------|
| A01: Broken Access Control | `lfi`, `ssrf`, `redirect`, `upload`, `dirbrute` |
| A02: Security Misconfiguration | `headers`, `cors`, `dirbrute`, `info`, `techdetect` |
| A03: Software Supply Chain | Package file detection (`.env`, `package.json`, `composer.json`) |
| A04: Cryptographic Failures | `jwt` analysis, SSL checks, weak cookie flags |
| A05: Injection | `sqli`, `xss`, `rce`, `ssti`, `xxe`, `crlf` |
| A06: Insecure Design | Security header analysis, debug endpoint detection |
| A07: Authentication Failures | `jwt` misconfig, `defaultcreds`, session analysis |
| A08: Integrity Failures | Dependency/config file exposure detection |
| A09: Logging Failures | Debug endpoint detection (actuator, trace, elmah) |
| A10: Exceptional Conditions | Error message / stack trace disclosure |

---

## ⚠️ Legal Disclaimer

**This tool is for authorized security testing only.**

Always obtain explicit written permission before scanning any target. Unauthorized scanning may violate computer crime laws. See [DISCLAIMER.md](DISCLAIMER.md) for full details.

The developers are not responsible for any misuse. Use responsibly.

---

## 🤝 Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

Ways to contribute:
- Add new detection modules or payloads
- Improve false positive detection
- Add support for new default credential targets
- Report bugs or suggest features

---

## 📚 Credits

- Inspired by [xray](https://github.com/chaitin/xray) by Chaitin Tech
- Inspired by [Nuclei](https://github.com/projectdiscovery/nuclei) by ProjectDiscovery
- OWASP Top 10 2025 standards
- Payload research from [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings), [HackTricks](https://book.hacktricks.xyz/), and [PortSwigger Research](https://portswigger.net/research)

---

<p align="center">
  <b>Built for security researchers, by security researchers.</b><br>
  If this tool helps you, consider giving it a ⭐
</p>
