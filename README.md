# WebVulnScan Pro — All Features Edition

> **⚠️ ETHICS WARNING:** This tool is intended **exclusively** for authorized penetration testing and security research on systems you own or have explicit written permission to test. Unauthorized scanning is illegal in most jurisdictions. Use responsibly.

---

## Description

**WebVulnScan Pro** is a desktop-based web vulnerability scanner built with Python and Tkinter. It provides a unified graphical interface for orchestrating multiple industry-standard security tools (nmap, Nikto, Gobuster, WhatWeb, sslscan, sqlmap) alongside its own built-in checks — all in one place.

The tool is designed for security professionals, students, and researchers who want a point-and-click environment to:
- Perform comprehensive reconnaissance on a target web application
- Automatically identify common vulnerabilities (missing headers, SQLi, exposed directories, SSL weaknesses, open ports)
- Generate professional deliverables including HTML/PDF reports, a Business Impact Analysis (BIA), and Proof-of-Concept (PoC) artifacts

---

## Features

### 🔍 Scanning Modules

| Module | Tool | What It Does |
|---|---|---|
| Port Scan | `nmap` | Discovers open TCP ports; flags risky services (FTP, RDP, SSH, SMTP) |
| Web Vulnerability Scan | `Nikto` | Checks for thousands of known web server issues |
| Directory Brute-force | `Gobuster` | Finds hidden/exposed directories using wordlists |
| Tech Fingerprinting | `WhatWeb` + built-in | Detects server, CMS, frameworks, outdated JS libraries |
| SSL/TLS Analysis | `sslscan` + built-in | Validates certificate validity, HSTS headers, cipher weaknesses |
| SQL Injection | `sqlmap` + built-in | Auto-escalation SQLi testing (configurable risk/level) |
| Security Headers Check | Built-in | Detects missing CSP, X-Frame-Options, HSTS headers |
| Tech Stack Detection | `builtwith` (async) | Identifies technologies from live HTTP responses |
| Screenshots | Headless Chromium | Captures visual state of the target URL |

### 🖥️ GUI Interface (Tkinter)
- **Scan Tab** — target URL input, module toggles, progress bar, live log output
- **Results Tab** — sortable vulnerability treeview + severity pie chart (matplotlib)
- **Settings Tab** — configurable tool paths, timeouts, retry counts, SQLmap options

### 🔐 Authentication & Session Support
- Pre-scan login via HTTP POST (stores session cookies for authenticated scanning)
- Configurable username/password field names

### ⚙️ Scan Control Options
- **Dry-run mode** — validate configuration without executing external tools
- **Rate limiting** — configurable delay between HTTP requests
- **robots.txt respect** — optionally honour crawl restrictions
- **Stop scan** — graceful mid-scan cancellation

### 📋 Reporting & Deliverables
- **HTML Report** — full scan results exported to a styled HTML file
- **PDF Report** — HTML-to-PDF via `wkhtmltopdf`
- **Business Impact Analysis (BIA)** — structured report covering:
  - Abstract & executive summary
  - Target research (site name, description, category, global rank)
  - Technology stack breakdown
  - Vulnerability table with severity ratings
  - Impact analysis narrative
  - Remediation recommendations
  - Code/tools inventory
  - PoC artifact references (screenshots, tool outputs)
  - Exported as both `.html` and `.txt`
- **Scan History** — persistent JSON history with per-scan vulnerability summaries

---

## Requirements

### Python (3.8+)
```
requests
beautifulsoup4
cryptography
matplotlib
tkinter  # usually bundled with Python
```

### System Tools (optional but recommended)
```
nmap
nikto
whatweb
gobuster
sslscan
sqlmap
chromium          # for screenshots
wkhtmltopdf       # for PDF export
```

### Wordlists (for Gobuster)
- Primary: `/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt`
- Fallback: `/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-small.txt`

---

## Installation

```bash
# 1. Clone or download the script
git clone <your-repo-url>
cd webvulnscan-pro

# 2. Install Python dependencies
pip install requests beautifulsoup4 cryptography matplotlib

# 3. Install system tools (Debian/Ubuntu example)
sudo apt install nmap nikto whatweb gobuster sslscan sqlmap chromium-browser wkhtmltopdf

# 4. Run the application
python3 vulnb.py
```

---

## Usage

### Starting the Application
```bash
python3 vulnb.py
```

### Basic Scan Workflow
1. Enter the target URL in the **Target URL** field (must start with `http://` or `https://`)
2. Check the modules you want to run (Port Scan, Nikto, WhatWeb, Gobuster, SSL)
3. Optionally configure authentication, dry-run mode, and rate limiting
4. Click **🚀 Start Scan** (or press `Ctrl+S`)
5. Monitor progress in the live log panel
6. Switch to the **Results** tab to review findings and the severity chart
7. Export reports using the buttons in the toolbar

### Keyboard Shortcuts
| Shortcut | Action |
|---|---|
| `Ctrl+S` | Start scan |
| `F11` | Toggle fullscreen |

### Configuration
Settings are persisted to `~/.webvulnscan_config.json`. You can customise:
- Tool binary paths (useful if tools are installed in non-standard locations)
- Per-tool timeouts and retry counts
- Gobuster wordlist path and thread count
- SQLmap risk/level options
- Screenshot browser path

---

## Severity Classification

| Severity | Examples |
|---|---|
| **High** | Missing CSP header, exposed FTP/RDP ports, outdated PHP, exposed directories, SQLi indicators |
| **Medium** | Missing X-Frame-Options, missing HSTS, open SSH port, outdated jQuery |
| **Low** | Open HTTP/HTTPS ports (informational), general configuration notes |

---

## Output Files

| File | Format | Contents |
|---|---|---|
| `<name>.html` | HTML | Full scan report with vulnerability table |
| `<name>.pdf` | PDF | Same as HTML, via wkhtmltopdf |
| `<name>_bia.html` | HTML | Business Impact Analysis report |
| `<name>_bia.txt` | Plain text | BIA in plain-text format |
| `<name>_chart.png` | PNG | Severity distribution pie chart |
| `~/.webvulnscan_history.json` | JSON | Persistent scan history |
| `~/.webvulnscan_config.json` | JSON | User configuration |

---

## Architecture

```
vulnb.py
├── load_config() / save_config()      # JSON config persistence
├── load_history() / save_history()    # JSON scan history
└── WebVulnScanApp (Tkinter GUI)
    ├── _build_ui()                    # Tab layout: Scan / Results / Settings
    ├── _scan_thread()                 # Main scan orchestration (threaded)
    │   ├── check_headers()            # HTTP security header analysis
    │   ├── detect_tech()              # HTML/header tech fingerprinting
    │   ├── detect_tech_with_builtwith()  # Async builtwith detection
    │   ├── port_scan()                # nmap wrapper
    │   ├── whatweb_scan()             # WhatWeb wrapper
    │   ├── nikto_scan()               # Nikto wrapper
    │   ├── gobuster_scan()            # Gobuster wrapper
    │   ├── check_directories()        # Built-in common path checks
    │   ├── check_sqli()               # Built-in SQLi probe
    │   ├── check_ssl()                # TLS certificate inspection
    │   └── sslscan_analysis()         # sslscan wrapper
    ├── run_tool()                     # Resilient subprocess runner (retries + backoff)
    ├── perform_login()                # Pre-scan session authentication
    ├── export_html_report()           # HTML report generator
    ├── export_pdf_report()            # PDF via wkhtmltopdf
    ├── generate_bia()                 # BIA report generator (HTML + TXT)
    ├── collect_research()             # Target research metadata
    ├── generate_abstract_and_recommendations()
    ├── generate_impact_analysis()
    ├── generate_chart()               # Matplotlib severity pie chart
    └── show_history()                 # Scan history viewer
```

---

## Ethical & Legal Notice

This software is provided for **educational and authorized penetration testing purposes only**.

- **Only scan systems you own or have explicit written permission to test.**
- Unauthorised scanning may violate the Computer Fraud and Abuse Act (CFAA), Computer Misuse Act, and equivalent laws in your jurisdiction.
- The authors accept no liability for misuse of this tool.

---

## License

This project is intended for educational use. Please review applicable laws in your jurisdiction before use.
