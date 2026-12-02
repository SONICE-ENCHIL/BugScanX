<div align="center">
    <img src="https://raw.githubusercontent.com/Ayanrajpoot10/bugscanx/refs/heads/main/assets/logo.png" width="128" height="128"/>
    <h1>BugScanX</h1>
    <p><b>All-in-One Tool for Finding SNI Bug Hosts</b></p>
    <p>🔍 Bug Host Discovery • 🌐 SNI Host Scanning • 🛡️ HTTP Analysis • 📊 Host Intelligence</p>
</div>

<p align="center">
    <img src="https://img.shields.io/github/stars/Ayanrajpoot10/bugscanx?color=e57474&labelColor=1e2528&style=for-the-badge"/>
    <img src="https://img.shields.io/pypi/dm/bugscan-x?color=67b0e8&labelColor=1e2528&style=for-the-badge"/>
    <img src="https://img.shields.io/pypi/v/bugscan-x?color=8ccf7e&labelColor=1e2528&style=for-the-badge"/>
    <img src="https://img.shields.io/github/license/Ayanrajpoot10/bugscanx?color=f39c12&labelColor=1e2528&style=for-the-badge"/>
    <img src="https://img.shields.io/github/last-commit/Ayanrajpoot10/bugscanx?color=9b59b6&labelColor=1e2528&style=for-the-badge"/>
</p>

<p align="center">
    <img src="https://img.shields.io/badge/Python-3.10+-3776ab?style=for-the-badge&logo=python&logoColor=white"/>
    <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS%20%7C%20Android-lightgrey?style=for-the-badge"/>
    <img src="https://img.shields.io/badge/Async-aiohttp%20%7C%20httpx-blue?style=for-the-badge"/>
</p>


## 📋 Table of Contents

- [🎯 Overview](#-overview)
- [✨ Features](#-features)
- [🚀 New in v2.0](#-new-in-v20)
- [⚡ Quick Start](#-quick-start)
- [🔧 Installation](#-installation)
- [🛠️ Tools Documentation](#️-tools-documentation)
- [⚙️ Configuration](#️-configuration)
- [🏗️ Architecture](#️-architecture)
- [🤝 Contributing](#-contributing)
- [⚠️ Disclaimer](#️-disclaimer)
- [📞 Support](#-support)


## 🎯 Overview

**BugScanX** is a specialized bug host discovery tool designed for finding working SNI/HTTP hosts that are suitable for tunneling applications. This tool helps users discover bug hosts that can be used to create configurations for various tunneling and VPN applications to enable unrestricted internet access.

## 🚀 New in v2.0

### ⚡ **Async/Await Architecture**
- Complete rewrite using `asyncio` and `aiohttp` for 10x performance improvement
- Connection pooling with configurable limits
- Non-blocking I/O for massive concurrent scanning

### 🎯 **Enhanced Intelligence**
- **15+ Subdomain Sources**: crt.sh, Hackertarget, RapidDNS, AnubisDB, AlienVault, CertSpotter, C99, DNSDumpster, SubdomainCenter + **Paid APIs** (SecurityTrails, VirusTotal, Shodan, Censys, FOFA, ZoomEye, BinaryEdge)
- **12+ Reverse IP Sources**: RapidDNS, YouGetSignal, ViewDNS, DNSlytics + **Paid APIs** (SecurityTrails, VirusTotal, Shodan, Censys, FOFA, ZoomEye, BinaryEdge)
- **Certificate Transparency Monitoring**: Real-time CT log monitoring for new subdomains
- **WAF Detection**: 20+ WAF signatures (Cloudflare, AWS WAF, Akamai, Fastly, Azure, Sucuri, Imperva, F5, ModSecurity, and more)
- **Technology Fingerprinting**: 50+ technologies (servers, frameworks, CMS, languages, CDN, analytics, libraries)

### 📊 **Multi-Format Export**
- **JSON** - Machine-readable with full metadata
- **CSV** - Spreadsheet compatible
- **XML** - Enterprise integration
- **HTML** - Interactive reports with filtering/sorting
- **Markdown** - Documentation friendly
- **SQLite** - Queryable database with scan history

### ⚙️ **Configuration System**
- YAML/JSON config files (`~/.config/bugscanx/config.yaml`, `./bugscanx.yaml`)
- Environment variable overrides (`BUGSCANX_*`)
- API key management via environment variables
- Per-scanner defaults and rate limiting

### 🔧 **Advanced Features**
- **Rate Limiting**: Token bucket algorithm with per-domain/IP limits
- **Retry Logic**: Exponential backoff with jitter
- **Plugin Architecture**: Extensible scanner/source/exporter plugins
- **Database Storage**: SQLite for large-scale scan history
- **Scan Resume**: Checkpoint-based resume capability

## ✨ Features

### 🎯 Host Scanner
Advanced multi-mode bug host scanning with specialized capabilities:
- **Direct Scanning**: HTTP/HTTPS bug host discovery with custom methods
- **DirectNon302**: Specialized scanning that excludes redirect responses (essential for bug hosts)
- **SSL/SNI Analysis**: TLS/SSL configuration analysis for SNI bug hosts
- **Proxy Testing**: Comprehensive proxy validation for tunneling compatibility
- **Ping Scanning**: Connectivity testing for discovered hosts
- Support for all HTTP methods and custom payload injection
- Async concurrent processing with configurable concurrency

### 🔍 Subdomain Enumeration
Professional subdomain discovery for expanding bug host lists:
- **Passive Discovery**: Leverages 15+ API providers and search engines
- **Batch Processing**: Mass domain enumeration from target lists
- **API Key Support**: SecurityTrails, VirusTotal, Shodan, Censys, FOFA, ZoomEye, BinaryEdge
- **Certificate Transparency**: Real-time CT log monitoring

### 🌐 IP Lookup & Reverse DNS
Comprehensive IP intelligence for bug host clustering:
- **Reverse IP Lookup**: Discover all domains hosted on target IPs
- **CIDR Range Processing**: Bulk analysis of IP ranges
- **Multi-Source Aggregation**: Combines data from 12+ sources
- **API Key Support**: Paid sources for enterprise data

### 🚪 Port Scanner
Advanced port scanning for service discovery with common tunneling ports (80, 443, 8080, 8443).

### 🔎 DNS & SSL Analysis
Comprehensive analysis for SNI bug hosts including DNS records and SSL certificate validation.

### 📁 File Management & Processing
Professional-grade file processing with smart splitting, merging, deduplication, and filtering tools.

### 🛡️ WAF Detection & Technology Fingerprinting
- **20+ WAF Signatures**: Cloudflare, AWS WAF, Akamai, Fastly, Azure Front Door, Sucuri, Imperva, F5 BIG-IP, ModSecurity, Wallarm, Reblaze, Varnish, Citrix NetScaler, Radware, FortiWeb, Barracuda, DenyAll, Yundun, 360 WAF, KnownSec
- **50+ Technology Fingerprints**: Nginx, Apache, OpenResty, Cloudflare, AWS CloudFront, Express, Django, Flask, Rails, Laravel, Spring Boot, Next.js, WordPress, Drupal, Joomla, Magento, Shopify, PHP, Python, Java, Go, Google Analytics, React, Vue, Angular, Bootstrap, Tailwind, and more
- **Interactive HTML Reports**: Filterable, sortable results tables with expandable details

## ⚡ Quick Start

### 🚀 Installation

```bash
# Install from PyPI (when published)
pip install bugscan-x

# Or install from source
git clone https://github.com/SONICE-ENCHIL/BugScanX.git
cd BugScanX
pip install -e .
```

### 🎮 Launch BugScanX

```bash
# Primary command
bugscanx

# Alternative commands
bugscan-x
bx
```

### 🎯 Interactive Menu

```
    ╔╗ ╦ ╦╔═╗╔═╗╔═╗╔═╗╔╗╔═╗ ╦
    ╠╩╗║ ║║ ╦╚═╗║  ╠═╣║║║╔╩╦╝
    ╚═╝╚═╝╚═╝╚═╝╚═╝╩ ╩╝╚╝╩ ╚═

[1] HOST SCANNER (Async)    # Advanced async bug host scanner
[2] SUBFINDER (Enhanced)    # Subdomain enumeration with 15+ sources
[3] IP LOOKUP (Enhanced)    # Reverse IP lookup with 12+ sources
[4] FILE TOOLKIT            # Bug host list management
[5] PORT SCANNER            # Port scanner to discover open ports
[6] DNS RECORDS             # DNS record gathering
[7] HOST INFO (WAF+Tech)    # Detailed analysis with WAF/Tech detection
[8] HELP                    # Documentation and usage examples
[9] UPDATE                  # Self-update tool
[c] CONFIGURATION           # Config management
[0] EXIT                    # Quit application
```

### 📱 Using Discovered Bug Hosts

Once you discover working bug hosts using BugScanX, you can use them to create configurations for various tunneling and VPN applications to bypass network restrictions.


## 🔧 Installation

### 📋 System Requirements

- **Python**: 3.10 or higher
- **Operating System**: Windows, Linux, macOS, Android (Termux)
- **Network**: Internet connection

### 🔨 Installation Methods

#### PyPI Installation (Recommended)

```bash
# Install latest stable version
pip install bugscan-x

# Install with all optional dependencies
pip install bugscan-x[full]

# Install development dependencies
pip install bugscan-x[dev]
```

#### Development Installation

```bash
# Clone repository
git clone https://github.com/SONICE-ENCHIL/BugScanX.git
cd BugScanX

# Install in development mode
pip install -e .[dev]
```

### 🔗 Dependencies

**Core Dependencies:**
```text
aiohttp>=3.9           # Async HTTP client
aiofiles>=23.0         # Async file operations
asyncio-throttle>=1.0  # Rate limiting
httpx>=0.26            # HTTP client with HTTP/3 support
beautifulsoup4>=4.12   # HTML parsing
dnspython>=2.4         # DNS resolution
lxml>=4.9              # Fast XML/HTML parsing
pyyaml>=6.0            # Configuration
python-dotenv>=1.0     # Environment variables
InquirerPy>=0.3        # Interactive prompts
packaging>=23.0        # Version management
pyfiglet>=1.0          # ASCII art
rich>=13.0             # Rich console
tqdm>=4.66             # Progress bars
textual>=0.50          # TUI framework
aiosqlite>=0.19        # Async SQLite
sqlalchemy>=2.0        # ORM
orjson>=3.9            # Fast JSON
pandas>=2.0            # Data export
wafw00f>=2.3           # WAF detection
requests>=2.31         # Sync HTTP (legacy)
urllib3>=2.0           # HTTP utilities
tenacity>=8.2          # Retry logic
```

**Optional Dependencies (for paid API sources):**
```bash
pip install bugscan-x[full]
# Includes: shodan, censys, virustotal-python, securitytrails
```

## 🛠️ Tools Documentation

### 1️⃣ Host Scanner (Async)

Advanced bug host discovery with multiple scanning modes:

- **Direct Mode**: Standard HTTP/HTTPS bug host scanning with async concurrency
- **DirectNon302 Mode**: Excludes redirect responses (essential for clean bug hosts)
- **SSL/SNI Mode**: SNI hostname verification and TLS analysis
- **Proxy Test Mode**: Websocket upgrade testing and proxy validation
- **Proxy Route Mode**: Scan targets through a proxy
- **Ping Mode**: TCP port connectivity testing
- **Export Formats**: txt, json, csv, html, sqlite

### 2️⃣ Subfinder (Enhanced)

Professional subdomain enumeration using 15+ sources:

**Free Sources:**
- Certificate Transparency (crt.sh)
- Hackertarget API
- RapidDNS
- AnubisDB
- AlienVault OTX
- CertSpotter
- C99 Subdomain Finder
- DNSDumpster
- SubdomainCenter

**Paid Sources (API Keys Required):**
- SecurityTrails
- VirusTotal
- Shodan
- Censys
- FOFA
- ZoomEye
- BinaryEdge

### 3️⃣ IP Lookup (Enhanced)

Reverse IP analysis for related bug host discovery:

**Free Sources:**
- RapidDNS SameIP
- YouGetSignal
- ViewDNS.info
- DNSlytics

**Paid Sources:**
- SecurityTrails
- VirusTotal
- Shodan
- Censys
- FOFA
- ZoomEye
- BinaryEdge

### 4️⃣ File Toolkit

Advanced file processing operations:
```
[1] SPLIT FILE      # Divide large bug host lists
[2] MERGE FILES     # Combine multiple discoveries
[3] CLEAN FILE      # Extract clean domains
[4] DEDUPLICATE     # Remove duplicates
[5] FILTER BY TLD   # Filter by domain extension
[6] FILTER BY KEYWORD # Filter by criteria
[7] CIDR TO IP      # Expand network ranges
[8] DOMAIN TO IP    # Resolve to IP addresses
```

### 5️⃣ Port Scanner

High-performance port enumeration:
- Common tunneling ports (80, 443, 8080, 8443, 8888)
- Full range scanning (1-65535)
- Multi-threaded with progress display

### 6️⃣ DNS Record Analyzer

Comprehensive DNS intelligence:
- A, AAAA, CNAME, MX, NS, TXT, SOA records
- IPv4/IPv6 address resolution
- Name server analysis

### 7️⃣ Host Info (WAF + Tech Detection)

Detailed host analysis and intelligence gathering:
- **HTTP Header Analysis**: Full header inspection
- **CDN Detection**: Cloudflare, AWS CloudFront, Google, Akamai, Fastly, Azure, BunnyCDN, StackPath, KeyCDN, CDN77, Vercel, Netlify
- **WAF Detection**: 20+ WAF signatures with confidence scoring
- **Technology Fingerprinting**: 50+ technologies across categories (server, framework, CMS, language, CDN, analytics, libraries, security, protocols, APIs)
- **SSL/TLS Certificate Analysis**: Version, cipher, certificate details, SANs
- **Certificate Transparency**: Subdomain discovery from CT logs
- **Interactive HTML Reports**: Filterable, sortable results with expandable details

### 8️⃣ Configuration Management

```
[c] CONFIGURATION
  [1] View current config
  [2] Edit config (manual)
  [3] Create default config file
  [4] Set API keys (via env vars)
```

## ⚙️ Configuration

### 📁 Configuration Files

BugScanX looks for configuration in this order:
1. `./bugscanx.yaml` (project root)
2. `./config.yaml` (project root)
3. `~/.config/bugscanx/config.yaml` (user config)
4. `~/.bugscanx.yaml` (user home)

### 🛠️ Scanner Parameters

```yaml
scanner:
  default_timeout: 10              # Request timeout (seconds)
  max_threads: 100                 # Max concurrent tasks
  max_concurrent_connections: 500  # Connection pool size
  follow_redirects: false
  verify_ssl: false
  user_agent_rotation: true
  default_ports: [80, 443, 8080, 8443]
  retry_attempts: 3
  retry_backoff_factor: 1.5
  retry_backoff_max: 30.0
```

### 🌐 Rate Limiting

```yaml
rate_limit:
  enabled: true
  requests_per_second: 10.0        # Global rate
  burst_limit: 20                  # Burst allowance
  per_domain: true                 # Per-domain limiting
  per_ip: true                     # Per-IP limiting
```

### 🔑 API Keys (Environment Variables)

```bash
export SECURITYTRAILS_API_KEY="your_key"
export VIRUSTOTAL_API_KEY="your_key"
export SHODAN_API_KEY="your_key"
export CENSYS_API_ID="your_id"
export CENSYS_API_SECRET="your_secret"
export FOFA_EMAIL="your_email"
export FOFA_KEY="your_key"
export ZOOMEYE_API_KEY="your_key"
export BINARYEDGE_API_KEY="your_key"
```

### 📂 Output Configuration

```yaml
output:
  default_format: "txt"            # txt, json, csv, html, sqlite
  output_dir: "./results"
  include_metadata: true
  include_timestamp: true
  compress_output: false
```

### 🗄️ Database

```yaml
database:
  enabled: false
  path: "./bugscanx.db"
  pool_size: 5
  max_overflow: 10
```

### 📝 Logging

```yaml
logging:
  level: "INFO"
  format: "json"                   # json or text
  file_enabled: true
  file_path: "./logs/bugscanx.log"
  file_max_size: 10485760
  file_backup_count: 5
  console_enabled: true
```

## 🏗️ Architecture

BugScanX v2.0 is built with a modern, modular async architecture:

```
bugscanx/
├── main.py                 # Async entry point & CLI
├── handler.py              # Menu handlers
├── config.py               # Configuration management
├── banner.py / ascii.py    # UI components
├── scanner/                # Async scanners
│   ├── base.py             # AsyncBaseScanner, ScanResult, ScanStats
│   ├── direct.py           # Direct HTTP scanning
│   ├── ssl.py              # SSL/TLS scanning
│   ├── ping.py             # Port connectivity
│   └── proxy.py            # Proxy test & route
├── intelligence/           # Intelligence gathering
│   ├── subfinder/          # Subdomain enumeration
│   │   └── sources.py      # 15+ sources
│   ├── iplookup/           # Reverse IP lookup
│   │   └── sources.py      # 12+ sources
│   ├── waf_detector.py     # WAF detection (20+ signatures)
│   ├── tech_fingerprint.py # Tech fingerprinting (50+ techs)
│   └── cert_transparency.py # CT log monitoring
├── export/                 # Result exporters
│   └── base.py             # 7 export formats
├── modules/                # Legacy compatibility
│   ├── scanners/           # Original sync scanners
│   ├── scrapers/           # Original scrapers
│   └── others/             # File toolkit, DNS, host info
└── utils/                  # Utilities
    ├── async_http.py       # Async HTTP client with pooling/rate limiting
    ├── http.py             # HTTP headers/user agents
    ├── validators.py       # Input validation
    └── prompts.py          # Interactive prompts
```

### Key Design Principles

1. **Async-First**: All I/O operations use `asyncio` for maximum concurrency
2. **Configuration-Driven**: Behavior controlled via YAML/env vars
3. **Extensible**: Plugin system for scanners, sources, analyzers, exporters
4. **Observable**: Structured logging, progress callbacks, real-time stats
5. **Resilient**: Rate limiting, retry logic, graceful degradation

## 🤝 Contributing

We welcome contributions from the security community!

### 🐛 Bug Reports

Create an issue with:
- Clear description of the issue
- Steps to reproduce
- Environment details (OS, Python version, BugScanX version)
- Expected vs actual behavior

### 💡 Feature Requests

Include:
- Feature description and use case
- Implementation ideas

### 🔧 Development Setup

```bash
git clone https://github.com/SONICE-ENCHIL/BugScanX.git
cd BugScanX
pip install -e .[dev]
pre-commit install
pytest
```

## ⚠️ Disclaimer

### 🚨 Important Notice

BugScanX is designed for **educational purposes** and **legitimate testing** only:

- ✅ **Learning**: Understanding tunneling and bypass techniques
- ✅ **Personal Use**: Testing your own networks and systems
- ✅ **Research**: Academic and educational research
- ✅ **Legal Testing**: Authorized penetration testing

### ⚠️ Responsible Usage

- **🔒 Legal Compliance**: Always comply with local laws
- **📋 Permission Required**: Only test systems you own or have permission to test
- **🤝 Respect Networks**: Avoid overwhelming target servers
- **🛡️ Ethical Use**: Use discovered bug hosts responsibly
- **❌ No Unauthorized Testing**: Never scan without proper authorization

### 📝 Usage Agreement

By using BugScanX, you agree to use the tool only for legitimate purposes and take full responsibility for your actions.

### 🚨 Legal Warning

**The developers are not responsible for any misuse of this tool. Users must ensure compliance with all applicable laws.**


## 📞 Support

### 💬 Community Support

- **Telegram**: [@BugScanX](https://t.me/BugScanX) - Community discussions
- **GitHub Issues**: [Report bugs and request features](https://github.com/SONICE-ENCHIL/BugScanX/issues)
- **GitHub Discussions**: [Community Q&A](https://github.com/SONICE-ENCHIL/BugScanX/discussions)

### 📚 Documentation

- **Built-in Help**: Use option `[8] HELP` in the application
- **Wiki**: [Comprehensive documentation](https://github.com/SONICE-ENCHIL/BugScanX/wiki)
- **Enhancement Plan**: [ENHANCEMENT_PLAN.md](ENHANCEMENT_PLAN.md)


---

<div align="center">
    <h3>Built with ❤️ for the Free Internet Community</h3>
    <p>
        <a href="https://github.com/Ayanrajpoot10">👨‍💻 Developer</a> •
        <a href="https://t.me/BugScanX">💬 Telegram</a> •
        <a href="https://github.com/SONICE-ENCHIL/BugScanX/issues">🐛 Issues</a> •
        <a href="https://pypi.org/project/bugscan-x/">📦 PyPI</a>
    </p>
    <p><sub>⚠️ This tool is intended for educational and authorized testing purposes only. Use responsibly and legally.</sub></p>
</div>
