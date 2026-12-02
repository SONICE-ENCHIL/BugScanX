"""
Help module for BugScanX.
"""

from rich import print
from rich.panel import Panel
from rich.columns import Columns


def main():
    """Display help information."""
    print(Panel.fit(
        "[bold cyan]BugScanX Help[/bold cyan]",
        border_style="cyan"
    ))

    help_sections = {
        "Bug Host Scanner": [
            "Direct HTTP - HTTP/HTTPS scanning with custom methods",
            "Direct (No Redirects) - Exclude 302 redirects (essential for bug hosts)",
            "Proxy Validation - Test proxy connectivity with custom payloads",
            "Scan via Proxy - Scan targets through a proxy",
            "TCP Connect - TCP port connectivity testing",
            "TLS Analysis - TLS/SSL certificate analysis",
        ],
        "Subdomain Enum": [
            "Enumerate subdomains from multiple sources",
            "Free sources: crt.sh, Hackertarget, RapidDNS, AnubisDB, AlienVault, CertSpotter, C99, DNSDumpster, SubdomainCenter",
            "Paid sources (API keys): SecurityTrails, VirusTotal, Shodan, Censys, FOFA, ZoomEye, BinaryEdge",
            "Supports manual input or file input",
            "Export to txt, json, csv, html, sqlite",
        ],
        "Reverse IP Lookup": [
            "Reverse IP lookup - find domains hosted on an IP",
            "Free sources: RapidDNS, YouGetSignal, ViewDNS, DNSlytics",
            "Paid sources: SecurityTrails, VirusTotal, Shodan, Censys, FOFA, ZoomEye, BinaryEdge",
            "Supports single IP, CIDR, or file input",
        ],
        "List Manager": [
            "Split - Split file into N parts",
            "Merge - Merge multiple files",
            "Clean - Remove empty lines and whitespace",
            "Deduplicate - Remove duplicate lines",
            "Filter by TLD - Filter domains by TLD",
            "Filter by Keyword - Filter lines containing keywords",
            "CIDR to IP - Expand CIDR ranges to IP list",
            "Domain to IP - Resolve domains to IPs",
        ],
        "Port Scanner": [
            "Scan common ports or full range (1-65535)",
            "Multi-threaded with progress display",
        ],
        "DNS Lookup": [
            "Query A, AAAA, CNAME, MX, NS, TXT records",
        ],
        "Host Analyzer": [
            "HTTP header analysis",
            "CDN detection",
            "WAF detection (Cloudflare, AWS WAF, Akamai, Fastly, etc.)",
            "Technology fingerprinting (server, framework, CMS, language, etc.)",
            "SSL/TLS certificate details",
            "Certificate Transparency subdomain discovery",
        ],
        "Settings": [
            "YAML/JSON config file support",
            "Environment variable overrides",
            "API key management",
            "Scanner defaults (timeout, threads, retries)",
            "Rate limiting settings",
            "Output format defaults",
        ],
    }

    for section, items in help_sections.items():
        print(f"\n[bold yellow]{section}:[/bold yellow]")
        for item in items:
            print(f"  • {item}")

    print("\n[bold]Configuration Files:[/bold]")
    print("  • ./bugscanx.yaml")
    print("  • ~/.config/bugscanx/config.yaml")
    print("  • Environment variables (BUGSCANX_*)")

    print("\n[bold]Environment Variables:[/bold]")
    env_vars = [
        "BUGSCANX_TIMEOUT", "BUGSCANX_THREADS", "BUGSCANX_RETRY",
        "BUGSCANX_RPS", "BUGSCANX_BURST",
        "BUGSCANX_HTTP_PROXY", "BUGSCANX_HTTPS_PROXY",
        "SECURITYTRAILS_API_KEY", "VIRUSTOTAL_API_KEY",
        "SHODAN_API_KEY", "CENSYS_API_ID", "CENSYS_API_SECRET",
        "FOFA_EMAIL", "FOFA_KEY", "ZOOMEYE_API_KEY", "BINARYEDGE_API_KEY",
    ]
    for var in env_vars:
        print(f"  • {var}")

    print("\n[bold]Export Formats:[/bold]")
    print("  • txt - Plain text (default)")
    print("  • json - JSON with metadata")
    print("  • csv - Spreadsheet compatible")
    print("  • html - Interactive HTML report")
    print("  • sqlite - Queryable database")

    print("\n[bold]Legal Notice:[/bold]")
    print("  This tool is for educational and authorized testing only.")
    print("  Only scan systems you own or have permission to test.")
    print("  Comply with all applicable laws.")

    input("\nPress Enter to continue...")
