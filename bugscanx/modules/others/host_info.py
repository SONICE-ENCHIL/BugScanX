"""
Enhanced host information gathering with WAF detection and technology fingerprinting.
"""

import asyncio
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

import requests
from rich import print
from rich.panel import Panel
from rich.table import Table

from bugscanx.config import get_config
from bugscanx.utils.prompts import get_input
from bugscanx.intelligence.waf_detector import detect_waf, WAFDetectionResult
from bugscanx.intelligence.tech_fingerprint import fingerprint_technology, FingerprintResult
from bugscanx.intelligence.cert_transparency import get_subdomains_from_ct
from bugscanx.utils.async_http import get_http_client


@dataclass
class HostInfo:
    """Complete host information."""
    host: str
    ip: str = ""
    protocol: str = "https"
    ports: List[int] = field(default_factory=list)
    http_info: Dict = field(default_factory=dict)
    cdn_info: Dict = field(default_factory=dict)
    ssl_info: Dict = field(default_factory=dict)
    waf_info: Optional[WAFDetectionResult] = None
    tech_info: Optional[FingerprintResult] = None
    ct_subdomains: Set[str] = field(default_factory=set)
    headers: Dict[str, str] = field(default_factory=dict)


class EnhancedHostScanner:
    """Enhanced host scanner with WAF detection and technology fingerprinting."""

    CDN_PROVIDERS = {
        "Cloudflare": {
            "headers": ["cf-ray", "cf-cache-status", "cf-request-id", "cf-visitor",
                        "cf-connecting-ip", "cf-ipcountry", "cf-railgun", "cf-polished",
                        "cf-apo-via", "__cf_bm"],
            "cname": ["cloudflare.net", "cloudflare.com", "cloudflare-dns.com"],
        },
        "Amazon CloudFront": {
            "headers": ["x-amz-cf-id", "x-amz-cf-pop", "x-amz-request-id", "x-amz-id-2"],
            "cname": ["cloudfront.net", "amazonaws.com"],
        },
        "Google Cloud CDN": {
            "headers": ["x-goog-cache-status", "x-goog-generation", "x-goog-metageneration",
                        "x-guploader-uploadid", "via"],
            "cname": ["googleusercontent.com", "googlevideo.com", "google.com", "gstatic.com",
                      "googleapis.com", "ggpht.com"],
        },
        "Akamai": {
            "headers": ["x-akamai-transformed", "akamai-cache-status", "akamai-origin-hop",
                        "x-akamai-request-id", "x-akamai-ssl-client-sid", "akamai-grn",
                        "x-akamai-config-log-detail", "true-client-ip"],
            "cname": ["akamai.net", "edgekey.net", "edgesuite.net", "akamaized.net",
                      "akamaiedge.net", "akamaihd.net", "akamaitechnologies.com"],
        },
        "Fastly": {
            "headers": ["fastly-debug", "x-served-by", "x-cache-hits", "x-timer",
                        "fastly-ff", "x-fastly-request-id", "fastly-restarts"],
            "cname": ["fastly.net", "fastlylb.net"],
        },
        "Microsoft Azure Front Door": {
            "headers": ["x-azure-ref", "x-azure-requestid", "x-msedge-ref",
                        "x-ec-custom-error", "x-azure-fdid", "x-azure-socketip"],
            "cname": ["azureedge.net", "msedge.net", "azure-edge.net", "trafficmanager.net",
                      "azurefd.net"],
        },
        "BunnyCDN": {
            "headers": ["cdn-pullzone", "cdn-uid", "cdn-requestid", "cdn-cache",
                        "cdn-zone", "bunnycdn-cache-tag"],
            "cname": ["bunnycdn.com", "b-cdn.net"],
        },
        "StackPath (MaxCDN)": {
            "headers": ["x-hw", "x-cdn", "x-maxcdn"],
            "cname": ["stackpathcdn.com", "maxcdn.com", "netdna-cdn.com", "netdna-ssl.com"],
        },
        "KeyCDN": {
            "headers": ["x-cdn", "x-keycdn"],
            "cname": ["keycdn.net", "kxcdn.com"],
        },
        "CDN77": {
            "headers": ["cdn77-", "x-cdn77"],
            "cname": ["cdn77.com", "cdn77.net"],
        },
        "CloudFront (AWS)": {
            "headers": ["x-amz-cf-id", "x-amz-cf-pop"],
            "cname": ["cloudfront.net"],
        },
        "Vercel / Now": {
            "headers": ["x-vercel-id", "x-vercel-cache"],
            "cname": ["vercel.app", "now.sh"],
        },
        "Netlify": {
            "headers": ["x-nf-request-id"],
            "cname": ["netlify.app", "netlify.com"],
        },
    }

    def __init__(self, host: str, protocol: str = "https", methods: Optional[List[str]] = None):
        self.host = host
        self.protocol = protocol
        self.methods = methods or ["GET", "HEAD"]
        self.info = HostInfo(host=host, protocol=protocol)

    def get_ips(self) -> bool:
        """Resolve host to IP addresses."""
        try:
            ips = socket.getaddrinfo(self.host, None, socket.AF_INET)
            unique_ips = list(set(ip[4][0] for ip in ips))
            self.info.ip = ", ".join(unique_ips)
            print(f"[bold white]Resolved IPs:[/bold white] {self.info.ip}")
            return True
        except socket.gaierror as e:
            print(f"[bold red]Failed to resolve host: {e}[/bold red]")
            return False

    async def get_http_info_async(self):
        """Get HTTP information asynchronously."""
        client = await get_http_client()
        protocol = self.protocol
        port = 443 if protocol == "https" else 80
        url = f"{protocol}://{self.host}:{port}" if port not in (80, 443) else f"{protocol}://{self.host}"

        for method in self.methods:
            try:
                async with client.request(method.upper(), url) as (response, body):
                    if response:
                        self.info.headers = dict(response.headers)
                        self.info.http_info[method.upper()] = {
                            "status_code": response.status,
                            "headers": dict(response.headers),
                            "body_length": len(body),
                            "body_preview": body[:500].decode("utf-8", errors="ignore"),
                        }

                        # Detect CDN
                        self._detect_cdn(dict(response.headers))

                        # Detect WAF
                        self.info.waf_info = await detect_waf(
                            self.host, port, client, aggressive=False
                        )

                        # Fingerprint technology
                        self.info.tech_info = await fingerprint_technology(
                            self.host, port, client
                        )

                        # Get CT subdomains
                        self.info.ct_subdomains = await get_subdomains_from_ct(self.host)

                        print(f"\n[bold green]{method.upper()} Response:[/bold green]")
                        print(f"  Status: {response.status}")
                        print(f"  Server: {response.headers.get('server', 'Unknown')}")
                        print(f"  Content-Type: {response.headers.get('content-type', 'Unknown')}")
                        print(f"  Content-Length: {len(body)}")

                        if self.info.waf_info and self.info.waf_info.detected:
                            print(f"\n[bold yellow]WAF Detected:[/bold yellow] {self.info.waf_info.waf_name} (confidence: {self.info.waf_info.confidence:.0%})")

                        break  # Use first successful method

            except Exception as e:
                print(f"[dim]{method.upper()} failed: {e}[/dim]")

    def _detect_cdn(self, headers: Dict[str, str]):
        """Detect CDN from headers."""
        headers_lower = {k.lower(): v.lower() for k, v in headers.items()}

        for cdn, signatures in self.CDN_PROVIDERS.items():
            # Check headers
            for header in signatures["headers"]:
                if header.lower() in headers_lower:
                    self.info.cdn_info[cdn] = {
                        "detected_by": "header",
                        "header": header,
                        "value": headers_lower[header.lower()],
                    }
                    print(f"[bold cyan]CDN Detected:[/bold cyan] {cdn} (via {header} header)")

            # Check CNAME (would need DNS lookup)
            # This is a placeholder for future enhancement

    def get_sni_info(self):
        """Get SSL/TLS certificate information."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(5)
                sock.connect((self.host, 443))
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE

                with context.wrap_socket(sock, server_hostname=self.host) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()

                    self.info.ssl_info = {
                        "version": version,
                        "cipher": cipher[0] if cipher else "Unknown",
                        "cipher_bits": cipher[1] if cipher else 0,
                        "cert": cert,
                    }

                    print(f"\n[bold white]SSL/TLS Information:[/bold white]")
                    print(f"  Version: {version}")
                    print(f"  Cipher: {cipher[0] if cipher else 'Unknown'} ({cipher[1] if cipher else 0} bits)")

                    if cert:
                        print(f"  Subject: {dict(cert.get('subject', [{}])[0]) if cert.get('subject') else 'N/A'}")
                        print(f"  Issuer: {dict(cert.get('issuer', [{}])[0]) if cert.get('issuer') else 'N/A'}")
                        print(f"  Valid From: {cert.get('notBefore', 'N/A')}")
                        print(f"  Valid Until: {cert.get('notAfter', 'N/A')}")
                        print(f"  Serial: {cert.get('serialNumber', 'N/A')}")

                        # Check SANs
                        san = []
                        for ext in cert.get("subjectAltName", []):
                            san.append(ext[1])
                        if san:
                            print(f"  SANs: {', '.join(san[:10])}{'...' if len(san) > 10 else ''}")

        except Exception as e:
            print(f"[bold red]Error getting SSL info: {e}[/bold red]")

    def print_summary(self):
        """Print formatted summary."""
        print(f"\n[bold cyan]{'='*60}[/bold cyan]")
        print(f"[bold cyan]HOST INFORMATION SUMMARY[/bold cyan]")
        print(f"[bold cyan]{'='*60}[/bold cyan]")

        # Basic info
        table = Table(show_header=False, box=None)
        table.add_column("Property", style="bold yellow")
        table.add_column("Value", style="white")

        table.add_row("Host", self.info.host)
        table.add_row("IP(s)", self.info.ip)
        table.add_row("Protocol", self.info.protocol.upper())

        if self.info.http_info:
            for method, data in self.info.http_info.items():
                table.add_row(f"{method} Status", str(data.get("status_code", "N/A")))
                table.add_row(f"{method} Server", data.get("headers", {}).get("server", "N/A"))

        if self.info.cdn_info:
            cdn_names = ", ".join(self.info.cdn_info.keys())
            table.add_row("CDN", cdn_names)

        if self.info.waf_info and self.info.waf_info.detected:
            table.add_row("WAF", f"{self.info.waf_info.waf_name} ({self.info.waf_info.confidence:.0%})")

        if self.info.tech_info:
            # Server
            if self.info.tech_info.server:
                table.add_row("Server Tech", f"{self.info.tech_info.server.name} {self.info.tech_info.server.version or ''}")

            # Categories
            categories = {}
            for tech in self.info.tech_info.technologies:
                if tech.category not in categories:
                    categories[tech.category] = []
                categories[tech.category].append(f"{tech.name} {tech.version or ''}")

            for cat, techs in categories.items():
                if techs:
                    table.add_row(cat.capitalize(), ", ".join(techs[:5]) + ("..." if len(techs) > 5 else ""))

        if self.info.ct_subdomains:
            table.add_row("CT Subdomains", f"{len(self.info.ct_subdomains)} found")

        print(table)

    async def scan(self):
        """Run complete scan."""
        print(f"\n[bold cyan]Scanning {self.host}...[/bold cyan]")

        if not self.get_ips():
            return

        await self.get_http_info_async()
        self.get_sni_info()
        self.print_summary()


async def main():
    """Main entry point for host info module."""
    host = get_input("Enter host", validators="required")
    protocol = get_input("Select protocol", input_type="choice", choices=["http", "https"])
    available_methods = ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "TRACE", "PATCH"]
    method_list = get_input(
        "Select HTTP method(s)",
        input_type="choice",
        multiselect=True,
        choices=available_methods,
    )

    scanner = EnhancedHostScanner(host, protocol, method_list)
    await scanner.scan()


if __name__ == "__main__":
    asyncio.run(main())
