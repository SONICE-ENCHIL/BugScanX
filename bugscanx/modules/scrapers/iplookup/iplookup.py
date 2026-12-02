"""
IP Lookup - Reverse IP lookup module.
"""

import asyncio
import os
from rich import print
from bugscanx.utils.prompts import get_input, get_confirm
from bugscanx.intelligence.iplookup.sources import get_ip_sources, reverse_ip_lookup
from bugscanx.export.base import export_results
from bugscanx.scanner.base import ScanResult
from bugscanx import ascii


def main():
    """Main IP lookup entry point."""
    ascii("REVERSE IP LOOKUP")

    ips = []
    input_type = get_input("Select input mode", input_type="choice", choices=["Manual", "File"])

    if input_type == "Manual":
        ip_input = get_input("Enter IP or CIDR", validators="cidr")
        # For simplicity, just use the input as-is
        # CIDR expansion would be done here in a full implementation
        ips = [ip_input]
        default_output = f"{ip_input}_domains.txt".replace("/", "-")
    else:
        file_path = get_input("Enter filename", input_type="file", validators="file")
        with open(file_path, 'r') as f:
            ips = [d.strip() for d in f if d.strip()]
        default_output = f"{file_path.rsplit('.', 1)[0]}_domains.txt"

    if not ips:
        print("[red]No valid IPs provided[/red]")
        return

    use_paid = get_confirm("Include paid sources (requires API keys)?", default=False)
    output_file = get_input("Enter output filename", default=default_output)
    export_fmt = get_input("Export format", input_type="choice", choices=["txt", "json", "csv", "html", "sqlite"], default="txt")

    print(f"\n[bold green]Looking up domains for {len(ips)} IP(s)...[/bold green]")

    # Run async lookup
    async def run_lookup():
        all_domains = set()
        for ip in ips:
            print(f"\n[cyan]Scanning {ip}...[/cyan]")
            sources = get_ip_sources(include_paid=use_paid)
            domains = await reverse_ip_lookup(ip, sources)
            all_domains.update(domains)
            print(f"  Found {len(domains)} domains")
        return all_domains

    all_domains = asyncio.run(run_lookup())

    # Save results
    if export_fmt == "txt":
        with open(output_file, "w") as f:
            for domain in sorted(all_domains):
                f.write(f"{domain}\n")
    else:
        results = [
            ScanResult(target=domain, port=443, method="REVERSE_IP", status_code=0)
            for domain in sorted(all_domains)
        ]
        export_results(results, export_fmt, filename=output_file.rsplit(".", 1)[0])

    print(f"\n[bold green]Total unique domains: {len(all_domains)}[/bold green]")
    print(f"Results saved to: {output_file}")

    input("\n[yellow]Press Enter to continue...[/yellow]")
