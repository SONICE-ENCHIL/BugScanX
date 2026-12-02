"""
Subfinder - Subdomain enumeration module.
"""

import asyncio
import os
from rich import print
from bugscanx.utils.prompts import get_input, get_confirm
from bugscanx.intelligence.subfinder.sources import get_sources, enumerate_subdomains
from bugscanx.export.base import export_results
from bugscanx.scanner.base import ScanResult
from bugscanx import ascii


def main():
    """Main subfinder entry point."""
    ascii("SUBDOMAIN ENUM")

    domains = []
    input_type = get_input("Select input mode", input_type="choice", choices=["Manual", "File"])

    if input_type == "Manual":
        domain_input = get_input("Enter domain(s)", validators="required")
        domains = [d.strip() for d in domain_input.split(',') if d.strip()]
        default_output = f"{domains[0]}_subdomains.txt" if domains else "subdomains.txt"
    else:
        file_path = get_input("Enter filename", input_type="file", validators="file")
        with open(file_path, 'r') as f:
            domains = [d.strip() for d in f if d.strip()]
        default_output = f"{file_path.rsplit('.', 1)[0]}_subdomains.txt"

    if not domains:
        print("[red]No valid domains provided[/red]")
        return

    use_paid = get_confirm("Include paid sources (requires API keys)?", default=False)
    output_file = get_input("Enter output filename", default=default_output)
    export_fmt = get_input("Export format", input_type="choice", choices=["txt", "json", "csv", "html", "sqlite"], default="txt")

    print(f"\n[bold green]Enumerating subdomains for {len(domains)} domain(s)...[/bold green]")

    # Run async enumeration
    async def run_enum():
        all_subdomains = set()
        for domain in domains:
            print(f"\n[cyan]Scanning {domain}...[/cyan]")
            sources = get_sources(include_paid=use_paid)
            subdomains = await enumerate_subdomains(domain, sources)
            all_subdomains.update(subdomains)
            print(f"  Found {len(subdomains)} subdomains")
        return all_subdomains

    all_subdomains = asyncio.run(run_enum())

    # Save results
    if export_fmt == "txt":
        with open(output_file, "w") as f:
            for sub in sorted(all_subdomains):
                f.write(f"{sub}\n")
    else:
        results = [
            ScanResult(target=sub, port=443, method="SUBDOMAIN", status_code=0)
            for sub in sorted(all_subdomains)
        ]
        export_results(results, export_fmt, filename=output_file.rsplit(".", 1)[0])

    print(f"\n[bold green]Total unique subdomains: {len(all_subdomains)}[/bold green]")
    print(f"Results saved to: {output_file}")

    input("\n[yellow]Press Enter to continue...[/yellow]")
