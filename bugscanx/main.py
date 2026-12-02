"""
BugScanX - Enhanced Bug Host Discovery Tool
Main entry point with async support and new features.
"""

import asyncio
import sys
from pathlib import Path

from rich import print
from rich.panel import Panel
from rich.prompt import Prompt, IntPrompt, Confirm
from rich.console import Console

from bugscanx import banner, ascii
from bugscanx.handler import (
    run_host_scanner,
    run_subfinder,
    run_iplookup,
    run_file_toolkit,
    run_port_scanner,
    run_dns_records,
    run_host_info,
    run_help,
    run_update,
)
from bugscanx.config import get_config, ConfigManager
from bugscanx.export.base import export_results, get_exporter
from bugscanx.scanner.direct import run_direct_scan
from bugscanx.scanner.ssl import run_ssl_scan
from bugscanx.scanner.ping import run_ping_scan
from bugscanx.scanner.proxy import run_proxy_scan, run_proxy_route_scan
from bugscanx.intelligence.subfinder.sources import get_sources, enumerate_subdomains
from bugscanx.intelligence.iplookup.sources import get_ip_sources, reverse_ip_lookup
from bugscanx.utils.async_http import close_http_client


console = Console()

MENU_OPTIONS = {
    '1': ("BUG HOST SCANNER", "bold cyan"),
    '2': ("SUBDOMAIN ENUM", "bold magenta"),
    '3': ("REVERSE IP LOOKUP", "bold cyan"),
    '4': ("LIST MANAGER", "bold magenta"),
    '5': ("PORT SCANNER", "bold white"),
    '6': ("DNS LOOKUP", "bold green"),
    '7': ("HOST ANALYZER", "bold blue"),
    '8': ("HELP", "bold yellow"),
    '9': ("UPDATE", "bold magenta"),
    's': ("SETTINGS", "bold green"),
    'c': ("CONFIGURATION", "bold green"),  # Alias for backward compatibility
    '0': ("EXIT", "bold red"),
}

SCANNER_MODES = {
    '1': ("Direct HTTP", "direct"),
    '2': ("Direct (No Redirects)", "direct_no302"),
    '3': ("Proxy Validation", "proxy_test"),
    '4': ("Scan via Proxy", "proxy_route"),
    '5': ("TCP Connect", "ping"),
    '6': ("TLS Analysis", "ssl"),
}


def show_banner():
    """Display application banner."""
    banner()
    print()


def show_menu():
    """Display main menu."""
    for key, (desc, color) in MENU_OPTIONS.items():
        print(f"[{color}] [{key}]{' ' if len(key)==1 else ''} {desc}")


async def run_host_scanner_async():
    """Run enhanced async host scanner."""
    ascii("BUG HOST SCANNER")

    # Select scanner mode
    print("\n[bold]Select Scanning Mode:[/bold]")
    for key, (desc, _) in SCANNER_MODES.items():
        print(f"  [{key}] {desc}")

    mode_key = Prompt.ask("\nChoice", choices=list(SCANNER_MODES.keys()), default="1")
    _, mode = SCANNER_MODES[mode_key]

    # Input method
    input_type = Prompt.ask("Input type", choices=["file", "cidr"], default="file")

    if input_type == "file":
        input_file = Prompt.ask("Input file path")
        if not Path(input_file).exists():
            print("[red]File not found![/red]")
            return
        cidr_ranges = None
    else:
        cidr_input = Prompt.ask("CIDR ranges (comma separated)")
        cidr_ranges = [c.strip() for c in cidr_input.split(",")]
        input_file = None

    # Ports
    port_input = Prompt.ask("Ports (comma separated)", default="80,443,8080,8443")
    port_list = [int(p.strip()) for p in port_input.split(",")]

    # Methods
    if mode in ("direct", "direct_no302", "proxy_route"):
        method_input = Prompt.ask("HTTP methods (comma separated)", default="GET,HEAD")
        method_list = [m.strip().upper() for m in method_input.split(",")]
    else:
        method_list = ["GET"]

    # Concurrency
    concurrency = IntPrompt.ask("Concurrency", default=100)

    # Timeout
    timeout = IntPrompt.ask("Timeout (seconds)", default=10)

    # Output
    output_file = Prompt.ask("Output file", default="results.txt")

    # Export format
    export_fmt = Prompt.ask("Export format", choices=["txt", "json", "csv", "html", "sqlite"], default="txt")

    no302 = mode == "direct_no302"

    print(f"\n[bold green]Starting {mode} scan...[/bold green]")

    try:
        if mode == "direct":
            results = await run_direct_scan(
                input_file=input_file,
                cidr_ranges=cidr_ranges,
                method_list=method_list,
                port_list=port_list,
                no302=no302,
                concurrency=concurrency,
                timeout=timeout,
                output_file=output_file if export_fmt == "txt" else None,
            )
        elif mode == "direct_no302":
            results = await run_direct_scan(
                input_file=input_file,
                cidr_ranges=cidr_ranges,
                method_list=method_list,
                port_list=port_list,
                no302=True,
                concurrency=concurrency,
                timeout=timeout,
                output_file=output_file if export_fmt == "txt" else None,
            )
        elif mode == "proxy_test":
            target = Prompt.ask("Target host for proxy test")
            payload = Prompt.ask("Payload (use [host], [crlf], etc.)", default="GET / HTTP/1.1\r\nHost: [host]\r\n\r\n")
            results = await run_proxy_scan(
                input_file=input_file,
                cidr_ranges=cidr_ranges,
                port_list=port_list,
                target=target,
                payload=payload,
                concurrency=concurrency,
                timeout=timeout,
                output_file=output_file if export_fmt == "txt" else None,
            )
        elif mode == "proxy_route":
            proxy = Prompt.ask("Proxy URL (e.g., http://proxy:8080)")
            results = await run_proxy_route_scan(
                input_file=input_file,
                cidr_ranges=cidr_ranges,
                proxy=proxy,
                method_list=method_list,
                port_list=port_list,
                concurrency=concurrency,
                timeout=timeout,
                output_file=output_file if export_fmt == "txt" else None,
            )
        elif mode == "ping":
            results = await run_ping_scan(
                input_file=input_file,
                cidr_ranges=cidr_ranges,
                port_list=port_list,
                concurrency=concurrency,
                timeout=timeout,
                output_file=output_file if export_fmt == "txt" else None,
            )
        elif mode == "ssl":
            results = await run_ssl_scan(
                input_file=input_file,
                cidr_ranges=cidr_ranges,
                concurrency=concurrency,
                timeout=timeout,
                output_file=output_file if export_fmt == "txt" else None,
            )

        # Export results
        if export_fmt != "txt" and results:
            print(f"\n[bold]Exporting to {export_fmt.upper()}...[/bold]")
            export_results(results, export_fmt, filename=output_file.rsplit(".", 1)[0])

        print(f"\n[bold green]Scan completed! Found {len(results)} results.[/bold green]")

    except Exception as e:
        print(f"\n[bold red]Scan failed: {e}[/bold red]")
        import traceback
        traceback.print_exc()


async def run_subfinder_async():
    """Run enhanced async subfinder."""
    ascii("SUBDOMAIN ENUM")

    input_type = Prompt.ask("Input type", choices=["manual", "file"], default="manual")

    if input_type == "manual":
        domain_input = Prompt.ask("Domain(s) (comma separated)")
        domains = [d.strip() for d in domain_input.split(",") if d.strip()]
    else:
        file_path = Prompt.ask("File path")
        if not Path(file_path).exists():
            print("[red]File not found![/red]")
            return
        with open(file_path) as f:
            domains = [d.strip() for d in f if d.strip()]

    if not domains:
        print("[red]No valid domains![/red]")
        return

    # Source selection
    use_paid = Confirm.ask("Include paid sources (requires API keys)?", default=False)

    output_file = Prompt.ask("Output file", default=f"{domains[0]}_subdomains.txt")
    export_fmt = Prompt.ask("Export format", choices=["txt", "json", "csv", "html", "sqlite"], default="txt")

    print(f"\n[bold green]Enumerating subdomains for {len(domains)} domain(s)...[/bold green]")

    all_subdomains = set()

    for domain in domains:
        print(f"\n[cyan]Scanning {domain}...[/cyan]")
        sources = get_sources(include_paid=use_paid)
        subdomains = await enumerate_subdomains(domain, sources)
        all_subdomains.update(subdomains)
        print(f"  Found {len(subdomains)} subdomains")

    # Save results
    if export_fmt == "txt":
        with open(output_file, "w") as f:
            for sub in sorted(all_subdomains):
                f.write(f"{sub}\n")
    else:
        # Convert to ScanResult-like objects for export
        from bugscanx.scanner.base import ScanResult
        results = [
            ScanResult(target=sub, port=443, method="SUBDOMAIN", status_code=0)
            for sub in sorted(all_subdomains)
        ]
        export_results(results, export_fmt, filename=output_file.rsplit(".", 1)[0])

    print(f"\n[bold green]Total unique subdomains: {len(all_subdomains)}[/bold green]")
    print(f"Results saved to: {output_file}")


async def run_iplookup_async():
    """Run enhanced async IP lookup."""
    ascii("REVERSE IP LOOKUP")

    input_type = Prompt.ask("Input type", choices=["manual", "file"], default="manual")

    if input_type == "manual":
        ip_input = Prompt.ask("IP or CIDR")
        # Simple CIDR expansion would go here
        ips = [ip_input.strip()]
    else:
        file_path = Prompt.ask("File path")
        if not Path(file_path).exists():
            print("[red]File not found![/red]")
            return
        with open(file_path) as f:
            ips = [d.strip() for d in f if d.strip()]

    if not ips:
        print("[red]No valid IPs![/red]")
        return

    use_paid = Confirm.ask("Include paid sources (requires API keys)?", default=False)
    output_file = Prompt.ask("Output file", default=f"{ips[0]}_domains.txt".replace("/", "-"))
    export_fmt = Prompt.ask("Export format", choices=["txt", "json", "csv", "html", "sqlite"], default="txt")

    print(f"\n[bold green]Looking up domains for {len(ips)} IP(s)...[/bold green]")

    all_domains = set()

    for ip in ips:
        print(f"\n[cyan]Scanning {ip}...[/cyan]")
        sources = get_ip_sources(include_paid=use_paid)
        domains = await reverse_ip_lookup(ip, sources)
        all_domains.update(domains)
        print(f"  Found {len(domains)} domains")

    # Save results
    if export_fmt == "txt":
        with open(output_file, "w") as f:
            for domain in sorted(all_domains):
                f.write(f"{domain}\n")
    else:
        from bugscanx.scanner.base import ScanResult
        results = [
            ScanResult(target=domain, port=443, method="REVERSE_IP", status_code=0)
            for domain in sorted(all_domains)
        ]
        export_results(results, export_fmt, filename=output_file.rsplit(".", 1)[0])

    print(f"\n[bold green]Total unique domains: {len(all_domains)}[/bold green]")
    print(f"Results saved to: {output_file}")


async def run_host_info_async():
    """Run enhanced host info with WAF and tech detection."""
    ascii("HOST ANALYZER")
    from bugscanx.modules.others.host_info import main as host_info_main
    await host_info_main()


def run_config_menu():
    """Configuration management menu."""
    ascii("SETTINGS")

    config = get_config()
    manager = ConfigManager()

    while True:
        print("\n[bold]Configuration Options:[/bold]")
        print("  [1] View current config")
        print("  [2] Edit config")
        print("  [3] Create default config file")
        print("  [4] Set API keys")
        print("  [0] Back")

        choice = Prompt.ask("Choice", choices=["1", "2", "3", "4", "0"])

        if choice == "0":
            break
        elif choice == "1":
            # Display current config
            import json
            print(json.dumps(config.to_dict(), indent=2, default=str))
        elif choice == "2":
            print("Config editing not yet implemented. Edit config file directly.")
        elif choice == "3":
            path = Prompt.ask("Config file path", default="./bugscanx.yaml")
            manager.create_default(path)
            print(f"[green]Default config created at {path}[/green]")
        elif choice == "4":
            print("\nSet API keys via environment variables:")
            print("  SECURITYTRAILS_API_KEY")
            print("  VIRUSTOTAL_API_KEY")
            print("  SHODAN_API_KEY")
            print("  CENSYS_API_ID / CENSYS_API_SECRET")
            print("  FOFA_EMAIL / FOFA_KEY")
            print("  ZOOMEYE_API_KEY")
            print("  BINARYEDGE_API_KEY")


async def main_async():
    """Async main entry point."""
    try:
        while True:
            show_banner()
            show_menu()

            choice = Prompt.ask("\nYour Choice", choices=list(MENU_OPTIONS.keys()), default="1")

            if choice == '0':
                print("\n[bold yellow]Goodbye![/bold yellow]")
                break

            ascii(MENU_OPTIONS[choice][0])

            try:
                if choice == '1':
                    await run_host_scanner_async()
                elif choice == '2':
                    await run_subfinder_async()
                elif choice == '3':
                    await run_iplookup_async()
                elif choice == '4':
                    run_file_toolkit()
                elif choice == '5':
                    run_port_scanner()
                elif choice == '6':
                    run_dns_records()
                elif choice == '7':
                    await run_host_info_async()
                elif choice == '8':
                    run_help()
                elif choice == '9':
                    run_update()
                elif choice in ('s', 'c'):  # Accept both 's' and 'c' for settings
                    run_config_menu()

                print("\n[yellow]Press Enter to continue...[/yellow]", end="")
                input()

            except KeyboardInterrupt:
                print("\n[yellow]Interrupted[/yellow]")
                continue
            except Exception as e:
                print(f"\n[bold red]Error: {e}[/bold red]")
                import traceback
                traceback.print_exc()
                print("\n[yellow]Press Enter to continue...[/yellow]", end="")
                input()

    finally:
        await close_http_client()


def main():
    """Main entry point."""
    try:
        asyncio.run(main_async())
    except KeyboardInterrupt:
        print("\n[bold yellow]Goodbye![/bold yellow]")
        sys.exit(0)


if __name__ == "__main__":
    main()
