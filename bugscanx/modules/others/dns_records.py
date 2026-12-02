"""
DNS Records lookup module for BugScanX.
"""

import dns.resolver
from rich import print
from bugscanx.utils.prompts import get_input


def configure_resolver():
    """Configure DNS resolver."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 5
    return resolver


def resolve_and_print(domain: str, record_type: str):
    """Resolve and print DNS records."""
    print(f"\n[green] {record_type} Records:[/green]")
    try:
        dns_obj = configure_resolver()
        answers = dns_obj.resolve(domain, record_type)
        found = False
        for answer in answers:
            found = True
            if record_type == "MX":
                print(
                    f"[cyan]- {answer.exchange} "
                    f"(priority: {answer.preference})[/cyan]"
                )
            else:
                print(f"[cyan]- {answer.to_text()}[/cyan]")
        if not found:
            print(f"[yellow] No {record_type} records found[/yellow]")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        print(f"[yellow] No {record_type} records found[/yellow]")
    except dns.resolver.Timeout:
        print(f"[yellow] Timeout querying {record_type}[/yellow]")
    except Exception as e:
        print(f"[yellow] Error fetching {record_type} record: {e}[/yellow]")


def nslookup(domain: str):
    """Perform comprehensive DNS lookup."""
    print(f"[cyan]\n Performing NSLOOKUP for: {domain}[/cyan]")

    record_types = [
        "A",
        "AAAA",
        "CNAME",
        "MX",
        "NS",
        "TXT",
        "SOA",
    ]

    for record_type in record_types:
        resolve_and_print(domain, record_type)


def main():
    """Main entry point for DNS records module."""
    from bugscanx import ascii
    ascii("DNS LOOKUP")

    domain = get_input("Enter target", validators="required")

    try:
        nslookup(domain)
    except Exception as e:
        print(f"[red] An error occurred during DNS lookup: {str(e)}[/red]")

    input("\n[yellow]Press Enter to continue...[/yellow]")
