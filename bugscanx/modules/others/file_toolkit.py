"""
File toolkit for BugScanX - file manipulation utilities.
"""

import os
import re
import socket
import ipaddress
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from rich import print
from rich.panel import Panel
from rich.padding import Padding
from bugscanx.utils.prompts import get_input, get_confirm, clear_screen
from bugscanx import ascii


def read_lines(file_path: str) -> list:
    """Read lines from file."""
    try:
        with open(file_path, "r", encoding="utf-8") as file:
            return [line.strip() for line in file.readlines()]
    except Exception as e:
        print(f"[red] Error reading file {file_path}: {e}[/red]")
        return []


def write_lines(file_path: str, lines: list) -> bool:
    """Write lines to file."""
    try:
        with open(file_path, "w", encoding="utf-8") as file:
            file.writelines(f"{line}\n" for line in lines)
        return True
    except Exception as e:
        print(f"[red] Error writing to file {file_path}: {e}[/red]")
        return False


def split_file():
    """Split file into multiple parts."""
    file_path = get_input("Enter filename", input_type="file", validators="file")
    parts = int(get_input("Number of parts", validators="number"))
    lines = read_lines(file_path)
    if not lines:
        return

    lines_per_file = len(lines) // parts
    file_base = os.path.splitext(file_path)[0]
    created_files = []

    for i in range(parts):
        start_idx = i * lines_per_file
        end_idx = None if i == parts - 1 else (i + 1) * lines_per_file
        part_file = f"{file_base}_part_{i + 1}.txt"

        if write_lines(part_file, lines[start_idx:end_idx]):
            created_files.append((part_file, len(lines[start_idx:end_idx])))

    if created_files:
        print("\n[bold cyan]FILE SPLIT RESULTS[/bold cyan]")
        print(f"[green]Split '{os.path.basename(file_path)}' into {len(created_files)} parts:[/green]")
        for file_path, line_count in created_files:
            print(f"  • {file_path}: {line_count} lines")


def merge_files():
    """Merge multiple files into one."""
    files = []
    print("Enter files to merge (empty to finish):")
    while True:
        file_path = get_input("File path", input_type="file", validators="file", mandatory=False)
        if not file_path:
            break
        files.append(file_path)

    if not files:
        return

    output_file = get_input("Output filename", validators="required")
    all_lines = []

    for file_path in files:
        lines = read_lines(file_path)
        all_lines.extend(lines)
        print(f"  Added {len(lines)} lines from {os.path.basename(file_path)}")

    if write_lines(output_file, all_lines):
        print(f"\n[green]Merged {len(files)} files into {output_file} ({len(all_lines)} total lines)[/green]")


def clean_file():
    """Clean file - remove empty lines and extra whitespace."""
    file_path = get_input("Enter filename", input_type="file", validators="file")
    lines = read_lines(file_path)
    if not lines:
        return

    original_count = len(lines)
    cleaned = [line for line in lines if line.strip()]
    cleaned = [re.sub(r'\s+', ' ', line).strip() for line in cleaned]

    output_file = get_input("Output filename", default=f"{os.path.splitext(file_path)[0]}_cleaned.txt")

    if write_lines(output_file, cleaned):
        print(f"\n[green]Cleaned: {original_count} -> {len(cleaned)} lines ({original_count - len(cleaned)} removed)[/green]")


def remove_duplicates():
    """Remove duplicate lines from file."""
    file_path = get_input("Enter filename", input_type="file", validators="file")
    lines = read_lines(file_path)
    if not lines:
        return

    original_count = len(lines)
    seen = set()
    unique = []
    for line in lines:
        if line not in seen:
            seen.add(line)
            unique.append(line)

    output_file = get_input("Output filename", default=f"{os.path.splitext(file_path)[0]}_unique.txt")

    if write_lines(output_file, unique):
        print(f"\n[green]Deduplicated: {original_count} -> {len(unique)} lines ({original_count - len(unique)} duplicates removed)[/green]")


def filter_by_tlds():
    """Filter domains by TLD."""
    file_path = get_input("Enter filename", input_type="file", validators="file")
    tlds = get_input("TLDs to keep (comma separated, e.g., com,net,org)").split(',')
    tlds = [t.strip().lower() for t in tlds]
    lines = read_lines(file_path)
    if not lines:
        return

    filtered = [line for line in lines if any(line.endswith(f".{tld}") or line == tld for tld in tlds)]

    output_file = get_input("Output filename", default=f"{os.path.splitext(file_path)[0]}_filtered.txt")

    if write_lines(output_file, filtered):
        print(f"\n[green]Filtered: {len(lines)} -> {len(filtered)} lines[/green]")


def filter_by_keywords():
    """Filter lines by keywords."""
    file_path = get_input("Enter filename", input_type="file", validators="file")
    keywords = get_input("Keywords (comma separated)").split(',')
    keywords = [k.strip().lower() for k in keywords]
    mode = get_input("Mode", input_type="choice", choices=["include", "exclude"])
    lines = read_lines(file_path)
    if not lines:
        return

    if mode == "include":
        filtered = [line for line in lines if any(k in line.lower() for k in keywords)]
    else:
        filtered = [line for line in lines if not any(k in line.lower() for k in keywords)]

    output_file = get_input("Output filename", default=f"{os.path.splitext(file_path)[0]}_filtered.txt")

    if write_lines(output_file, filtered):
        print(f"\n[green]Filtered: {len(lines)} -> {len(filtered)} lines[/green]")


def cidr_to_ip():
    """Convert CIDR ranges to IP list."""
    file_path = get_input("Enter CIDR file", input_type="file", validators="file")
    lines = read_lines(file_path)
    if not lines:
        return

    ips = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            network = ipaddress.ip_network(line, strict=False)
            for ip in network.hosts():
                ips.append(str(ip))
        except ValueError:
            print(f"[yellow]Invalid CIDR: {line}[/yellow]")

    output_file = get_input("Output filename", default=f"{os.path.splitext(file_path)[0]}_ips.txt")

    if write_lines(output_file, ips):
        print(f"\n[green]Expanded {len(lines)} CIDRs to {len(ips)} IPs[/green]")


def domains_to_ip():
    """Resolve domains to IP addresses."""
    file_path = get_input("Enter domain file", input_type="file", validators="file")
    domains = read_lines(file_path)
    if not domains:
        return

    output_file = get_input("Output filename", default=f"{os.path.splitext(file_path)[0]}_resolved.txt")

    resolved = []
    resolved_count = 0
    failed_count = 0
    ip_addresses = set()

    def resolve(domain):
        try:
            ips = socket.gethostbyname_ex(domain)[2]
            return domain, ips
        except Exception:
            return domain, []

    with ThreadPoolExecutor(max_workers=50) as executor:
        futures = {executor.submit(resolve, domain): domain for domain in domains}
        for future in as_completed(futures):
            domain, ips = future.result()
            if ips:
                resolved.append(f"{domain} -> {', '.join(ips)}")
                ip_addresses.update(ips)
                resolved_count += 1
            else:
                resolved.append(f"{domain} -> FAILED")
                failed_count += 1

    if write_lines(output_file, resolved):
        print(f"\n[bold cyan]DOMAIN TO IP RESULTS[/bold cyan]")
        print(f"[green]  Input domains: {len(domains)}[/green]")
        print(f"[green]  Successfully resolved: {resolved_count}[/green]")
        print(f"[green]  Failed to resolve: {failed_count}[/green]")
        print(f"[green]  Unique IP addresses: {len(ip_addresses)}[/green]")
        print(f"[green]  Output file: '{os.path.basename(output_file)}'[/green]")
    else:
        print("\n[red]No domains could be resolved or there was an error writing to the output file[/red]")


def main():
    """Main file toolkit menu."""
    options = {
        "1": ("SPLIT FILE", split_file, "bold cyan"),
        "2": ("MERGE FILES", merge_files, "bold blue"),
        "3": ("CLEAN FILE", clean_file, "bold cyan"),
        "4": ("DEDUPLICATE", remove_duplicates, "bold yellow"),
        "5": ("FILTER BY TLD", filter_by_tlds, "bold magenta"),
        "6": ("FILTER BY KEYWORD", filter_by_keywords, "bold yellow"),
        "7": ("CIDR TO IP", cidr_to_ip, "bold green"),
        "8": ("DOMAIN TO IP", domains_to_ip, "bold blue"),
        "0": ("BACK", lambda: None, "bold red"),
    }

    while True:
        clear_screen()
        ascii("LIST MANAGER")

        print("\n".join(
            f"[{color}] [{key}] {desc}" for key, (desc, _, color) in options.items()
        ))

        choice = input("\n[-] Your Choice: ").strip()

        if choice == '0':
            raise KeyboardInterrupt

        action = options.get(choice)
        if not action:
            continue

        desc, func, color = action

        try:
            clear_screen()
            print(Padding(Panel.fit(
                f"[{color}]{desc}[/{color}]",
                border_style=color
            ), (0, 0, 1, 2)))
            func()
            print("\n[yellow]Press Enter to continue...[/yellow]", end="")
            input()
        except KeyboardInterrupt:
            raise
        except Exception as e:
            print(f"\n[red]Error: {e}[/red]")
            print("\n[yellow]Press Enter to continue...[/yellow]", end="")
            input()
