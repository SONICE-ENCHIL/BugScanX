"""
Port scanner module for BugScanX.
"""

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from rich.console import Console
from rich.progress import (
    BarColumn,
    Progress,
    TextColumn,
    TimeRemainingColumn,
)
from bugscanx.utils.prompts import get_input

console = Console()

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143,
    443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080,
    8443, 8888
]


def scan_port(ip: str, port: int, timeout: float = 1.0) -> Optional[int]:
    """Scan a single port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return port if sock.connect_ex((ip, port)) == 0 else None
    except Exception:
        return None


def main():
    """Main port scanner function."""
    from bugscanx import ascii
    ascii("PORT SCANNER")

    target = get_input("Enter target", validators="required")
    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror:
        console.print(
            "\n[bold red] Failed to resolve hostname",
            "\n[bold red] Please check your target and try again.",
        )
        return

    scan_type = get_input(
        "Select scan type",
        input_type="choice",
        choices=["Common ports", "All ports (1-65535)", "Custom range"]
    )

    if scan_type == "Common ports":
        ports = COMMON_PORTS
    elif scan_type == "All ports (1-65535)":
        ports = range(1, 65536)
    else:
        start = int(get_input("Start port", validators="number", default="1"))
        end = int(get_input("End port", validators="number", default="65535"))
        ports = range(start, end + 1)

    threads = int(get_input("Threads", validators="number", default="100"))
    timeout = float(get_input("Timeout (seconds)", validators="number", default="1"))

    console.print(
        f"\n[bold green] Target Info:[/]\n"
        f" • Host: {target}\n"
        f" • IP: {ip}\n"
    )
    console.print(f"[bold blue] Starting scan on {len(ports)} ports...[/]\n")

    open_ports = []

    with Progress(
        TextColumn("[bold blue]│[/] {task.description}"),
        BarColumn(complete_style="green"),
        TextColumn("{task.percentage:>3.0f}%"),
        TimeRemainingColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task(" Scanning ports", total=len(ports))

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {executor.submit(scan_port, ip, port, timeout): port for port in ports}
            for future in as_completed(futures):
                port = futures[future]
                if result := future.result():
                    open_ports.append(result)
                    progress.console.print(f" [green]✓[/] Port {result} is open")
                progress.advance(task)

    if open_ports:
        console.print(f"\n[bold green] Open Ports: {', '.join(map(str, sorted(open_ports)))}[/]")
    else:
        console.print("\n[yellow] No open ports found.[/]")

    input("\n[yellow]Press Enter to continue...[/yellow]")
