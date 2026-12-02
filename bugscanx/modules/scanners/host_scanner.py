"""
Host Scanner - Compatibility layer for the original synchronous scanner.
This module provides the original interface but uses the new async scanners internally.
"""

import asyncio
from bugscanx.utils.prompts import get_input, get_confirm
from bugscanx.scanner.direct import run_direct_scan
from bugscanx.scanner.ssl import run_ssl_scan
from bugscanx.scanner.ping import run_ping_scan
from bugscanx.scanner.proxy import run_proxy_scan, run_proxy_route_scan
from bugscanx import ascii


def get_common_inputs():
    """Get common scanner inputs."""
    default_filename = "results.txt"
    output = get_input(
        "Enter output filename",
        default=default_filename
    )
    threads = get_input(
        "Enter threads",
        validators="number",
        default="50"
    )
    return output, int(threads)


def get_host_input():
    """Get host input (file or CIDR)."""
    filename = get_input("Enter filename", input_type="file", validators="file", mandatory=False)
    if not filename:
        cidr = get_input("Enter CIDR range(s)", validators="cidr", mandatory=False)
        if not cidr:
            cidr_file = get_input(
                "Enter CIDR file", input_type="file", validators="file")
            cidr = open(cidr_file).read().strip().splitlines() if cidr_file else None
        return None, cidr
    return filename, None


def get_input_direct(no302=False):
    """Get input for direct scanning."""
    filename, cidr = get_host_input()
    if filename is None and cidr is None:
        return None, None, None

    port_list = [int(p) for p in get_input("Enter port(s)", validators="number", default="80,443").split(',')]
    timeout = int(get_input("Enter timeout", validators="number", default="3", instruction="(seconds)"))
    output, threads = get_common_inputs()

    if cidr:
        cidr_ranges = [c.strip() for c in cidr] if isinstance(cidr, list) else [c.strip() for c in cidr.split(',')]
        return "cidr", cidr_ranges, {
            'port_list': port_list,
            'timeout': timeout,
            'output_file': output,
            'threads': threads,
            'no302': no302,
        }
    else:
        return "file", filename, {
            'port_list': port_list,
            'timeout': timeout,
            'output_file': output,
            'threads': threads,
            'no302': no302,
        }


def get_input_proxy():
    """Get input for proxy testing."""
    filename, cidr = get_host_input()
    if filename is None and cidr is None:
        return None, None, None

    port_list = [int(p) for p in get_input("Enter port(s)", validators="number", default="8080,3128").split(',')]
    target = get_input("Enter target host")
    payload = get_input("Enter payload", default="GET / HTTP/1.1\r\nHost: [host]\r\n\r\n")
    output, threads = get_common_inputs()

    if cidr:
        cidr_ranges = [c.strip() for c in cidr] if isinstance(cidr, list) else [c.strip() for c in cidr.split(',')]
        return "cidr", cidr_ranges, {
            'port_list': port_list,
            'target': target,
            'payload': payload,
            'output_file': output,
            'threads': threads,
        }
    else:
        return "file", filename, {
            'port_list': port_list,
            'target': target,
            'payload': payload,
            'output_file': output,
            'threads': threads,
        }


def get_input_proxy2():
    """Get input for proxy routing."""
    filename, cidr = get_host_input()
    if filename is None and cidr is None:
        return None, None, None

    proxy = get_input("Enter proxy (host:port)")
    port_list = [int(p) for p in get_input("Enter port(s)", validators="number", default="80,443").split(',')]
    output, threads = get_common_inputs()

    if cidr:
        cidr_ranges = [c.strip() for c in cidr] if isinstance(cidr, list) else [c.strip() for c in cidr.split(',')]
        return "cidr", cidr_ranges, {
            'port_list': port_list,
            'proxy': proxy,
            'output_file': output,
            'threads': threads,
        }
    else:
        return "file", filename, {
            'port_list': port_list,
            'proxy': proxy,
            'output_file': output,
            'threads': threads,
        }


def get_input_ping():
    """Get input for ping scanning."""
    filename, cidr = get_host_input()
    if filename is None and cidr is None:
        return None, None, None

    port_list = [int(p) for p in get_input("Enter port(s)", validators="number", default="443").split(',')]
    output, threads = get_common_inputs()

    if cidr:
        cidr_ranges = [c.strip() for c in cidr] if isinstance(cidr, list) else [c.strip() for c in cidr.split(',')]
        return "cidr", cidr_ranges, {
            'port_list': port_list,
            'output_file': output,
            'threads': threads,
        }
    else:
        return "file", filename, {
            'port_list': port_list,
            'output_file': output,
            'threads': threads,
        }


def get_input_ssl():
    """Get input for SSL scanning."""
    filename, cidr = get_host_input()
    if filename is None and cidr is None:
        return None, None, None

    output, threads = get_common_inputs()

    if cidr:
        cidr_ranges = [c.strip() for c in cidr] if isinstance(cidr, list) else [c.strip() for c in cidr.split(',')]
        return "cidr", cidr_ranges, {
            'output_file': output,
            'threads': threads,
        }
    else:
        return "file", filename, {
            'output_file': output,
            'threads': threads,
        }


async def run_scanner_async(mode, input_type, target, kwargs):
    """Run scanner asynchronously."""
    if mode == 'Direct':
        if input_type == 'file':
            return await run_direct_scan(
                input_file=target,
                no302=kwargs.get('no302', False),
                port_list=kwargs.get('port_list', [80, 443]),
                concurrency=kwargs.get('threads', 50),
                timeout=kwargs.get('timeout', 3),
                output_file=kwargs.get('output_file'),
            )
        else:
            return await run_direct_scan(
                cidr_ranges=target,
                no302=kwargs.get('no302', False),
                port_list=kwargs.get('port_list', [80, 443]),
                concurrency=kwargs.get('threads', 50),
                timeout=kwargs.get('timeout', 3),
                output_file=kwargs.get('output_file'),
            )

    elif mode == 'DirectNon302':
        if input_type == 'file':
            return await run_direct_scan(
                input_file=target,
                no302=True,
                port_list=kwargs.get('port_list', [80, 443]),
                concurrency=kwargs.get('threads', 50),
                timeout=kwargs.get('timeout', 3),
                output_file=kwargs.get('output_file'),
            )
        else:
            return await run_direct_scan(
                cidr_ranges=target,
                no302=True,
                port_list=kwargs.get('port_list', [80, 443]),
                concurrency=kwargs.get('threads', 50),
                timeout=kwargs.get('timeout', 3),
                output_file=kwargs.get('output_file'),
            )

    elif mode == 'ProxyTest':
        if input_type == 'file':
            return await run_proxy_scan(
                input_file=target,
                port_list=kwargs.get('port_list', [8080, 3128]),
                target=kwargs.get('target', ''),
                payload=kwargs.get('payload', ''),
                concurrency=kwargs.get('threads', 50),
                timeout=kwargs.get('timeout', 3),
                output_file=kwargs.get('output_file'),
            )
        else:
            return await run_proxy_scan(
                cidr_ranges=target,
                port_list=kwargs.get('port_list', [8080, 3128]),
                target=kwargs.get('target', ''),
                payload=kwargs.get('payload', ''),
                concurrency=kwargs.get('threads', 50),
                timeout=kwargs.get('timeout', 3),
                output_file=kwargs.get('output_file'),
            )

    elif mode == 'ProxyRoute':
        if input_type == 'file':
            return await run_proxy_route_scan(
                input_file=target,
                proxy=kwargs.get('proxy', ''),
                port_list=kwargs.get('port_list', [80, 443]),
                concurrency=kwargs.get('threads', 50),
                timeout=kwargs.get('timeout', 3),
                output_file=kwargs.get('output_file'),
            )
        else:
            return await run_proxy_route_scan(
                cidr_ranges=target,
                proxy=kwargs.get('proxy', ''),
                port_list=kwargs.get('port_list', [80, 443]),
                concurrency=kwargs.get('threads', 50),
                timeout=kwargs.get('timeout', 3),
                output_file=kwargs.get('output_file'),
            )

    elif mode == 'Ping':
        if input_type == 'file':
            return await run_ping_scan(
                input_file=target,
                port_list=kwargs.get('port_list', [443]),
                concurrency=kwargs.get('threads', 50),
                timeout=kwargs.get('timeout', 3),
                output_file=kwargs.get('output_file'),
            )
        else:
            return await run_ping_scan(
                cidr_ranges=target,
                port_list=kwargs.get('port_list', [443]),
                concurrency=kwargs.get('threads', 50),
                timeout=kwargs.get('timeout', 3),
                output_file=kwargs.get('output_file'),
            )

    elif mode == 'SSL':
        if input_type == 'file':
            return await run_ssl_scan(
                input_file=target,
                concurrency=kwargs.get('threads', 50),
                timeout=kwargs.get('timeout', 3),
                output_file=kwargs.get('output_file'),
            )
        else:
            return await run_ssl_scan(
                cidr_ranges=target,
                concurrency=kwargs.get('threads', 50),
                timeout=kwargs.get('timeout', 3),
                output_file=kwargs.get('output_file'),
            )

    return []


def get_user_input():
    """Get user input for scanner selection."""
    mode = get_input(
        "Select scanning mode",
        "choice",
        choices=[
            "Direct", "DirectNon302", "ProxyTest",
            "ProxyRoute", "Ping", "SSL"
        ]
    )

    input_handlers = {
        'Direct': lambda: get_input_direct(no302=False),
        'DirectNon302': lambda: get_input_direct(no302=True),
        'ProxyTest': get_input_proxy,
        'ProxyRoute': get_input_proxy2,
        'Ping': get_input_ping,
        'SSL': get_input_ssl
    }

    input_type, target, kwargs = input_handlers[mode]()
    return mode, input_type, target, kwargs


def main():
    """Main entry point - compatibility layer."""
    ascii("BUG HOST SCANNER")

    mode, input_type, target, kwargs = get_user_input()

    if target is None:
        print("[red]No valid input provided[/red]")
        return

    print(f"\n[bold green]Starting {mode} scan...[/bold green]")

    results = asyncio.run(run_scanner_async(mode, input_type, target, kwargs))

    print(f"\n[bold green]Scan completed! Found {len(results)} results.[/bold green]")
    print(f"Results saved to: {kwargs.get('output_file', 'results.txt')}")

    input("\n[yellow]Press Enter to continue...[/yellow]")
