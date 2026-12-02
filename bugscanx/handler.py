"""
BugScanX - Handler functions for menu options.
Updated to use async functions.
"""

import asyncio


def run_1():
    """Run host scanner."""
    from bugscanx.main import run_host_scanner_async
    asyncio.run(run_host_scanner_async())


def run_2():
    """Run subfinder."""
    from bugscanx.main import run_subfinder_async
    asyncio.run(run_subfinder_async())


def run_3():
    """Run IP lookup."""
    from bugscanx.main import run_iplookup_async
    asyncio.run(run_iplookup_async())


def run_4():
    """Run file toolkit."""
    from bugscanx.modules.others import file_toolkit
    file_toolkit.main()


def run_5():
    """Run port scanner."""
    from bugscanx.modules.scanners import port_scanner
    port_scanner.main()


def run_6():
    """Run DNS records."""
    from bugscanx.modules.others import dns_records
    dns_records.main()


def run_7():
    """Run host info."""
    from bugscanx.main import run_host_info_async
    asyncio.run(run_host_info_async())


def run_8():
    """Run help."""
    from bugscanx.modules.others import help
    help.main()


def run_9():
    """Run update."""
    from bugscanx.modules.others import update
    update.main()
