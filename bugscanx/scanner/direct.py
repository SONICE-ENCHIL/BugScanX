"""
Direct HTTP scanner implementations.
"""

import asyncio
import ipaddress
from typing import AsyncGenerator, Dict, List, Optional

from bugscanx.scanner.base import AsyncBaseScanner, DirectScannerBase, ScanResult


class HostDirectScanner(DirectScannerBase):
    """Direct scanner for host list input."""

    def __init__(
        self,
        input_file: str,
        method_list: Optional[List[str]] = None,
        port_list: Optional[List[int]] = None,
        no302: bool = False,
        **kwargs,
    ):
        super().__init__(
            method_list=method_list,
            port_list=port_list,
            no302=no302,
            **kwargs,
        )
        self.input_file = input_file
        self.is_cidr_input = False

        if self.input_file:
            self.set_host_total(self.input_file)

    async def generate_tasks(self) -> AsyncGenerator[Dict[str, Any], None]:
        """Generate scan tasks from host file."""
        async for host in self.read_hosts_from_file(self.input_file):
            for method in self.method_list:
                for port in self.port_list:
                    yield {
                        "method": method.upper(),
                        "host": host,
                        "port": port,
                    }

    async def on_start(self):
        """Called when scan starts."""
        print(f"\n[HostDirectScanner] Starting scan on {self.input_file}")
        print(f"Methods: {', '.join(self.method_list)}")
        print(f"Ports: {', '.join(map(str, self.port_list))}")
        print(f"Concurrency: {self.concurrency}")
        print(f"No 302: {self.no302}")

    async def on_complete(self):
        """Called when scan completes."""
        stats = self.get_stats()
        print(f"\n[HostDirectScanner] Scan completed")
        print(f"  Scanned: {stats.scanned}/{stats.total}")
        print(f"  Success: {stats.success}")
        print(f"  Errors: {stats.errors}")
        print(f"  Time: {stats.elapsed:.2f}s")
        print(f"  Rate: {stats.rate:.2f} req/s")


class CIDRDirectScanner(DirectScannerBase):
    """Direct scanner for CIDR range input."""

    def __init__(
        self,
        cidr_ranges: List[str],
        method_list: Optional[List[str]] = None,
        port_list: Optional[List[int]] = None,
        no302: bool = False,
        **kwargs,
    ):
        super().__init__(
            method_list=method_list,
            port_list=port_list,
            no302=no302,
            **kwargs,
        )
        self.cidr_ranges = cidr_ranges
        self.is_cidr_input = True

        if self.cidr_ranges:
            self.set_cidr_total(self.cidr_ranges)

    async def generate_tasks(self) -> AsyncGenerator[Dict[str, Any], None]:
        """Generate scan tasks from CIDR ranges."""
        for method in self.method_list:
            async for host in self.generate_cidr_hosts(self.cidr_ranges):
                for port in self.port_list:
                    yield {
                        "method": method.upper(),
                        "host": host,
                        "port": port,
                    }

    async def on_start(self):
        """Called when scan starts."""
        print(f"\n[CIDRDirectScanner] Starting scan on CIDR ranges: {', '.join(self.cidr_ranges)}")
        print(f"Methods: {', '.join(self.method_list)}")
        print(f"Ports: {', '.join(map(str, self.port_list))}")
        print(f"Concurrency: {self.concurrency}")
        print(f"No 302: {self.no302}")

    async def on_complete(self):
        """Called when scan completes."""
        stats = self.get_stats()
        print(f"\n[CIDRDirectScanner] Scan completed")
        print(f"  Scanned: {stats.scanned}/{stats.total}")
        print(f"  Success: {stats.success}")
        print(f"  Errors: {stats.errors}")
        print(f"  Time: {stats.elapsed:.2f}s")
        print(f"  Rate: {stats.rate:.2f} req/s")


class DirectNon302Scanner(HostDirectScanner):
    """Direct scanner that excludes 302 redirects."""

    def __init__(self, *args, **kwargs):
        kwargs["no302"] = True
        super().__init__(*args, **kwargs)


class CIDRDirectNon302Scanner(CIDRDirectScanner):
    """CIDR direct scanner that excludes 302 redirects."""

    def __init__(self, *args, **kwargs):
        kwargs["no302"] = True
        super().__init__(*args, **kwargs)


async def run_direct_scan(
    input_file: Optional[str] = None,
    cidr_ranges: Optional[List[str]] = None,
    method_list: Optional[List[str]] = None,
    port_list: Optional[List[int]] = None,
    no302: bool = False,
    concurrency: int = 100,
    timeout: float = 10.0,
    output_file: Optional[str] = None,
) -> List[ScanResult]:
    """Run a direct scan with the given parameters."""
    if input_file:
        scanner = HostDirectScanner(
            input_file=input_file,
            method_list=method_list,
            port_list=port_list,
            no302=no302,
            concurrency=concurrency,
            timeout=timeout,
            output_file=output_file,
        )
    elif cidr_ranges:
        scanner = CIDRDirectScanner(
            cidr_ranges=cidr_ranges,
            method_list=method_list,
            port_list=port_list,
            no302=no302,
            concurrency=concurrency,
            timeout=timeout,
            output_file=output_file,
        )
    else:
        raise ValueError("Either input_file or cidr_ranges must be provided")

    async with scanner:
        return await scanner.start()
