"""
Ping/Port connectivity scanner implementations.
"""

from typing import AsyncGenerator, List, Optional

from bugscanx.scanner.base import AsyncBaseScanner, PingScannerBase, ScanResult


class HostPingScanner(PingScannerBase):
    """Ping scanner for host list input."""

    def __init__(
        self,
        input_file: str,
        port_list: Optional[List[int]] = None,
        **kwargs,
    ):
        super().__init__(port_list=port_list, **kwargs)
        self.input_file = input_file
        self.is_cidr_input = False

        if self.input_file:
            self.set_host_total(self.input_file)

    async def generate_tasks(self) -> AsyncGenerator[Dict[str, Any], None]:
        """Generate scan tasks from host file."""
        async for host in self.read_hosts_from_file(self.input_file):
            for port in self.port_list:
                yield {"host": host, "port": port}

    async def on_start(self):
        """Called when scan starts."""
        print(f"\n[HostPingScanner] Starting ping scan on {self.input_file}")
        print(f"Ports: {', '.join(map(str, self.port_list))}")
        print(f"Concurrency: {self.concurrency}")

    async def on_complete(self):
        """Called when scan completes."""
        stats = self.get_stats()
        print(f"\n[HostPingScanner] Scan completed")
        print(f"  Scanned: {stats.scanned}/{stats.total}")
        print(f"  Success: {stats.success}")
        print(f"  Errors: {stats.errors}")
        print(f"  Time: {stats.elapsed:.2f}s")
        print(f"  Rate: {stats.rate:.2f} req/s")


class CIDRPingScanner(PingScannerBase):
    """Ping scanner for CIDR range input."""

    def __init__(
        self,
        cidr_ranges: List[str],
        port_list: Optional[List[int]] = None,
        **kwargs,
    ):
        super().__init__(port_list=port_list, **kwargs)
        self.cidr_ranges = cidr_ranges
        self.is_cidr_input = True

        if self.cidr_ranges:
            self.set_cidr_total(self.cidr_ranges)

    async def generate_tasks(self) -> AsyncGenerator[Dict[str, Any], None]:
        """Generate scan tasks from CIDR ranges."""
        async for host in self.generate_cidr_hosts(self.cidr_ranges):
            for port in self.port_list:
                yield {"host": host, "port": port}

    async def on_start(self):
        """Called when scan starts."""
        print(f"\n[CIDRPingScanner] Starting ping scan on CIDR ranges: {', '.join(self.cidr_ranges)}")
        print(f"Ports: {', '.join(map(str, self.port_list))}")
        print(f"Concurrency: {self.concurrency}")

    async def on_complete(self):
        """Called when scan completes."""
        stats = self.get_stats()
        print(f"\n[CIDRPingScanner] Scan completed")
        print(f"  Scanned: {stats.scanned}/{stats.total}")
        print(f"  Success: {stats.success}")
        print(f"  Errors: {stats.errors}")
        print(f"  Time: {stats.elapsed:.2f}s")
        print(f"  Rate: {stats.rate:.2f} req/s")


async def run_ping_scan(
    input_file: Optional[str] = None,
    cidr_ranges: Optional[List[str]] = None,
    port_list: Optional[List[int]] = None,
    concurrency: int = 100,
    timeout: float = 5.0,
    output_file: Optional[str] = None,
) -> List[ScanResult]:
    """Run a ping scan with the given parameters."""
    if input_file:
        scanner = HostPingScanner(
            input_file=input_file,
            port_list=port_list,
            concurrency=concurrency,
            timeout=timeout,
            output_file=output_file,
        )
    elif cidr_ranges:
        scanner = CIDRPingScanner(
            cidr_ranges=cidr_ranges,
            port_list=port_list,
            concurrency=concurrency,
            timeout=timeout,
            output_file=output_file,
        )
    else:
        raise ValueError("Either input_file or cidr_ranges must be provided")

    async with scanner:
        return await scanner.start()
