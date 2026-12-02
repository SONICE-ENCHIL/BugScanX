"""
SSL/TLS scanner implementations.
"""

import ssl
from typing import AsyncGenerator, List, Optional

from bugscanx.scanner.base import AsyncBaseScanner, SSLScannerBase, ScanResult


class HostSSLScanner(SSLScannerBase):
    """SSL scanner for host list input."""

    def __init__(
        self,
        input_file: str,
        tls_version: int = ssl.PROTOCOL_TLS,
        **kwargs,
    ):
        super().__init__(tls_version=tls_version, **kwargs)
        self.input_file = input_file
        self.is_cidr_input = False

        if self.input_file:
            self.set_host_total(self.input_file)

    async def generate_tasks(self) -> AsyncGenerator[Dict[str, Any], None]:
        """Generate scan tasks from host file."""
        async for host in self.read_hosts_from_file(self.input_file):
            yield {"host": host}

    async def on_start(self):
        """Called when scan starts."""
        print(f"\n[HostSSLScanner] Starting SSL scan on {self.input_file}")
        print(f"Concurrency: {self.concurrency}")

    async def on_complete(self):
        """Called when scan completes."""
        stats = self.get_stats()
        print(f"\n[HostSSLScanner] Scan completed")
        print(f"  Scanned: {stats.scanned}/{stats.total}")
        print(f"  Success: {stats.success}")
        print(f"  Errors: {stats.errors}")
        print(f"  Time: {stats.elapsed:.2f}s")
        print(f"  Rate: {stats.rate:.2f} req/s")


class CIDRSSLScanner(SSLScannerBase):
    """SSL scanner for CIDR range input."""

    def __init__(
        self,
        cidr_ranges: List[str],
        tls_version: int = ssl.PROTOCOL_TLS,
        **kwargs,
    ):
        super().__init__(tls_version=tls_version, **kwargs)
        self.cidr_ranges = cidr_ranges
        self.is_cidr_input = True

        if self.cidr_ranges:
            self.set_cidr_total(self.cidr_ranges)

    async def generate_tasks(self) -> AsyncGenerator[Dict[str, Any], None]:
        """Generate scan tasks from CIDR ranges."""
        async for host in self.generate_cidr_hosts(self.cidr_ranges):
            yield {"host": host}

    async def on_start(self):
        """Called when scan starts."""
        print(f"\n[CIDRSSLScanner] Starting SSL scan on CIDR ranges: {', '.join(self.cidr_ranges)}")
        print(f"Concurrency: {self.concurrency}")

    async def on_complete(self):
        """Called when scan completes."""
        stats = self.get_stats()
        print(f"\n[CIDRSSLScanner] Scan completed")
        print(f"  Scanned: {stats.scanned}/{stats.total}")
        print(f"  Success: {stats.success}")
        print(f"  Errors: {stats.errors}")
        print(f"  Time: {stats.elapsed:.2f}s")
        print(f"  Rate: {stats.rate:.2f} req/s")


async def run_ssl_scan(
    input_file: Optional[str] = None,
    cidr_ranges: Optional[List[str]] = None,
    tls_version: int = ssl.PROTOCOL_TLS,
    concurrency: int = 50,
    timeout: float = 10.0,
    output_file: Optional[str] = None,
) -> List[ScanResult]:
    """Run an SSL scan with the given parameters."""
    if input_file:
        scanner = HostSSLScanner(
            input_file=input_file,
            tls_version=tls_version,
            concurrency=concurrency,
            timeout=timeout,
            output_file=output_file,
        )
    elif cidr_ranges:
        scanner = CIDRSSLScanner(
            cidr_ranges=cidr_ranges,
            tls_version=tls_version,
            concurrency=concurrency,
            timeout=timeout,
            output_file=output_file,
        )
    else:
        raise ValueError("Either input_file or cidr_ranges must be provided")

    async with scanner:
        return await scanner.start()
