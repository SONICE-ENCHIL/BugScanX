"""
Proxy scanner implementations.
"""

import asyncio
import socket
from typing import AsyncGenerator, List, Optional

from bugscanx.scanner.base import AsyncBaseScanner, ScanResult


class ProxyScannerBase(AsyncBaseScanner):
    """Base class for proxy scanning."""

    def __init__(
        self,
        port_list: Optional[List[int]] = None,
        target: str = "",
        payload: str = "",
        **kwargs,
    ):
        super().__init__(**kwargs)
        self.port_list = port_list or [8080, 3128, 80, 8081, 8888]
        self.target = target
        self.payload = payload

    def format_payload(self) -> str:
        """Format payload with target substitutions."""
        return (
            self.payload
            .replace("[host]", self.target)
            .replace("[crlf]", "\r\n")
            .replace("[cr]", "\r")
            .replace("[lf]", "\n")
        )

    async def process_task(self, task: Dict[str, Any]) -> Optional[ScanResult]:
        """Process proxy scan task."""
        proxy_host = task["proxy_host"]
        port = task["port"]
        proxy_host_port = f"{proxy_host}:{port}"

        formatted_payload = self.format_payload()

        try:
            # Try connection
            loop = asyncio.get_event_loop()
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(proxy_host, port),
                timeout=5.0,
            )

            try:
                writer.write(formatted_payload.encode())
                await writer.drain()

                # Read response
                data = b""
                while True:
                    chunk = await asyncio.wait_for(reader.read(1024), timeout=3.0)
                    if not chunk:
                        break
                    data += chunk

                response = data.decode(errors="ignore").split("\r\n\r\n")[0]
                response_lines = [
                    line.strip() for line in response.split("\r\n") if line.strip()
                ]

                if response_lines:
                    status_line = response_lines[0]
                    parts = status_line.split(" ")
                    if len(parts) > 1:
                        status_code = parts[1]
                        if status_code != "302":
                            return ScanResult(
                                target=proxy_host,
                                port=port,
                                method="PROXY",
                                status_code=int(status_code) if status_code.isdigit() else 0,
                                server="",
                                metadata={
                                    "response_lines": response_lines,
                                    "proxy": proxy_host_port,
                                },
                            )

            finally:
                writer.close()
                await writer.wait_closed()

        except Exception:
            pass

        return None


class HostProxyScanner(ProxyScannerBase):
    """Proxy scanner for host list input."""

    def __init__(
        self,
        input_file: str,
        port_list: Optional[List[int]] = None,
        target: str = "",
        payload: str = "",
        **kwargs,
    ):
        super().__init__(
            port_list=port_list,
            target=target,
            payload=payload,
            **kwargs,
        )
        self.input_file = input_file
        self.is_cidr_input = False

        if self.input_file:
            self.set_host_total(self.input_file)

    async def generate_tasks(self) -> AsyncGenerator[Dict[str, Any], None]:
        """Generate scan tasks from host file."""
        async for proxy_host in self.read_hosts_from_file(self.input_file):
            for port in self.port_list:
                yield {"proxy_host": proxy_host, "port": port}

    async def on_start(self):
        """Called when scan starts."""
        print(f"\n[HostProxyScanner] Starting proxy scan on {self.input_file}")
        print(f"Target: {self.target}")
        print(f"Ports: {', '.join(map(str, self.port_list))}")
        print(f"Concurrency: {self.concurrency}")

    async def on_complete(self):
        """Called when scan completes."""
        stats = self.get_stats()
        print(f"\n[HostProxyScanner] Scan completed")
        print(f"  Scanned: {stats.scanned}/{stats.total}")
        print(f"  Success: {stats.success}")
        print(f"  Errors: {stats.errors}")
        print(f"  Time: {stats.elapsed:.2f}s")
        print(f"  Rate: {stats.rate:.2f} req/s")


class CIDRProxyScanner(ProxyScannerBase):
    """Proxy scanner for CIDR range input."""

    def __init__(
        self,
        cidr_ranges: List[str],
        port_list: Optional[List[int]] = None,
        target: str = "",
        payload: str = "",
        **kwargs,
    ):
        super().__init__(
            port_list=port_list,
            target=target,
            payload=payload,
            **kwargs,
        )
        self.cidr_ranges = cidr_ranges
        self.is_cidr_input = True

        if self.cidr_ranges:
            self.set_cidr_total(self.cidr_ranges)

    async def generate_tasks(self) -> AsyncGenerator[Dict[str, Any], None]:
        """Generate scan tasks from CIDR ranges."""
        async for proxy_host in self.generate_cidr_hosts(self.cidr_ranges):
            for port in self.port_list:
                yield {"proxy_host": proxy_host, "port": port}

    async def on_start(self):
        """Called when scan starts."""
        print(f"\n[CIDRProxyScanner] Starting proxy scan on CIDR ranges: {', '.join(self.cidr_ranges)}")
        print(f"Target: {self.target}")
        print(f"Ports: {', '.join(map(str, self.port_list))}")
        print(f"Concurrency: {self.concurrency}")

    async def on_complete(self):
        """Called when scan completes."""
        stats = self.get_stats()
        print(f"\n[CIDRProxyScanner] Scan completed")
        print(f"  Scanned: {stats.scanned}/{stats.total}")
        print(f"  Success: {stats.success}")
        print(f"  Errors: {stats.errors}")
        print(f"  Time: {stats.elapsed:.2f}s")
        print(f"  Rate: {stats.rate:.2f} req/s")


class ProxyRouteScannerBase(AsyncBaseScanner):
    """Base class for proxy routing (scanning through proxy)."""

    def __init__(
        self,
        proxy: str = "",
        auth: Optional[tuple] = None,
        method_list: Optional[List[str]] = None,
        port_list: Optional[List[int]] = None,
        **kwargs,
    ):
        super().__init__(**kwargs)
        self.proxy = proxy
        self.auth = auth
        self.method_list = method_list or ["GET"]
        self.port_list = port_list or [80, 443]

    async def process_task(self, task: Dict[str, Any]) -> Optional[ScanResult]:
        """Process proxy route scan task."""
        method = task["method"]
        host = task["host"]
        port = task["port"]

        try:
            # Resolve host
            ip = await asyncio.get_event_loop().run_in_executor(
                None, socket.gethostbyname, host
            )
        except socket.gaierror:
            return None

        # Use the global HTTP client with proxy
        from bugscanx.utils.async_http import get_http_client
        client = await get_http_client()

        url = f"{'https' if port == 443 else 'http'}://{host}:{port}" if port not in (80, 443) else f"{'https' if port == 443 else 'http'}://{host}"

        try:
            async with client.request(
                method, url,
                proxy=self.proxy,
                proxy_auth=self.auth,
            ) as (response, body):
                if response is None:
                    return None

                status_code = response.status
                server = response.headers.get("server", "")
                headers = dict(response.headers)

                return ScanResult(
                    target=host,
                    port=port,
                    method=method,
                    status_code=status_code,
                    server=server,
                    headers=headers,
                    body=body,
                    metadata={"ip": ip, "proxy": self.proxy},
                )
        except Exception:
            return None


class HostProxyRouteScanner(ProxyRouteScannerBase):
    """Proxy route scanner for host list input."""

    def __init__(
        self,
        input_file: str,
        proxy: str,
        auth: Optional[tuple] = None,
        method_list: Optional[List[str]] = None,
        port_list: Optional[List[int]] = None,
        **kwargs,
    ):
        super().__init__(
            proxy=proxy,
            auth=auth,
            method_list=method_list,
            port_list=port_list,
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
                    yield {"method": method.upper(), "host": host, "port": port}

    async def on_start(self):
        """Called when scan starts."""
        print(f"\n[HostProxyRouteScanner] Starting scan via proxy {self.proxy}")
        print(f"Input: {self.input_file}")
        print(f"Methods: {', '.join(self.method_list)}")
        print(f"Ports: {', '.join(map(str, self.port_list))}")

    async def on_complete(self):
        """Called when scan completes."""
        stats = self.get_stats()
        print(f"\n[HostProxyRouteScanner] Scan completed")
        print(f"  Scanned: {stats.scanned}/{stats.total}")
        print(f"  Success: {stats.success}")
        print(f"  Errors: {stats.errors}")
        print(f"  Time: {stats.elapsed:.2f}s")


class CIDRProxyRouteScanner(ProxyRouteScannerBase):
    """Proxy route scanner for CIDR range input."""

    def __init__(
        self,
        cidr_ranges: List[str],
        proxy: str,
        auth: Optional[tuple] = None,
        method_list: Optional[List[str]] = None,
        port_list: Optional[List[int]] = None,
        **kwargs,
    ):
        super().__init__(
            proxy=proxy,
            auth=auth,
            method_list=method_list,
            port_list=port_list,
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
                    yield {"method": method.upper(), "host": host, "port": port}

    async def on_start(self):
        """Called when scan starts."""
        print(f"\n[CIDRProxyRouteScanner] Starting scan via proxy {self.proxy}")
        print(f"CIDR ranges: {', '.join(self.cidr_ranges)}")
        print(f"Methods: {', '.join(self.method_list)}")
        print(f"Ports: {', '.join(map(str, self.port_list))}")

    async def on_complete(self):
        """Called when scan completes."""
        stats = self.get_stats()
        print(f"\n[CIDRProxyRouteScanner] Scan completed")
        print(f"  Scanned: {stats.scanned}/{stats.total}")
        print(f"  Success: {stats.success}")
        print(f"  Errors: {stats.errors}")
        print(f"  Time: {stats.elapsed:.2f}s")


async def run_proxy_scan(
    input_file: Optional[str] = None,
    cidr_ranges: Optional[List[str]] = None,
    port_list: Optional[List[int]] = None,
    target: str = "",
    payload: str = "",
    concurrency: int = 50,
    timeout: float = 10.0,
    output_file: Optional[str] = None,
) -> List[ScanResult]:
    """Run a proxy scan with the given parameters."""
    if input_file:
        scanner = HostProxyScanner(
            input_file=input_file,
            port_list=port_list,
            target=target,
            payload=payload,
            concurrency=concurrency,
            timeout=timeout,
            output_file=output_file,
        )
    elif cidr_ranges:
        scanner = CIDRProxyScanner(
            cidr_ranges=cidr_ranges,
            port_list=port_list,
            target=target,
            payload=payload,
            concurrency=concurrency,
            timeout=timeout,
            output_file=output_file,
        )
    else:
        raise ValueError("Either input_file or cidr_ranges must be provided")

    async with scanner:
        return await scanner.start()


async def run_proxy_route_scan(
    input_file: Optional[str] = None,
    cidr_ranges: Optional[List[str]] = None,
    proxy: str = "",
    auth: Optional[tuple] = None,
    method_list: Optional[List[str]] = None,
    port_list: Optional[List[int]] = None,
    concurrency: int = 50,
    timeout: float = 10.0,
    output_file: Optional[str] = None,
) -> List[ScanResult]:
    """Run a proxy route scan with the given parameters."""
    if not proxy:
        raise ValueError("Proxy must be provided for proxy route scan")

    if input_file:
        scanner = HostProxyRouteScanner(
            input_file=input_file,
            proxy=proxy,
            auth=auth,
            method_list=method_list,
            port_list=port_list,
            concurrency=concurrency,
            timeout=timeout,
            output_file=output_file,
        )
    elif cidr_ranges:
        scanner = CIDRProxyRouteScanner(
            cidr_ranges=cidr_ranges,
            proxy=proxy,
            auth=auth,
            method_list=method_list,
            port_list=port_list,
            concurrency=concurrency,
            timeout=timeout,
            output_file=output_file,
        )
    else:
        raise ValueError("Either input_file or cidr_ranges must be provided")

    async with scanner:
        return await scanner.start()
