"""
Async base scanner classes for high-performance scanning.
"""

import asyncio
import ipaddress
import socket
import ssl
import time
from abc import ABC, abstractmethod
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, AsyncGenerator, Dict, List, Optional, Set, Callable
from contextlib import asynccontextmanager

from bugscanx.config import get_config
from bugscanx.utils.async_http import (
    AsyncHTTPClient,
    ConnectionPool,
    RateLimiter,
    RetryPolicy,
    ScannerHTTPClient,
    get_http_client,
)
from bugscanx.utils.http import EXCLUDE_LOCATIONS


@dataclass
class ScanResult:
    """Represents a single scan result."""
    target: str
    port: int
    method: str = ""
    status_code: int = 0
    server: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    timestamp: float = field(default_factory=time.time)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "port": self.port,
            "method": self.method,
            "status_code": self.status_code,
            "server": self.server,
            "headers": self.headers,
            "body_length": len(self.body),
            "timestamp": self.timestamp,
            "metadata": self.metadata,
        }


@dataclass
class ScanStats:
    """Scan statistics."""
    total: int = 0
    scanned: int = 0
    success: int = 0
    errors: int = 0
    start_time: float = field(default_factory=time.time)
    end_time: Optional[float] = None

    @property
    def progress(self) -> float:
        if self.total == 0:
            return 0.0
        return (self.scanned / self.total) * 100

    @property
    def elapsed(self) -> float:
        end = self.end_time or time.time()
        return end - self.start_time

    @property
    def rate(self) -> float:
        elapsed = self.elapsed
        return self.scanned / elapsed if elapsed > 0 else 0


class AsyncBaseScanner(ABC):
    """Base class for async scanners."""

    def __init__(
        self,
        concurrency: int = 100,
        timeout: float = 10.0,
        output_file: Optional[str] = None,
        rate_limiter: Optional[RateLimiter] = None,
        retry_policy: Optional[RetryPolicy] = None,
        connection_pool: Optional[ConnectionPool] = None,
    ):
        self.concurrency = concurrency
        self.timeout = timeout
        self.output_file = output_file
        self.rate_limiter = rate_limiter
        self.retry_policy = retry_policy
        self.connection_pool = connection_pool

        self._semaphore: Optional[asyncio.Semaphore] = None
        self._http_client: Optional[ScannerHTTPClient] = None
        self._stats = ScanStats()
        self._results: List[ScanResult] = []
        self._results_lock = asyncio.Lock()
        self._file_lock = asyncio.Lock()
        self._running = False
        self._cancelled = False
        self._callbacks: List[Callable[[ScanResult], None]] = []

        # Scanner-specific attributes
        self.is_cidr_input = False
        self.cidr_ranges: List[str] = []
        self.input_file: Optional[str] = None
        self.port_list: List[int] = []
        self.method_list: List[str] = []

    async def __aenter__(self):
        await self.initialize()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.cleanup()

    async def initialize(self):
        """Initialize scanner resources."""
        self._semaphore = asyncio.Semaphore(self.concurrency)
        self._http_client = await get_http_client()
        self._running = True
        self._cancelled = False
        self._stats = ScanStats()

    async def cleanup(self):
        """Cleanup scanner resources."""
        self._running = False
        if self._http_client:
            # Don't close global client, just release our reference
            self._http_client = None

    def add_result_callback(self, callback: Callable[[ScanResult], None]):
        """Add callback for real-time result processing."""
        self._callbacks.append(callback)

    def remove_result_callback(self, callback: Callable[[ScanResult], None]):
        """Remove result callback."""
        if callback in self._callbacks:
            self._callbacks.remove(callback)

    async def _notify_callbacks(self, result: ScanResult):
        """Notify all callbacks of a new result."""
        for callback in self._callbacks:
            try:
                if asyncio.iscoroutinefunction(callback):
                    await callback(result)
                else:
                    callback(result)
            except Exception as e:
                # Don't let callback errors stop the scan
                pass

    async def _write_result(self, result: ScanResult):
        """Write result to output file."""
        if not self.output_file:
            return

        async with self._file_lock:
            try:
                async with aiofiles.open(self.output_file, "a", encoding="utf-8") as f:
                    line = self._format_result(result)
                    await f.write(line + "\n")
            except Exception as e:
                pass  # Silently ignore write errors

    def _format_result(self, result: ScanResult) -> str:
        """Format result for output file."""
        parts = [
            f"{result.method:<6}" if result.method else "      ",
            f"{result.status_code:<4}" if result.status_code else "    ",
            f"{result.server:<15}" if result.server else "               ",
            f"{result.port:<4}",
            result.target,
        ]
        return "  ".join(str(p) for p in parts)

    async def _write_metadata(self):
        """Write scan metadata to output file."""
        if not self.output_file:
            return

        async with self._file_lock:
            try:
                async with aiofiles.open(self.output_file, "a", encoding="utf-8") as f:
                    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    await f.write(f"\nScan Time: {timestamp}\n")
                    if self.input_file:
                        await f.write(f"File Scanned: {self.input_file}\n\n")
                    elif self.cidr_ranges:
                        await f.write(f"CIDR Ranges: {', '.join(self.cidr_ranges)}\n\n")
            except Exception:
                pass

    def set_total(self, total: int):
        """Set total number of tasks."""
        self._stats.total = total

    def generate_cidr_hosts(self, cidr_ranges: List[str]) -> AsyncGenerator[str, None]:
        """Generate hosts from CIDR ranges."""
        for cidr in cidr_ranges:
            try:
                network = ipaddress.ip_network(cidr.strip(), strict=False)
                for ip in network.hosts():
                    yield str(ip)
            except ValueError:
                continue

    def get_total_cidr_hosts(self, cidr_ranges: List[str]) -> int:
        """Get total number of hosts in CIDR ranges."""
        total = 0
        for cidr in cidr_ranges:
            try:
                network = ipaddress.ip_network(cidr.strip(), strict=False)
                total += max(0, network.num_addresses - 2)
            except ValueError:
                continue
        return total

    def set_cidr_total(self, cidr_ranges: List[str]):
        """Set total based on CIDR ranges."""
        if self.is_cidr_input and cidr_ranges:
            total_hosts = self.get_total_cidr_hosts(cidr_ranges)
            port_multiplier = len(self.port_list) if self.port_list else 1
            method_multiplier = len(self.method_list) if self.method_list else 1
            self.set_total(total_hosts * port_multiplier * method_multiplier)

    async def read_hosts_from_file(self, filepath: str) -> AsyncGenerator[str, None]:
        """Read hosts from file asynchronously."""
        try:
            async with aiofiles.open(filepath, "r", encoding="utf-8") as f:
                async for line in f:
                    host = line.strip()
                    if host and not host.startswith(("#", "*")):
                        yield host
        except (FileNotFoundError, IOError, UnicodeDecodeError):
            return

    def set_host_total(self, host_filepath: str):
        """Set total based on host file."""
        if host_filepath:
            # Quick line count
            import subprocess
            try:
                result = subprocess.run(
                    ["wc", "-l", host_filepath],
                    capture_output=True,
                    text=True,
                )
                total_hosts = int(result.stdout.split()[0])
                port_multiplier = len(self.port_list) if self.port_list else 1
                method_multiplier = len(self.method_list) if self.method_list else 1
                self.set_total(total_hosts * port_multiplier * method_multiplier)
            except Exception:
                pass

    def convert_host_port(self, host: str, port: int) -> str:
        """Convert host:port to string."""
        return f"{host}:{port}" if port not in (80, 443) else host

    def get_url(self, host: str, port: int) -> str:
        """Get URL for host:port."""
        protocol = "https" if port == 443 else "http"
        host_port = self.convert_host_port(host, port)
        return f"{protocol}://{host_port}"

    @abstractmethod
    async def generate_tasks(self) -> AsyncGenerator[Dict[str, Any], None]:
        """Generate scan tasks."""
        pass

    @abstractmethod
    async def process_task(self, task: Dict[str, Any]) -> Optional[ScanResult]:
        """Process a single scan task."""
        pass

    @abstractmethod
    async def on_start(self):
        """Called when scan starts."""
        pass

    @abstractmethod
    async def on_complete(self):
        """Called when scan completes."""
        pass

    async def _worker(self, task_queue: asyncio.Queue):
        """Worker coroutine for processing tasks."""
        while self._running and not self._cancelled:
            try:
                task = await asyncio.wait_for(task_queue.get(), timeout=1.0)
            except asyncio.TimeoutError:
                continue

            if task is None:  # Sentinel
                task_queue.task_done()
                break

            async with self._semaphore:
                try:
                    result = await self.process_task(task)

                    async with self._results_lock:
                        self._stats.scanned += 1
                        if result:
                            self._stats.success += 1
                            self._results.append(result)
                            await self._write_result(result)
                            await self._notify_callbacks(result)
                except Exception as e:
                    self._stats.errors += 1
                finally:
                    task_queue.task_done()

    async def start(self) -> List[ScanResult]:
        """Start the scan."""
        await self.on_start()
        await self._write_metadata()

        # Create task queue
        task_queue = asyncio.Queue(maxsize=10000)

        # Start workers
        workers = [
            asyncio.create_task(self._worker(task_queue))
            for _ in range(self.concurrency)
        ]

        # Feed tasks
        task_count = 0
        try:
            async for task in self.generate_tasks():
                if self._cancelled:
                    break
                await task_queue.put(task)
                task_count += 1

            # Wait for all tasks to complete
            await task_queue.join()

        except asyncio.CancelledError:
            self._cancelled = True
            raise
        finally:
            # Stop workers
            for _ in range(self.concurrency):
                await task_queue.put(None)
            await asyncio.gather(*workers, return_exceptions=True)

        self._stats.end_time = time.time()
        await self.on_complete()

        return self._results

    def cancel(self):
        """Cancel the scan."""
        self._cancelled = True

    def get_results(self) -> List[ScanResult]:
        """Get scan results."""
        return self._results

    def get_stats(self) -> ScanStats:
        """Get scan statistics."""
        return self._stats

    def get_progress(self) -> Dict[str, Any]:
        """Get current progress info."""
        return {
            "total": self._stats.total,
            "scanned": self._stats.scanned,
            "success": self._stats.success,
            "errors": self._stats.errors,
            "progress": self._stats.progress,
            "elapsed": self._stats.elapsed,
            "rate": self._stats.rate,
        }


class DirectScannerBase(AsyncBaseScanner):
    """Base class for direct HTTP scanning."""

    def __init__(
        self,
        method_list: Optional[List[str]] = None,
        port_list: Optional[List[int]] = None,
        no302: bool = False,
        **kwargs,
    ):
        super().__init__(**kwargs)
        self.method_list = method_list or ["GET"]
        self.port_list = port_list or [80, 443]
        self.no302 = no302

    async def process_task(self, task: Dict[str, Any]) -> Optional[ScanResult]:
        """Process a direct scan task."""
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

        url = self.get_url(host, port)

        try:
            async with self._http_client.scan_request(
                method, host, port, verify_ssl=get_config().scanner.verify_ssl
            ) as (response, body):
                if response is None:
                    return None

                status_code = response.status

                # Handle 302 exclusion
                if self.no302 and status_code == 302:
                    return None

                # Check excluded locations
                if not self.no302:
                    location = response.headers.get("location", "")
                    if location and location in EXCLUDE_LOCATIONS:
                        return None

                server = response.headers.get("server", "")
                headers = dict(response.headers)

                result = ScanResult(
                    target=host,
                    port=port,
                    method=method,
                    status_code=status_code,
                    server=server,
                    headers=headers,
                    body=body,
                    metadata={"ip": ip},
                )

                return result

        except Exception:
            return None


class SSLScannerBase(AsyncBaseScanner):
    """Base class for SSL/TLS scanning."""

    def __init__(self, tls_version: int = ssl.PROTOCOL_TLS, **kwargs):
        super().__init__(**kwargs)
        self.tls_version = tls_version

    async def resolve_ip(self, host: str) -> str:
        """Resolve host to IP."""
        try:
            return await asyncio.get_event_loop().run_in_executor(
                None, socket.gethostbyname, host
            )
        except Exception:
            return "Unknown"

    async def process_task(self, task: Dict[str, Any]) -> Optional[ScanResult]:
        """Process SSL scan task."""
        sni = task["host"]

        if not sni:
            return None

        try:
            # Create SSL connection
            loop = asyncio.get_event_loop()
            result = await loop.run_in_executor(
                None, self._ssl_connect, sni
            )

            if result:
                tls_version, cipher, cert = result
                ip = await self.resolve_ip(sni)

                return ScanResult(
                    target=sni,
                    port=443,
                    method="SSL",
                    status_code=0,
                    server=tls_version,
                    metadata={
                        "ip": ip,
                        "tls_version": tls_version,
                        "cipher": cipher,
                        "cert": cert,
                    },
                )
        except Exception:
            pass

        return None

    def _ssl_connect(self, sni: str) -> Optional[tuple]:
        """Perform SSL connection (blocking)."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(5)
                sock.connect((sni, 443))
                context = ssl.SSLContext(self.tls_version)
                with context.wrap_socket(
                    sock,
                    server_hostname=sni,
                    do_handshake_on_connect=True,
                ) as ssl_sock:
                    cert = ssl_sock.getpeercert()
                    return (
                        ssl_sock.version(),
                        ssl_sock.cipher(),
                        cert,
                    )
        except Exception:
            return None


class PingScannerBase(AsyncBaseScanner):
    """Base class for ping/port connectivity scanning."""

    def __init__(self, port_list: Optional[List[int]] = None, **kwargs):
        super().__init__(**kwargs)
        self.port_list = port_list or [80, 443]

    async def resolve_ip(self, host: str) -> str:
        """Resolve host to IP."""
        try:
            return await asyncio.get_event_loop().run_in_executor(
                None, socket.gethostbyname, host
            )
        except Exception:
            return "Unknown"

    async def process_task(self, task: Dict[str, Any]) -> Optional[ScanResult]:
        """Process ping scan task."""
        host = task["host"]
        port = task["port"]

        if not host:
            return None

        try:
            # Try connection
            loop = asyncio.get_event_loop()
            result = await loop.run_in_executor(
                None, self._tcp_connect, host, port
            )

            if result == 0:
                ip = await self.resolve_ip(host)
                return ScanResult(
                    target=host,
                    port=port,
                    method="TCP",
                    status_code=0,
                    server="open",
                    metadata={"ip": ip},
                )
        except Exception:
            pass

        return None

    def _tcp_connect(self, host: str, port: int) -> int:
        """Attempt TCP connection (blocking)."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(3)
                return sock.connect_ex((host, int(port)))
        except Exception:
            return -1


# Need to import aiofiles
try:
    import aiofiles
except ImportError:
    # Fallback for synchronous file operations
    import aiofiles as aiofiles_stub

    class _AIOFilesStub:
        @staticmethod
        async def open(path, mode="r", **kwargs):
            return _AsyncFileWrapper(open(path, mode, **kwargs))

    class _AsyncFileWrapper:
        def __init__(self, file):
            self._file = file

        async def write(self, data):
            return self._file.write(data)

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc_val, exc_tb):
            self._file.close()

        async def __aiter__(self):
            return self

        async def __anext__(self):
            line = self._file.readline()
            if not line:
                raise StopAsyncIteration
            return line

    aiofiles = _AIOFilesStub()
