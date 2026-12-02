"""
Async HTTP utilities with connection pooling, rate limiting, and retry logic.
"""

import asyncio
import random
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Callable
from urllib.parse import urlparse

import aiohttp
from aiohttp import ClientSession, ClientTimeout, TCPConnector
from asyncio_throttle import Throttler
from tenacity import (
    retry,
    stop_after_attempt,
    wait_exponential_jitter,
    retry_if_exception_type,
    before_sleep_log,
    after_log,
)
import logging

from bugscanx.config import get_config
from bugscanx.utils.http import HEADERS, USER_AGENTS, EXTRA_HEADERS


logger = logging.getLogger(__name__)


@dataclass
class RateLimiter:
    """Token bucket rate limiter with per-domain/IP support."""

    requests_per_second: float = 10.0
    burst_limit: int = 20
    per_domain: bool = True
    per_ip: bool = True

    _throttlers: Dict[str, Throttler] = field(default_factory=dict, init=False)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock, init=False)

    def _get_key(self, url: str) -> str:
        """Generate rate limit key from URL."""
        parsed = urlparse(url)
        parts = []

        if self.per_domain:
            parts.append(f"domain:{parsed.netloc}")
        if self.per_ip:
            # We'll resolve IP later if needed
            parts.append(f"host:{parsed.hostname}")

        return "|".join(parts) if parts else "global"

    async def acquire(self, url: str):
        """Acquire permission to make a request."""
        key = self._get_key(url)

        async with self._lock:
            if key not in self._throttlers:
                self._throttlers[key] = Throttler(
                    rate_limit=self.requests_per_second,
                    burst_limit=self.burst_limit,
                )
            throttler = self._throttlers[key]

        await throttler.acquire()

    def update_rate(self, requests_per_second: float, burst_limit: Optional[int] = None):
        """Update rate limit parameters."""
        self.requests_per_second = requests_per_second
        if burst_limit is not None:
            self.burst_limit = burst_limit

        # Update all existing throttlers
        for throttler in self._throttlers.values():
            throttler.rate_limit = requests_per_second
            if burst_limit is not None:
                throttler.burst_limit = burst_limit


@dataclass
class RetryPolicy:
    """Retry policy configuration."""

    max_attempts: int = 3
    base_delay: float = 1.0
    max_delay: float = 30.0
    jitter: bool = True
    retry_on_status: Set[int] = field(default_factory=lambda: {429, 500, 502, 503, 504})
    retry_on_exceptions: tuple = (
        aiohttp.ClientError,
        asyncio.TimeoutError,
        ConnectionError,
    )

    def get_retry_decorator(self):
        """Get tenacity retry decorator."""
        wait = wait_exponential_jitter(
            initial=self.base_delay,
            max=self.max_delay,
            jitter=self.jitter,
        )

        def retry_condition(exc):
            if isinstance(exc, aiohttp.ClientResponseError):
                return exc.status in self.retry_on_status
            return isinstance(exc, self.retry_on_exceptions)

        return retry(
            stop=stop_after_attempt(self.max_attempts),
            wait=wait,
            retry=retry_condition,
            before_sleep=before_sleep_log(logger, logging.DEBUG),
            after=after_log(logger, logging.DEBUG),
            reraise=True,
        )


class ConnectionPool:
    """Manages aiohttp connection pools with lifecycle management."""

    def __init__(
        self,
        max_connections: int = 500,
        max_keepalive: int = 100,
        keepalive_timeout: float = 30.0,
        ttl_dns_cache: int = 300,
        limit_per_host: int = 30,
        enable_cleanup_closed: bool = True,
    ):
        self.max_connections = max_connections
        self.max_keepalive = max_keepalive
        self.keepalive_timeout = keepalive_timeout
        self.ttl_dns_cache = ttl_dns_cache
        self.limit_per_host = limit_per_host
        self.enable_cleanup_closed = enable_cleanup_closed

        self._connector: Optional[TCPConnector] = None
        self._session: Optional[ClientSession] = None
        self._lock = asyncio.Lock()

    async def get_connector(self) -> TCPConnector:
        """Get or create TCP connector."""
        async with self._lock:
            if self._connector is None or self._connector.closed:
                self._connector = TCPConnector(
                    limit=self.max_connections,
                    limit_per_host=self.limit_per_host,
                    keepalive_timeout=self.keepalive_timeout,
                    ttl_dns_cache=self.ttl_dns_cache,
                    enable_cleanup_closed=self.enable_cleanup_closed,
                    ssl=False,  # We'll handle SSL per request
                )
            return self._connector

    async def get_session(self) -> ClientSession:
        """Get or create client session."""
        async with self._lock:
            if self._session is None or self._session.closed:
                connector = await self.get_connector()
                timeout = ClientTimeout(total=30, connect=10)
                self._session = ClientSession(
                    connector=connector,
                    timeout=timeout,
                    headers=self._get_default_headers(),
                )
            return self._session

    def _get_default_headers(self) -> Dict[str, str]:
        """Get default headers with random user agent."""
        headers = HEADERS.copy()
        headers["User-Agent"] = random.choice(USER_AGENTS)
        return headers

    async def close(self):
        """Close all connections."""
        async with self._lock:
            if self._session and not self._session.closed:
                await self._session.close()
            if self._connector and not self._connector.closed:
                await self._connector.close()


class AsyncHTTPClient:
    """High-level async HTTP client with rate limiting, retries, and connection pooling."""

    def __init__(
        self,
        rate_limiter: Optional[RateLimiter] = None,
        retry_policy: Optional[RetryPolicy] = None,
        connection_pool: Optional[ConnectionPool] = None,
        default_headers: Optional[Dict[str, str]] = None,
        cookie_jar: Optional[aiohttp.CookieJar] = None,
    ):
        self.rate_limiter = rate_limiter or RateLimiter()
        self.retry_policy = retry_policy or RetryPolicy()
        self.connection_pool = connection_pool or ConnectionPool()
        self.default_headers = default_headers or {}
        self.cookie_jar = cookie_jar
        self._session: Optional[ClientSession] = None

    async def _get_session(self) -> ClientSession:
        """Get HTTP session."""
        if self._session is None or self._session.closed:
            connector = await self.connection_pool.get_connector()
            timeout = ClientTimeout(total=get_config().scanner.default_timeout)
            self._session = ClientSession(
                connector=connector,
                timeout=timeout,
                cookie_jar=self.cookie_jar,
                headers={**HEADERS, **self.default_headers},
            )
        return self._session

    def _prepare_headers(self, headers: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        """Prepare request headers with randomization."""
        h = {**HEADERS, **self.default_headers}
        if headers:
            h.update(headers)

        # Rotate user agent if enabled
        if get_config().scanner.user_agent_rotation:
            h["User-Agent"] = random.choice(USER_AGENTS)

        # Add extra headers for evasion
        if random.random() < 0.3:  # 30% chance
            for k, v in EXTRA_HEADERS.items():
                if random.random() < 0.5:
                    h[k] = v

        return h

    @asynccontextmanager
    async def request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        **kwargs,
    ):
        """Make an HTTP request with rate limiting and retries."""
        # Apply rate limiting
        await self.rate_limiter.acquire(url)

        # Prepare headers
        request_headers = self._prepare_headers(headers)

        # Get session
        session = await self._get_session()

        # Apply retry policy
        retry_decorator = self.retry_policy.get_retry_decorator()

        @retry_decorator
        async def _do_request():
            async with session.request(
                method.upper(),
                url,
                headers=request_headers,
                ssl=get_config().scanner.verify_ssl,
                allow_redirects=get_config().scanner.follow_redirects,
                **kwargs,
            ) as response:
                # Read response body to release connection
                body = await response.read()
                return response, body

        try:
            response, body = await _do_request()
            yield response, body
        except Exception as e:
            logger.debug(f"Request failed after retries: {url} - {e}")
            raise

    async def get(self, url: str, **kwargs):
        """GET request."""
        async with self.request("GET", url, **kwargs) as (response, body):
            return response, body

    async def post(self, url: str, **kwargs):
        """POST request."""
        async with self.request("POST", url, **kwargs) as (response, body):
            return response, body

    async def head(self, url: str, **kwargs):
        """HEAD request."""
        async with self.request("HEAD", url, **kwargs) as (response, body):
            return response, body

    async def options(self, url: str, **kwargs):
        """OPTIONS request."""
        async with self.request("OPTIONS", url, **kwargs) as (response, body):
            return response, body

    async def close(self):
        """Close the client."""
        await self.connection_pool.close()
        if self._session and not self._session.closed:
            await self._session.close()


class ScannerHTTPClient(AsyncHTTPClient):
    """Specialized HTTP client for scanners with additional features."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._request_count = 0
        self._error_count = 0

    async def scan_request(
        self,
        method: str,
        host: str,
        port: int,
        path: str = "/",
        headers: Optional[Dict[str, str]] = None,
        **kwargs,
    ):
        """Make a scanning request with proper URL construction."""
        protocol = "https" if port == 443 else "http"
        url = f"{protocol}://{host}:{port}{path}" if port not in (80, 443) else f"{protocol}://{host}{path}"

        self._request_count += 1

        try:
            async with self.request(method, url, headers=headers, **kwargs) as (response, body):
                return response, body
        except Exception as e:
            self._error_count += 1
            raise

    def get_stats(self) -> Dict[str, int]:
        """Get client statistics."""
        return {
            "requests": self._request_count,
            "errors": self._error_count,
            "success_rate": (
                (self._request_count - self._error_count) / self._request_count * 100
                if self._request_count > 0 else 0
            ),
        }


# Global client instance
_global_client: Optional[AsyncHTTPClient] = None


async def get_http_client() -> AsyncHTTPClient:
    """Get global HTTP client instance."""
    global _global_client
    if _global_client is None:
        config = get_config()
        _global_client = AsyncHTTPClient(
            rate_limiter=RateLimiter(
                requests_per_second=config.rate_limit.requests_per_second,
                burst_limit=config.rate_limit.burst_limit,
                per_domain=config.rate_limit.per_domain,
                per_ip=config.rate_limit.per_ip,
            ) if config.rate_limit.enabled else None,
            retry_policy=RetryPolicy(
                max_attempts=config.scanner.retry_attempts,
                base_delay=config.scanner.retry_backoff_factor,
                max_delay=config.scanner.retry_backoff_max,
            ),
            connection_pool=ConnectionPool(
                max_connections=config.scanner.max_concurrent_connections,
            ),
        )
    return _global_client


async def close_http_client():
    """Close global HTTP client."""
    global _global_client
    if _global_client:
        await _global_client.close()
        _global_client = None
