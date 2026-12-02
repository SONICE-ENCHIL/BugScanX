"""
Certificate Transparency log monitoring for subdomain discovery.
"""

import asyncio
import json
import ssl
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Set
from urllib.parse import quote

import aiohttp

from bugscanx.utils.async_http import AsyncHTTPClient, get_http_client


@dataclass
class CTLogEntry:
    """Certificate Transparency log entry."""
    issuer_ca_id: int
    issuer_name: str
    common_name: str
    not_before: datetime
    not_after: datetime
    serial_number: str
    dns_names: List[str] = field(default_factory=list)
    entry_timestamp: datetime = field(default_factory=datetime.now)
    log_id: str = ""
    log_name: str = ""


@dataclass
class CTMonitorResult:
    """Result of CT log monitoring."""
    domain: str
    subdomains: Set[str] = field(default_factory=set)
    certificates: List[CTLogEntry] = field(default_factory=list)
    logs_queried: int = 0
    total_entries: int = 0
    new_subdomains: Set[str] = field(default_factory=set)
    scan_time: datetime = field(default_factory=datetime.now)


# Known CT logs (major ones)
CT_LOGS = [
    {
        "id": "google_argon2024",
        "name": "Google Argon 2024",
        "url": "https://ct.googleapis.com/logs/argon2024",
    },
    {
        "id": "google_xenon2024",
        "name": "Google Xenon 2024",
        "url": "https://ct.googleapis.com/logs/xenon2024",
    },
    {
        "id": "google_sky2024",
        "name": "Google Sky 2024",
        "url": "https://ct.googleapis.com/logs/sky2024",
    },
    {
        "id": "cloudflare_nimbus2024",
        "name": "Cloudflare Nimbus 2024",
        "url": "https://ct.cloudflare.com/logs/nimbus2024",
    },
    {
        "id": "sectigo_sabre",
        "name": "Sectigo Sabre",
        "url": "https://ct.sectigo.com/logs/sabre",
    },
    {
        "id": "digicert_log",
        "name": "DigiCert Log",
        "url": "https://ct.digicert.com/logs/ct1",
    },
    {
        "id": "letsencrypt_oak2024",
        "name": "Let's Encrypt Oak 2024",
        "url": "https://ct.letsencrypt.org/logs/oak2024",
    },
]


class CTLogClient:
    """Client for querying Certificate Transparency logs."""

    def __init__(self, client: Optional[AsyncHTTPClient] = None):
        self.client = client

    async def _get_client(self) -> AsyncHTTPClient:
        if self.client is None:
            self.client = await get_http_client()
        return self.client

    async def query_log(self, log_url: str, domain: str) -> List[CTLogEntry]:
        """Query a single CT log for a domain."""
        entries = []

        try:
            # Use crt.sh as a proxy to CT logs (easier than direct CT API)
            # crt.sh aggregates from multiple CT logs
            url = f"https://crt.sh/?q=%25.{quote(domain)}&output=json"
            client = await self._get_client()
            async with client.get(url) as (response, body):
                if response and response.status == 200:
                    try:
                        data = json.loads(body)
                        for entry in data:
                            dns_names = entry.get("name_value", "").split("\n")
                            # Filter for target domain
                            filtered_names = [
                                n.strip().lower()
                                for n in dns_names
                                if n.strip().endswith(f".{domain}") or n.strip() == domain
                            ]
                            if filtered_names:
                                ct_entry = CTLogEntry(
                                    issuer_ca_id=entry.get("issuer_ca_id", 0),
                                    issuer_name=entry.get("issuer_name", ""),
                                    common_name=entry.get("common_name", ""),
                                    not_before=datetime.fromisoformat(
                                        entry.get("not_before", "").replace("Z", "+00:00")
                                    ) if entry.get("not_before") else datetime.now(),
                                    not_after=datetime.fromisoformat(
                                        entry.get("not_after", "").replace("Z", "+00:00")
                                    ) if entry.get("not_after") else datetime.now(),
                                    serial_number=entry.get("serial_number", ""),
                                    dns_names=filtered_names,
                                    entry_timestamp=datetime.fromisoformat(
                                        entry.get("entry_timestamp", "").replace("Z", "+00:00")
                                    ) if entry.get("entry_timestamp") else datetime.now(),
                                    log_id=entry.get("id", ""),
                                )
                                entries.append(ct_entry)
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass

        return entries

    async def query_all_logs(self, domain: str) -> List[CTLogEntry]:
        """Query all CT logs for a domain."""
        all_entries = []

        # Query crt.sh which aggregates multiple logs
        entries = await self.query_log("", domain)
        all_entries.extend(entries)

        # Deduplicate by serial number
        seen = set()
        unique_entries = []
        for entry in all_entries:
            if entry.serial_number not in seen:
                seen.add(entry.serial_number)
                unique_entries.append(entry)

        return unique_entries


class CTMonitor:
    """Certificate Transparency monitor for continuous subdomain discovery."""

    def __init__(
        self,
        domain: str,
        interval: int = 3600,  # 1 hour default
        client: Optional[AsyncHTTPClient] = None,
    ):
        self.domain = domain
        self.interval = interval
        self.client = client
        self.ct_client = CTLogClient(client)
        self.known_subdomains: Set[str] = set()
        self.known_certificates: Dict[str, CTLogEntry] = {}  # serial -> entry
        self._running = False
        self._task: Optional[asyncio.Task] = None
        self._callbacks: List[callable] = []

    def add_callback(self, callback: callable):
        """Add callback for new subdomain discoveries."""
        self._callbacks.append(callback)

    def remove_callback(self, callback: callable):
        """Remove callback."""
        if callback in self._callbacks:
            self._callbacks.remove(callback)

    async def _notify_callbacks(self, result: CTMonitorResult):
        """Notify callbacks of new discoveries."""
        for callback in self._callbacks:
            try:
                if asyncio.iscoroutinefunction(callback):
                    await callback(result)
                else:
                    callback(result)
            except Exception:
                pass

    async def scan_once(self) -> CTMonitorResult:
        """Perform a single CT scan."""
        entries = await self.ct_client.query_all_logs(self.domain)

        result = CTMonitorResult(
            domain=self.domain,
            certificates=entries,
            logs_queried=1,  # crt.sh aggregates
            total_entries=len(entries),
        )

        # Extract subdomains
        for entry in entries:
            for name in entry.dns_names:
                result.subdomains.add(name)

        # Find new subdomains
        new_subdomains = result.subdomains - self.known_subdomains
        result.new_subdomains = new_subdomains

        # Update known state
        self.known_subdomains.update(result.subdomains)
        for entry in entries:
            self.known_certificates[entry.serial_number] = entry

        # Notify callbacks if new subdomains found
        if new_subdomains:
            await self._notify_callbacks(result)

        return result

    async def start(self):
        """Start continuous monitoring."""
        if self._running:
            return

        self._running = True

        # Initial scan
        await self.scan_once()

        # Start periodic scanning
        self._task = asyncio.create_task(self._monitor_loop())

    async def _monitor_loop(self):
        """Periodic monitoring loop."""
        while self._running:
            try:
                await asyncio.sleep(self.interval)
                if self._running:
                    await self.scan_once()
            except asyncio.CancelledError:
                break
            except Exception:
                # Log error but continue monitoring
                await asyncio.sleep(60)  # Wait a bit before retry

    async def stop(self):
        """Stop monitoring."""
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    def get_known_subdomains(self) -> Set[str]:
        """Get all known subdomains."""
        return self.known_subdomains.copy()

    def get_certificates(self) -> List[CTLogEntry]:
        """Get all known certificates."""
        return list(self.known_certificates.values())


async def query_ct_logs(domain: str) -> CTMonitorResult:
    """Convenience function to query CT logs once."""
    client = await get_http_client()
    ct_client = CTLogClient(client)
    entries = await ct_client.query_all_logs(domain)

    result = CTMonitorResult(
        domain=domain,
        certificates=entries,
        logs_queried=1,
        total_entries=len(entries),
    )

    for entry in entries:
        for name in entry.dns_names:
            result.subdomains.add(name)

    return result


async def get_subdomains_from_ct(domain: str) -> Set[str]:
    """Get subdomains from CT logs (simple interface)."""
    result = await query_ct_logs(domain)
    return result.subdomains
