"""
Enhanced subdomain enumeration sources with API key support.
"""

import asyncio
import datetime
import json
import math
import os
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Set
from urllib.parse import quote

import aiohttp
from bs4 import BeautifulSoup

from bugscanx.config import get_config
from bugscanx.utils.async_http import AsyncHTTPClient, get_http_client


class SubdomainSource(ABC):
    """Base class for subdomain enumeration sources."""

    def __init__(self, name: str, rate_limit: float = 10.0):
        self.name = name
        self.rate_limit = rate_limit
        self._last_request = 0.0

    @abstractmethod
    async def fetch(self, domain: str, client: AsyncHTTPClient) -> Set[str]:
        """Fetch subdomains for a domain."""
        pass

    async def _rate_limit_wait(self):
        """Wait to respect rate limit."""
        now = asyncio.get_event_loop().time()
        elapsed = now - self._last_request
        min_interval = 1.0 / self.rate_limit
        if elapsed < min_interval:
            await asyncio.sleep(min_interval - elapsed)
        self._last_request = asyncio.get_event_loop().time()


class CrtshSource(SubdomainSource):
    """crt.sh certificate transparency source."""

    def __init__(self):
        super().__init__("Crt.sh", rate_limit=5.0)

    async def fetch(self, domain: str, client: AsyncHTTPClient) -> Set[str]:
        await self._rate_limit_wait()
        subdomains = set()

        try:
            url = f"https://crt.sh/?q=%25.{quote(domain)}&output=json"
            async with client.get(url) as (response, body):
                if response and response.status == 200:
                    try:
                        data = json.loads(body)
                        for entry in data:
                            names = entry.get("name_value", "").split("\n")
                            for name in names:
                                name = name.strip()
                                if name.endswith(f".{domain}") or name == domain:
                                    # Remove wildcard prefix
                                    if name.startswith("*."):
                                        name = name[2:]
                                    subdomains.add(name.lower())
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass

        return subdomains


class HackertargetSource(SubdomainSource):
    """Hackertarget API source."""

    def __init__(self):
        super().__init__("Hackertarget", rate_limit=2.0)

    async def fetch(self, domain: str, client: AsyncHTTPClient) -> Set[str]:
        await self._rate_limit_wait()
        subdomains = set()

        try:
            url = f"https://api.hackertarget.com/hostsearch/?q={quote(domain)}"
            async with client.get(url) as (response, body):
                if response and response.status == 200:
                    text = body.decode(errors="ignore")
                    if "error" not in text.lower():
                        for line in text.splitlines():
                            parts = line.split(",")
                            if parts:
                                subdomain = parts[0].strip()
                                if subdomain.endswith(f".{domain}") or subdomain == domain:
                                    subdomains.add(subdomain.lower())
        except Exception:
            pass

        return subdomains


class RapidDNSSource(SubdomainSource):
    """RapidDNS.io source."""

    def __init__(self):
        super().__init__("RapidDNS", rate_limit=5.0)

    async def fetch(self, domain: str, client: AsyncHTTPClient) -> Set[str]:
        await self._rate_limit_wait()
        subdomains = set()

        try:
            url = f"https://rapiddns.io/subdomain/{quote(domain)}?full=1"
            async with client.get(url) as (response, body):
                if response and response.status == 200:
                    soup = BeautifulSoup(body, "html.parser")
                    for td in soup.find_all("td"):
                        text = td.get_text(strip=True)
                        if text.endswith(f".{domain}") or text == domain:
                            subdomains.add(text.lower())
        except Exception:
            pass

        return subdomains


class AnubisDBSource(SubdomainSource):
    """AnubisDB source."""

    def __init__(self):
        super().__init__("AnubisDB", rate_limit=5.0)

    async def fetch(self, domain: str, client: AsyncHTTPClient) -> Set[str]:
        await self._rate_limit_wait()
        subdomains = set()

        try:
            url = f"https://jldc.me/anubis/subdomains/{quote(domain)}"
            async with client.get(url) as (response, body):
                if response and response.status == 200:
                    try:
                        data = json.loads(body)
                        for sub in data:
                            if sub.endswith(f".{domain}") or sub == domain:
                                subdomains.add(sub.lower())
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass

        return subdomains


class AlienVaultSource(SubdomainSource):
    """AlienVault OTX source."""

    def __init__(self):
        super().__init__("AlienVault", rate_limit=3.0)

    async def fetch(self, domain: str, client: AsyncHTTPClient) -> Set[str]:
        await self._rate_limit_wait()
        subdomains = set()

        try:
            url = f"https://otx.alienvault.com/api/v1/indicators/domain/{quote(domain)}/passive_dns"
            async with client.get(url) as (response, body):
                if response and response.status == 200:
                    try:
                        data = json.loads(body)
                        for entry in data.get("passive_dns", []):
                            hostname = entry.get("hostname", "")
                            if hostname and (hostname.endswith(f".{domain}") or hostname == domain):
                                subdomains.add(hostname.lower())
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass

        return subdomains


class CertSpotterSource(SubdomainSource):
    """CertSpotter source."""

    def __init__(self):
        super().__init__("CertSpotter", rate_limit=3.0)

    async def fetch(self, domain: str, client: AsyncHTTPClient) -> Set[str]:
        await self._rate_limit_wait()
        subdomains = set()

        try:
            url = f"https://api.certspotter.com/v1/issuances?domain={quote(domain)}&include_subdomains=true&expand=dns_names"
            async with client.get(url) as (response, body):
                if response and response.status == 200:
                    try:
                        data = json.loads(body)
                        for cert in data:
                            for name in cert.get("dns_names", []):
                                if name.endswith(f".{domain}") or name == domain:
                                    if name.startswith("*."):
                                        name = name[2:]
                                    subdomains.add(name.lower())
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass

        return subdomains


class C99Source(SubdomainSource):
    """C99 subdomain finder source."""

    def __init__(self):
        super().__init__("C99", rate_limit=1.0)

    async def fetch(self, domain: str, client: AsyncHTTPClient) -> Set[str]:
        await self._rate_limit_wait()
        subdomains = set()

        try:
            dates = [
                (datetime.datetime.now() - datetime.timedelta(days=i)).strftime("%Y-%m-%d")
                for i in range(7)
            ]

            for date in dates:
                url = f"https://subdomainfinder.c99.nl/scans/{date}/{quote(domain)}"
                async with client.get(url) as (response, body):
                    if response and response.status == 200:
                        soup = BeautifulSoup(body, "html.parser")
                        for link in soup.select("td a.link.sd"):
                            text = link.get_text(strip=True)
                            if text.endswith(f".{domain}") or text == domain:
                                subdomains.add(text.lower())
                        if subdomains:
                            break
        except Exception:
            pass

        return subdomains


class SecurityTrailsSource(SubdomainSource):
    """SecurityTrails API source (requires API key)."""

    def __init__(self, api_key: Optional[str] = None):
        super().__init__("SecurityTrails", rate_limit=10.0)
        self.api_key = api_key or get_config().sources.securitytrails_api_key

    async def fetch(self, domain: str, client: AsyncHTTPClient) -> Set[str]:
        await self._rate_limit_wait()
        subdomains = set()

        if not self.api_key:
            return subdomains

        try:
            url = f"https://api.securitytrails.com/v1/domain/{quote(domain)}/subdomains"
            headers = {"APIKEY": self.api_key}
            async with client.get(url, headers=headers) as (response, body):
                if response and response.status == 200:
                    try:
                        data = json.loads(body)
                        for sub in data.get("subdomains", []):
                            full_domain = f"{sub}.{domain}"
                            subdomains.add(full_domain.lower())
                        # Also include apex domain
                        subdomains.add(domain.lower())
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass

        return subdomains


class VirusTotalSource(SubdomainSource):
    """VirusTotal API source (requires API key)."""

    def __init__(self, api_key: Optional[str] = None):
        super().__init__("VirusTotal", rate_limit=4.0)  # 4 req/min for free tier
        self.api_key = api_key or get_config().sources.virustotal_api_key

    async def fetch(self, domain: str, client: AsyncHTTPClient) -> Set[str]:
        await self._rate_limit_wait()
        subdomains = set()

        if not self.api_key:
            return subdomains

        try:
            url = f"https://www.virustotal.com/api/v3/domains/{quote(domain)}/subdomains?limit=40"
            headers = {"x-apikey": self.api_key}
            async with client.get(url, headers=headers) as (response, body):
                if response and response.status == 200:
                    try:
                        data = json.loads(body)
                        for item in data.get("data", []):
                            subdomain = item.get("id", "")
                            if subdomain and (subdomain.endswith(f".{domain}") or subdomain == domain):
                                subdomains.add(subdomain.lower())
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass

        return subdomains


class ShodanSource(SubdomainSource):
    """Shodan API source (requires API key)."""

    def __init__(self, api_key: Optional[str] = None):
        super().__init__("Shodan", rate_limit=1.0)
        self.api_key = api_key or get_config().sources.shodan_api_key

    async def fetch(self, domain: str, client: AsyncHTTPClient) -> Set[str]:
        await self._rate_limit_wait()
        subdomains = set()

        if not self.api_key:
            return subdomains

        try:
            url = f"https://api.shodan.io/dns/domain/{quote(domain)}?key={self.api_key}"
            async with client.get(url) as (response, body):
                if response and response.status == 200:
                    try:
                        data = json.loads(body)
                        for sub in data.get("subdomains", []):
                            full_domain = f"{sub}.{domain}"
                            subdomains.add(full_domain.lower())
                        subdomains.add(domain.lower())
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass

        return subdomains


class CensysSource(SubdomainSource):
    """Censys API source (requires API ID and secret)."""

    def __init__(self, api_id: Optional[str] = None, api_secret: Optional[str] = None):
        super().__init__("Censys", rate_limit=2.0)
        self.api_id = api_id or get_config().sources.censys_api_id
        self.api_secret = api_secret or get_config().sources.censys_api_secret

    async def fetch(self, domain: str, client: AsyncHTTPClient) -> Set[str]:
        await self._rate_limit_wait()
        subdomains = set()

        if not self.api_id or not self.api_secret:
            return subdomains

        try:
            import base64
            credentials = base64.b64encode(f"{self.api_id}:{self.api_secret}".encode()).decode()
            headers = {"Authorization": f"Basic {credentials}"}

            # Censys search for certificates
            url = "https://search.censys.io/api/v2/hosts/search"
            params = {"q": f"names: {domain}", "per_page": 100}
            async with client.get(url, params=params, headers=headers) as (response, body):
                if response and response.status == 200:
                    try:
                        data = json.loads(body)
                        for hit in data.get("result", {}).get("hits", []):
                            for name in hit.get("names", []):
                                if name.endswith(f".{domain}") or name == domain:
                                    subdomains.add(name.lower())
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass

        return subdomains


class FOFASource(SubdomainSource):
    """FOFA API source (requires email and key)."""

    def __init__(self, email: Optional[str] = None, key: Optional[str] = None):
        super().__init__("FOFA", rate_limit=1.0)
        self.email = email or get_config().sources.fofa_email
        self.key = key or get_config().sources.fofa_key

    async def fetch(self, domain: str, client: AsyncHTTPClient) -> Set[str]:
        await self._rate_limit_wait()
        subdomains = set()

        if not self.email or not self.key:
            return subdomains

        try:
            import base64
            qbase64 = base64.b64encode(f'domain="{domain}"'.encode()).decode()
            url = f"https://fofa.info/api/v1/search/all?email={self.email}&key={self.key}&qbase64={qbase64}&size=1000"
            async with client.get(url) as (response, body):
                if response and response.status == 200:
                    try:
                        data = json.loads(body)
                        for item in data.get("results", []):
                            if item and len(item) > 0:
                                host = item[0]
                                if host.endswith(f".{domain}") or host == domain:
                                    subdomains.add(host.lower())
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass

        return subdomains


class ZoomEyeSource(SubdomainSource):
    """ZoomEye API source (requires API key)."""

    def __init__(self, api_key: Optional[str] = None):
        super().__init__("ZoomEye", rate_limit=1.0)
        self.api_key = api_key or get_config().sources.zoomeye_api_key
        self._jwt_token = None

    async def _get_jwt(self, client: AsyncHTTPClient) -> Optional[str]:
        """Get JWT token from ZoomEye."""
        if self._jwt_token:
            return self._jwt_token

        if not self.api_key:
            return None

        try:
            url = "https://api.zoomeye.ai/user/login"
            data = {"api_key": self.api_key}
            async with client.post(url, json=data) as (response, body):
                if response and response.status == 200:
                    data = json.loads(body)
                    self._jwt_token = data.get("access_token")
                    return self._jwt_token
        except Exception:
            pass
        return None

    async def fetch(self, domain: str, client: AsyncHTTPClient) -> Set[str]:
        await self._rate_limit_wait()
        subdomains = set()

        jwt = await self._get_jwt(client)
        if not jwt:
            return subdomains

        try:
            url = "https://api.zoomeye.ai/v2/search"
            headers = {"Authorization": f"JWT {jwt}"}
            params = {"query": f"domain:{domain}", "page": 1, "size": 100}
            async with client.get(url, params=params, headers=headers) as (response, body):
                if response and response.status == 200:
                    try:
                        data = json.loads(body)
                        for item in data.get("matches", []):
                            for name in item.get("domains", []):
                                if name.endswith(f".{domain}") or name == domain:
                                    subdomains.add(name.lower())
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass

        return subdomains


class BinaryEdgeSource(SubdomainSource):
    """BinaryEdge API source (requires API key)."""

    def __init__(self, api_key: Optional[str] = None):
        super().__init__("BinaryEdge", rate_limit=2.0)
        self.api_key = api_key or get_config().sources.binaryedge_api_key

    async def fetch(self, domain: str, client: AsyncHTTPClient) -> Set[str]:
        await self._rate_limit_wait()
        subdomains = set()

        if not self.api_key:
            return subdomains

        try:
            url = f"https://api.binaryedge.io/v2/query/domains/subdomain/{quote(domain)}"
            headers = {"X-Key": self.api_key}
            async with client.get(url, headers=headers) as (response, body):
                if response and response.status == 200:
                    try:
                        data = json.loads(body)
                        for event in data.get("events", []):
                            subdomain = event.get("target", {}).get("domain", "")
                            if subdomain and (subdomain.endswith(f".{domain}") or subdomain == domain):
                                subdomains.add(subdomain.lower())
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass

        return subdomains


class DNSDumpsterSource(SubdomainSource):
    """DNSDumpster source (web scraping)."""

    def __init__(self):
        super().__init__("DNSDumpster", rate_limit=0.5)

    async def fetch(self, domain: str, client: AsyncHTTPClient) -> Set[str]:
        await self._rate_limit_wait()
        subdomains = set()

        try:
            # First get the page to get CSRF token
            url = "https://dnsdumpster.com/"
            async with client.get(url) as (response, body):
                if response and response.status == 200:
                    soup = BeautifulSoup(body, "html.parser")
                    csrf_token = soup.find("input", {"name": "csrfmiddlewaretoken"})
                    if csrf_token:
                        token = csrf_token.get("value")
                        cookies = response.headers.get("Set-Cookie", "")

                        # Submit the form
                        headers = {
                            "Referer": url,
                            "Cookie": cookies,
                        }
                        data = {
                            "csrfmiddlewaretoken": token,
                            "targetip": domain,
                        }
                        async with client.post(url, data=data, headers=headers) as (resp, body2):
                            if resp and resp.status == 200:
                                soup2 = BeautifulSoup(body2, "html.parser")
                                # Parse results
                                for table in soup2.find_all("table"):
                                    for row in table.find_all("tr"):
                                        cols = row.find_all("td")
                                        if len(cols) >= 2:
                                            host = cols[0].get_text(strip=True)
                                            if host.endswith(f".{domain}") or host == domain:
                                                subdomains.add(host.lower())
        except Exception:
            pass

        return subdomains


class SubdomainCenterSource(SubdomainSource):
    """SubdomainCenter source."""

    def __init__(self):
        super().__init__("SubdomainCenter", rate_limit=2.0)

    async def fetch(self, domain: str, client: AsyncHTTPClient) -> Set[str]:
        await self._rate_limit_wait()
        subdomains = set()

        try:
            url = f"https://api.subdomain.center/?domain={quote(domain)}"
            async with client.get(url) as (response, body):
                if response and response.status == 200:
                    try:
                        data = json.loads(body)
                        for sub in data:
                            if sub.endswith(f".{domain}") or sub == domain:
                                subdomains.add(sub.lower())
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass

        return subdomains


class AmassSource(SubdomainSource):
    """OWASP Amass integration (requires amass binary)."""

    def __init__(self, amass_path: str = "amass"):
        super().__init__("Amass", rate_limit=0.2)
        self.amass_path = amass_path

    async def fetch(self, domain: str, client: AsyncHTTPClient) -> Set[str]:
        await self._rate_limit_wait()
        subdomains = set()

        try:
            # Run amass as subprocess
            proc = await asyncio.create_subprocess_exec(
                self.amass_path, "enum", "-d", domain, "-json", "-silent",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=120)

            for line in stdout.decode().splitlines():
                try:
                    data = json.loads(line)
                    name = data.get("name", "")
                    if name.endswith(f".{domain}") or name == domain:
                        subdomains.add(name.lower())
                except json.JSONDecodeError:
                    pass
        except Exception:
            pass

        return subdomains


# Source registry
FREE_SOURCES = [
    CrtshSource,
    HackertargetSource,
    RapidDNSSource,
    AnubisDBSource,
    AlienVaultSource,
    CertSpotterSource,
    C99Source,
    DNSDumpsterSource,
    SubdomainCenterSource,
]

PAID_SOURCES = [
    SecurityTrailsSource,
    VirusTotalSource,
    ShodanSource,
    CensysSource,
    FOFASource,
    ZoomEyeSource,
    BinaryEdgeSource,
]

ALL_SOURCES = FREE_SOURCES + PAID_SOURCES


def get_sources(
    include_paid: bool = False,
    api_keys: Optional[Dict[str, str]] = None,
) -> List[SubdomainSource]:
    """Get instantiated subdomain sources."""
    sources = []

    # Free sources
    for source_class in FREE_SOURCES:
        sources.append(source_class())

    # Paid sources (only if API keys available)
    if include_paid:
        keys = api_keys or {}
        if keys.get("securitytrails") or get_config().sources.securitytrails_api_key:
            sources.append(SecurityTrailsSource(keys.get("securitytrails")))
        if keys.get("virustotal") or get_config().sources.virustotal_api_key:
            sources.append(VirusTotalSource(keys.get("virustotal")))
        if keys.get("shodan") or get_config().sources.shodan_api_key:
            sources.append(ShodanSource(keys.get("shodan")))
        if (keys.get("censys_id") and keys.get("censys_secret")) or \
           (get_config().sources.censys_api_id and get_config().sources.censys_api_secret):
            sources.append(CensysSource(keys.get("censys_id"), keys.get("censys_secret")))
        if keys.get("fofa_email") and keys.get("fofa_key"):
            sources.append(FOFASource(keys.get("fofa_email"), keys.get("fofa_key")))
        if keys.get("zoomeye") or get_config().sources.zoomeye_api_key:
            sources.append(ZoomEyeSource(keys.get("zoomeye")))
        if keys.get("binaryedge") or get_config().sources.binaryedge_api_key:
            sources.append(BinaryEdgeSource(keys.get("binaryedge")))

    return sources


async def enumerate_subdomains(
    domain: str,
    sources: Optional[List[SubdomainSource]] = None,
    client: Optional[AsyncHTTPClient] = None,
) -> Set[str]:
    """Enumerate subdomains for a domain using multiple sources."""
    if sources is None:
        sources = get_sources()

    if client is None:
        client = await get_http_client()

    all_subdomains = set()

    # Run sources concurrently
    async def fetch_from_source(source):
        try:
            return await source.fetch(domain, client)
        except Exception:
            return set()

    tasks = [fetch_from_source(source) for source in sources]
    results = await asyncio.gather(*tasks)

    for subdomains in results:
        all_subdomains.update(subdomains)

    return all_subdomains
