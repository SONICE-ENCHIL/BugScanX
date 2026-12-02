"""
Enhanced reverse IP lookup sources with API key support.
"""

import math
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Set
from urllib.parse import quote

import aiohttp
from bs4 import BeautifulSoup

from bugscanx.config import get_config
from bugscanx.utils.async_http import AsyncHTTPClient, get_http_client


class IPSource(ABC):
    """Base class for reverse IP lookup sources."""

    def __init__(self, name: str, rate_limit: float = 5.0):
        self.name = name
        self.rate_limit = rate_limit
        self._last_request = 0.0

    @abstractmethod
    async def fetch(self, ip: str, client: AsyncHTTPClient) -> Set[str]:
        """Fetch domains for an IP."""
        pass


class RapidDNSSource(IPSource):
    """RapidDNS.io reverse IP source."""

    def __init__(self):
        super().__init__("RapidDNS", rate_limit=5.0)

    async def fetch(self, ip: str, client: AsyncHTTPClient) -> Set[str]:
        domains = set()

        try:
            url = f"https://rapiddns.io/sameip/{quote(ip)}"
            async with client.get(url) as (response, body):
                if response and response.status == 200:
                    soup = BeautifulSoup(body, "html.parser")
                    domains.update(self._extract_domains_from_page(soup))

                    total_results = self._get_total_results(soup)
                    if total_results > 100:
                        total_pages = math.ceil(total_results / 100)
                        for page in range(2, total_pages + 1):
                            await self._rate_limit_wait()
                            page_url = f"https://rapiddns.io/sameip/{quote(ip)}?page={page}"
                            async with client.get(page_url) as (resp, page_body):
                                if resp and resp.status == 200:
                                    page_soup = BeautifulSoup(page_body, "html.parser")
                                    domains.update(self._extract_domains_from_page(page_soup))
        except Exception:
            pass

        return domains

    def _extract_domains_from_page(self, soup: BeautifulSoup) -> Set[str]:
        domains = set()
        for row in soup.find_all("tr"):
            tds = row.find_all("td")
            if tds:
                domain = tds[0].get_text(strip=True)
                if domain and "." in domain:
                    domains.add(domain.lower())
        return domains

    def _get_total_results(self, soup: BeautifulSoup) -> int:
        span = soup.find("span", style=lambda x: x and "color: #39cfca" in x)
        if span and span.text.strip().isdigit():
            return int(span.text.strip())
        return 0


class YouGetSignalSource(IPSource):
    """YouGetSignal reverse IP source."""

    def __init__(self):
        super().__init__("YouGetSignal", rate_limit=2.0)

    async def fetch(self, ip: str, client: AsyncHTTPClient) -> Set[str]:
        domains = set()

        try:
            data = {
                "remoteAddress": ip,
                "key": "",
                "_": "",
            }
            async with client.post(
                "https://domains.yougetsignal.com/domains.php",
                data=data,
            ) as (response, body):
                if response and response.status == 200:
                    try:
                        data = json.loads(body)
                        for domain_entry in data.get("domainArray", []):
                            if domain_entry and len(domain_entry) > 0:
                                domain = domain_entry[0]
                                if domain and "." in domain:
                                    domains.add(domain.lower())
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass

        return domains


class ViewDNSSource(IPSource):
    """ViewDNS.info reverse IP source."""

    def __init__(self):
        super().__init__("ViewDNS", rate_limit=1.0)

    async def fetch(self, ip: str, client: AsyncHTTPClient) -> Set[str]:
        domains = set()

        try:
            url = f"https://viewdns.info/reverseip/?host={quote(ip)}&t=1"
            async with client.get(url) as (response, body):
                if response and response.status == 200:
                    soup = BeautifulSoup(body, "html.parser")
                    # Find the table with domains
                    for table in soup.find_all("table", {"border": "1"}):
                        for row in table.find_all("tr"):
                            tds = row.find_all("td")
                            if len(tds) >= 1:
                                domain = tds[0].get_text(strip=True)
                                if domain and "." in domain and not domain.startswith("Domain"):
                                    domains.add(domain.lower())
        except Exception:
            pass

        return domains


class DNSlyticsSource(IPSource):
    """DNSlytics reverse IP source."""

    def __init__(self):
        super().__init__("DNSlytics", rate_limit=1.0)

    async def fetch(self, ip: str, client: AsyncHTTPClient) -> Set[str]:
        domains = set()

        try:
            url = f"https://dnslytics.com/ip/{quote(ip)}"
            async with client.get(url) as (response, body):
                if response and response.status == 200:
                    soup = BeautifulSoup(body, "html.parser")
                    # Look for domain listings
                    for link in soup.find_all("a", href=True):
                        href = link["href"]
                        if href.startswith("/domain/"):
                            domain = link.get_text(strip=True)
                            if domain and "." in domain:
                                domains.add(domain.lower())
        except Exception:
            pass

        return domains


class SecurityTrailsIPSource(IPSource):
    """SecurityTrails reverse IP source (requires API key)."""

    def __init__(self, api_key: Optional[str] = None):
        super().__init__("SecurityTrails", rate_limit=10.0)
        self.api_key = api_key or get_config().sources.securitytrails_api_key

    async def fetch(self, ip: str, client: AsyncHTTPClient) -> Set[str]:
        domains = set()

        if not self.api_key:
            return domains

        try:
            url = f"https://api.securitytrails.com/v1/ips/list"
            headers = {"APIKEY": self.api_key}
            params = {"ip": ip}
            async with client.get(url, params=params, headers=headers) as (response, body):
                if response and response.status == 200:
                    try:
                        data = json.loads(body)
                        for record in data.get("records", []):
                            hostname = record.get("hostname", "")
                            if hostname and "." in hostname:
                                domains.add(hostname.lower())
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass

        return domains


class VirusTotalIPSource(IPSource):
    """VirusTotal reverse IP source (requires API key)."""

    def __init__(self, api_key: Optional[str] = None):
        super().__init__("VirusTotal", rate_limit=4.0)
        self.api_key = api_key or get_config().sources.virustotal_api_key

    async def fetch(self, ip: str, client: AsyncHTTPClient) -> Set[str]:
        domains = set()

        if not self.api_key:
            return domains

        try:
            url = f"https://www.virustotal.com/api/v3/ip_addresses/{quote(ip)}/resolutions?limit=40"
            headers = {"x-apikey": self.api_key}
            async with client.get(url, headers=headers) as (response, body):
                if response and response.status == 200:
                    try:
                        data = json.loads(body)
                        for item in data.get("data", []):
                            hostname = item.get("attributes", {}).get("host_name", "")
                            if hostname and "." in hostname:
                                domains.add(hostname.lower())
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass

        return domains


class ShodanIPSource(IPSource):
    """Shodan reverse IP source (requires API key)."""

    def __init__(self, api_key: Optional[str] = None):
        super().__init__("Shodan", rate_limit=1.0)
        self.api_key = api_key or get_config().sources.shodan_api_key

    async def fetch(self, ip: str, client: AsyncHTTPClient) -> Set[str]:
        domains = set()

        if not self.api_key:
            return domains

        try:
            url = f"https://api.shodan.io/shodan/host/{quote(ip)}?key={self.api_key}"
            async with client.get(url) as (response, body):
                if response and response.status == 200:
                    try:
                        data = json.loads(body)
                        for hostname in data.get("hostnames", []):
                            if hostname and "." in hostname:
                                domains.add(hostname.lower())
                        for domain in data.get("domains", []):
                            if domain and "." in domain:
                                domains.add(domain.lower())
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass

        return domains


class CensysIPSource(IPSource):
    """Censys reverse IP source (requires API ID and secret)."""

    def __init__(self, api_id: Optional[str] = None, api_secret: Optional[str] = None):
        super().__init__("Censys", rate_limit=2.0)
        self.api_id = api_id or get_config().sources.censys_api_id
        self.api_secret = api_secret or get_config().sources.censys_api_secret

    async def fetch(self, ip: str, client: AsyncHTTPClient) -> Set[str]:
        domains = set()

        if not self.api_id or not self.api_secret:
            return domains

        try:
            import base64
            credentials = base64.b64encode(f"{self.api_id}:{self.api_secret}".encode()).decode()
            headers = {"Authorization": f"Basic {credentials}"}

            url = "https://search.censys.io/api/v2/hosts/search"
            params = {"q": f"ip:{ip}", "per_page": 100}
            async with client.get(url, params=params, headers=headers) as (response, body):
                if response and response.status == 200:
                    try:
                        data = json.loads(body)
                        for hit in data.get("result", {}).get("hits", []):
                            for name in hit.get("names", []):
                                if name and "." in name:
                                    domains.add(name.lower())
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass

        return domains


class FOFAIPSource(IPSource):
    """FOFA reverse IP source (requires email and key)."""

    def __init__(self, email: Optional[str] = None, key: Optional[str] = None):
        super().__init__("FOFA", rate_limit=1.0)
        self.email = email or get_config().sources.fofa_email
        self.key = key or get_config().sources.fofa_key

    async def fetch(self, ip: str, client: AsyncHTTPClient) -> Set[str]:
        domains = set()

        if not self.email or not self.key:
            return domains

        try:
            import base64
            qbase64 = base64.b64encode(f'ip="{ip}"'.encode()).decode()
            url = f"https://fofa.info/api/v1/search/all?email={self.email}&key={self.key}&qbase64={qbase64}&size=1000"
            async with client.get(url) as (response, body):
                if response and response.status == 200:
                    try:
                        data = json.loads(body)
                        for item in data.get("results", []):
                            if item and len(item) > 1:
                                domain = item[1]  # Usually domain is in second column
                                if domain and "." in domain:
                                    domains.add(domain.lower())
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass

        return domains


class ZoomEyeIPSource(IPSource):
    """ZoomEye reverse IP source (requires API key)."""

    def __init__(self, api_key: Optional[str] = None):
        super().__init__("ZoomEye", rate_limit=1.0)
        self.api_key = api_key or get_config().sources.zoomeye_api_key
        self._jwt_token = None

    async def _get_jwt(self, client: AsyncHTTPClient) -> Optional[str]:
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

    async def fetch(self, ip: str, client: AsyncHTTPClient) -> Set[str]:
        domains = set()

        jwt = await self._get_jwt(client)
        if not jwt:
            return domains

        try:
            url = "https://api.zoomeye.ai/v2/search"
            headers = {"Authorization": f"JWT {jwt}"}
            params = {"query": f"ip:{ip}", "page": 1, "size": 100}
            async with client.get(url, params=params, headers=headers) as (response, body):
                if response and response.status == 200:
                    try:
                        data = json.loads(body)
                        for item in data.get("matches", []):
                            for domain in item.get("domains", []):
                                if domain and "." in domain:
                                    domains.add(domain.lower())
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass

        return domains


class BinaryEdgeIPSource(IPSource):
    """BinaryEdge reverse IP source (requires API key)."""

    def __init__(self, api_key: Optional[str] = None):
        super().__init__("BinaryEdge", rate_limit=2.0)
        self.api_key = api_key or get_config().sources.binaryedge_api_key

    async def fetch(self, ip: str, client: AsyncHTTPClient) -> Set[str]:
        domains = set()

        if not self.api_key:
            return domains

        try:
            url = f"https://api.binaryedge.io/v2/query/ip/{quote(ip)}"
            headers = {"X-Key": self.api_key}
            async with client.get(url, headers=headers) as (response, body):
                if response and response.status == 200:
                    try:
                        data = json.loads(body)
                        for event in data.get("events", []):
                            target = event.get("target", {})
                            domain = target.get("domain", "")
                            if domain and "." in domain:
                                domains.add(domain.lower())
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass

        return domains


# Source registry
FREE_IP_SOURCES = [
    RapidDNSSource,
    YouGetSignalSource,
    ViewDNSSource,
    DNSlyticsSource,
]

PAID_IP_SOURCES = [
    SecurityTrailsIPSource,
    VirusTotalIPSource,
    ShodanIPSource,
    CensysIPSource,
    FOFAIPSource,
    ZoomEyeIPSource,
    BinaryEdgeIPSource,
]

ALL_IP_SOURCES = FREE_IP_SOURCES + PAID_IP_SOURCES


def get_ip_sources(
    include_paid: bool = False,
    api_keys: Optional[Dict[str, str]] = None,
) -> List[IPSource]:
    """Get instantiated IP lookup sources."""
    sources = []

    for source_class in FREE_IP_SOURCES:
        sources.append(source_class())

    if include_paid:
        keys = api_keys or {}
        if keys.get("securitytrails") or get_config().sources.securitytrails_api_key:
            sources.append(SecurityTrailsIPSource(keys.get("securitytrails")))
        if keys.get("virustotal") or get_config().sources.virustotal_api_key:
            sources.append(VirusTotalIPSource(keys.get("virustotal")))
        if keys.get("shodan") or get_config().sources.shodan_api_key:
            sources.append(ShodanIPSource(keys.get("shodan")))
        if (keys.get("censys_id") and keys.get("censys_secret")) or \
           (get_config().sources.censys_api_id and get_config().sources.censys_api_secret):
            sources.append(CensysIPSource(keys.get("censys_id"), keys.get("censys_secret")))
        if keys.get("fofa_email") and keys.get("fofa_key"):
            sources.append(FOFAIPSource(keys.get("fofa_email"), keys.get("fofa_key")))
        if keys.get("zoomeye") or get_config().sources.zoomeye_api_key:
            sources.append(ZoomEyeIPSource(keys.get("zoomeye")))
        if keys.get("binaryedge") or get_config().sources.binaryedge_api_key:
            sources.append(BinaryEdgeIPSource(keys.get("binaryedge")))

    return sources


async def reverse_ip_lookup(
    ip: str,
    sources: Optional[List[IPSource]] = None,
    client: Optional[AsyncHTTPClient] = None,
) -> Set[str]:
    """Perform reverse IP lookup using multiple sources."""
    if sources is None:
        sources = get_ip_sources()

    if client is None:
        client = await get_http_client()

    all_domains = set()

    async def fetch_from_source(source):
        try:
            return await source.fetch(ip, client)
        except Exception:
            return set()

    tasks = [fetch_from_source(source) for source in sources]
    results = await asyncio.gather(*tasks)

    for domains in results:
        all_domains.update(domains)

    return all_domains
