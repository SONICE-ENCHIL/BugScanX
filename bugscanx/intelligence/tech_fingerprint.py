"""
Technology fingerprinting module for identifying web technologies.
"""

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple, Pattern
from urllib.parse import urlparse

from bugscanx.utils.async_http import AsyncHTTPClient, get_http_client


@dataclass
class Technology:
    """Detected technology."""
    name: str
    category: str  # server, framework, cms, language, cdn, analytics, etc.
    version: Optional[str] = None
    confidence: float = 0.0
    evidence: List[str] = field(default_factory=list)
    website: Optional[str] = None
    cpe: Optional[str] = None


@dataclass
class FingerprintResult:
    """Result of technology fingerprinting."""
    technologies: List[Technology] = field(default_factory=list)
    waf: Optional[Technology] = None
    server: Optional[Technology] = None

    def get_by_category(self, category: str) -> List[Technology]:
        """Get technologies by category."""
        return [t for t in self.technologies if t.category == category]

    def to_dict(self) -> Dict:
        return {
            "technologies": [
                {
                    "name": t.name,
                    "category": t.category,
                    "version": t.version,
                    "confidence": t.confidence,
                    "evidence": t.evidence,
                    "website": t.website,
                    "cpe": t.cpe,
                }
                for t in self.technologies
            ],
            "waf": {
                "name": self.waf.name,
                "version": self.waf.version,
                "confidence": self.waf.confidence,
            } if self.waf else None,
            "server": {
                "name": self.server.name,
                "version": self.server.version,
                "confidence": self.server.confidence,
            } if self.server else None,
        }


# Technology signatures
TECHNOLOGY_SIGNATURES = [
    # Web Servers
    {
        "name": "nginx",
        "category": "server",
        "headers": {"server": r"nginx[/\s]([\d.]+)"},
        "website": "https://nginx.org",
    },
    {
        "name": "Apache",
        "category": "server",
        "headers": {"server": r"Apache[/\s]([\d.]+)"},
        "website": "https://httpd.apache.org",
    },
    {
        "name": "OpenResty",
        "category": "server",
        "headers": {"server": r"openresty[/\s]([\d.]+)"},
        "website": "https://openresty.org",
    },
    {
        "name": "LiteSpeed",
        "category": "server",
        "headers": {"server": r"LiteSpeed[/\s]([\d.]+)"},
        "website": "https://litespeedtech.com",
    },
    {
        "name": "Microsoft-IIS",
        "category": "server",
        "headers": {"server": r"Microsoft-IIS[/\s]([\d.]+)"},
        "website": "https://www.iis.net",
    },
    {
        "name": "Caddy",
        "category": "server",
        "headers": {"server": r"Caddy[/\s]([\d.]+)"},
        "website": "https://caddyserver.com",
    },
    {
        "name": "Node.js",
        "category": "server",
        "headers": {"x-powered-by": r"node\.js[/\s]([\d.]+)"},
        "website": "https://nodejs.org",
    },

    # CDN / Proxy
    {
        "name": "Cloudflare",
        "category": "cdn",
        "headers": {"cf-ray": r".+", "server": r"cloudflare"},
        "cookies": ["__cfduid", "__cf_bm", "cf_clearance", "cf_chl_"],
        "website": "https://cloudflare.com",
    },
    {
        "name": "Amazon CloudFront",
        "category": "cdn",
        "headers": {"via": r"cloudfront", "x-amz-cf-id": r".+"},
        "website": "https://aws.amazon.com/cloudfront/",
    },
    {
        "name": "Google Cloud CDN",
        "category": "cdn",
        "headers": {"via": r"google", "x-goog-cache-status": r".+"},
        "website": "https://cloud.google.com/cdn",
    },
    {
        "name": "Fastly",
        "category": "cdn",
        "headers": {"fastly-debug": r".+", "x-served-by": r".+", "via": r"fastly"},
        "website": "https://fastly.com",
    },
    {
        "name": "Akamai",
        "category": "cdn",
        "headers": {"x-akamai-transformed": r".+", "akamai-cache-status": r".+", "via": r"akamai"},
        "cookies": ["akamai_", "ak_bmsc", "bm_sz"],
        "website": "https://akamai.com",
    },
    {
        "name": "Varnish",
        "category": "cdn",
        "headers": {"x-varnish": r"\d+", "via": r"varnish"},
        "website": "https://varnish-cache.org",
    },

    # Frameworks
    {
        "name": "Express",
        "category": "framework",
        "headers": {"x-powered-by": r"express"},
        "body_patterns": [r"express", r"x-powered-by: express"],
        "website": "https://expressjs.com",
    },
    {
        "name": "Django",
        "category": "framework",
        "headers": {"server": r"django", "x-frame-options": r"DENY|SAMEORIGIN"},
        "cookies": ["csrftoken", "sessionid"],
        "body_patterns": [r"csrfmiddlewaretoken", r"django"],
        "website": "https://djangoproject.com",
    },
    {
        "name": "Flask",
        "category": "framework",
        "headers": {"server": r"flask", "x-powered-by": r"flask"},
        "cookies": ["session"],
        "body_patterns": [r"flask"],
        "website": "https://flask.palletsprojects.com",
    },
    {
        "name": "Ruby on Rails",
        "category": "framework",
        "headers": {"x-powered-by": r"rails", "server": r"rails"},
        "cookies": ["_session_id", "_rails_session"],
        "body_patterns": [r"rails", r"authenticity_token"],
        "website": "https://rubyonrails.org",
    },
    {
        "name": "Laravel",
        "category": "framework",
        "headers": {"x-powered-by": r"laravel"},
        "cookies": ["laravel_session", "XSRF-TOKEN"],
        "body_patterns": [r"laravel", r"_token"],
        "website": "https://laravel.com",
    },
    {
        "name": "Symfony",
        "category": "framework",
        "headers": {"x-powered-by": r"symfony"},
        "cookies": ["PHPSESSID", "REMEMBERME"],
        "body_patterns": [r"symfony", r"_csrf_token"],
        "website": "https://symfony.com",
    },
    {
        "name": "ASP.NET",
        "category": "framework",
        "headers": {"x-powered-by": r"asp\.net", "x-aspnet-version": r"[\d.]+"},
        "cookies": ["ASP.NET_SessionId", "__RequestVerificationToken"],
        "body_patterns": [r"__VIEWSTATE", r"__EVENTVALIDATION", r"asp\.net"],
        "website": "https://dotnet.microsoft.com/apps/aspnet",
    },
    {
        "name": "Spring Boot",
        "category": "framework",
        "headers": {"server": r"spring", "x-application-context": r".+"},
        "cookies": ["JSESSIONID", "SESSION"],
        "body_patterns": [r"spring", r"_csrf"],
        "website": "https://spring.io/projects/spring-boot",
    },
    {
        "name": "Next.js",
        "category": "framework",
        "headers": {"x-powered-by": r"next\.js"},
        "body_patterns": [r"_next/", r"__NEXT_DATA__"],
        "website": "https://nextjs.org",
    },
    {
        "name": "Nuxt.js",
        "category": "framework",
        "headers": {},
        "body_patterns": [r"_nuxt/", r"nuxt\.js"],
        "website": "https://nuxtjs.org",
    },
    {
        "name": "Gatsby",
        "category": "framework",
        "headers": {},
        "body_patterns": [r"gatsby", r"___gatsby"],
        "website": "https://gatsbyjs.com",
    },

    # CMS
    {
        "name": "WordPress",
        "category": "cms",
        "headers": {"x-powered-by": r"wordpress", "link": r'rel="https://api\.w\.org/"'},
        "cookies": ["wordpress_", "wp-settings-", "wp-postpass_"],
        "body_patterns": [r"wp-content", r"wp-includes", r"wordpress", r"/wp-json/"],
        "website": "https://wordpress.org",
    },
    {
        "name": "Drupal",
        "category": "cms",
        "headers": {"x-generator": r"drupal", "x-drupal-cache": r".+"},
        "cookies": ["SESS", "SSESS", "DRUPAL_UID"],
        "body_patterns": [r"drupal", r"sites/default/files", r"/core/"],
        "website": "https://drupal.org",
    },
    {
        "name": "Joomla",
        "category": "cms",
        "headers": {"x-content-encoded-by": r"joomla"},
        "cookies": ["joomla_", "jfcookie"],
        "body_patterns": [r"joomla", r"/media/jui/", r"/administrator/"],
        "website": "https://joomla.org",
    },
    {
        "name": "Magento",
        "category": "cms",
        "headers": {"x-magento": r".+"},
        "cookies": ["mage-", "mage-cache-", "frontend"],
        "body_patterns": [r"magento", r"skin/frontend", r"Mage\.Cookies"],
        "website": "https://magento.com",
    },
    {
        "name": "Shopify",
        "category": "cms",
        "headers": {"x-shopify-stage": r".+", "x-shopify-shop-domain": r".+"},
        "cookies": ["_shopify_", "cart_", "checkout_"],
        "body_patterns": [r"shopify", r"cdn\.shopify\.com", r"Shopify\.theme"],
        "website": "https://shopify.com",
    },
    {
        "name": "Wix",
        "category": "cms",
        "headers": {"x-wix-request-id": r".+", "server": r"wix"},
        "cookies": ["wix_", "wixCID"],
        "body_patterns": [r"wix", r"wixstatic\.com", r"_wix"],
        "website": "https://wix.com",
    },
    {
        "name": "Squarespace",
        "category": "cms",
        "headers": {"x-squarespace": r".+"},
        "cookies": ["ss_cid", "ss_cvisit"],
        "body_patterns": [r"squarespace", r"static\.squarespace\.com"],
        "website": "https://squarespace.com",
    },

    # Programming Languages
    {
        "name": "PHP",
        "category": "language",
        "headers": {"x-powered-by": r"php[/\s]([\d.]+)"},
        "cookies": ["PHPSESSID", "PHPSESSID"],
        "body_patterns": [r"\.php", r"php_version"],
        "website": "https://php.net",
    },
    {
        "name": "Python",
        "category": "language",
        "headers": {"server": r"python", "x-powered-by": r"python"},
        "body_patterns": [r"python", r"wsgi", r"gunicorn", r"uvicorn"],
        "website": "https://python.org",
    },
    {
        "name": "Java",
        "category": "language",
        "headers": {"server": r"tomcat|jetty|jboss|wildfly|glassfish|weblogic|websphere"},
        "cookies": ["JSESSIONID", "JSESSIONIDSSO"],
        "body_patterns": [r"java", r"jsp", r"servlet", r"spring"],
        "website": "https://java.com",
    },
    {
        "name": "Go",
        "category": "language",
        "headers": {"server": r"go[/\s]([\d.]+)", "x-powered-by": r"go"},
        "body_patterns": [r"go[/\s]([\d.]+)"],
        "website": "https://golang.org",
    },

    # Analytics / Tracking
    {
        "name": "Google Analytics",
        "category": "analytics",
        "body_patterns": [r"google-analytics\.com", r"ga\(", r"gtag\(", r"G-[A-Z0-9]+"],
        "website": "https://analytics.google.com",
    },
    {
        "name": "Google Tag Manager",
        "category": "analytics",
        "body_patterns": [r"googletagmanager\.com", r"GTM-[A-Z0-9]+"],
        "website": "https://tagmanager.google.com",
    },
    {
        "name": "Matomo / Piwik",
        "category": "analytics",
        "body_patterns": [r"matomo", r"piwik", r"pk\."],
        "website": "https://matomo.org",
    },
    {
        "name": "Hotjar",
        "category": "analytics",
        "body_patterns": [r"hotjar\.com", r"hj\("],
        "website": "https://hotjar.com",
    },
    {
        "name": "Mixpanel",
        "category": "analytics",
        "body_patterns": [r"mixpanel\.com", r"mixpanel\.init"],
        "website": "https://mixpanel.com",
    },
    {
        "name": "Segment",
        "category": "analytics",
        "body_patterns": [r"segment\.com", r"analytics\.js", r"segment\.io"],
        "website": "https://segment.com",
    },

    # Security
    {
        "name": "reCAPTCHA",
        "category": "security",
        "body_patterns": [r"recaptcha", r"g-recaptcha", r"recaptcha\.net"],
        "website": "https://www.google.com/recaptcha",
    },
    {
        "name": "hCaptcha",
        "category": "security",
        "body_patterns": [r"hcaptcha", r"h-captcha", r"hcaptcha\.com"],
        "website": "https://hcaptcha.com",
    },
    {
        "name": "Cloudflare Turnstile",
        "category": "security",
        "body_patterns": [r"turnstile", r"cf-turnstile", r"challenges\.cloudflare\.com"],
        "website": "https://cloudflare.com/products/turnstile",
    },

    # JavaScript Libraries / Frontend
    {
        "name": "jQuery",
        "category": "library",
        "body_patterns": [r"jquery[/\s]([\d.]+)", r"jQuery\.fn\.jquery"],
        "website": "https://jquery.com",
    },
    {
        "name": "React",
        "category": "library",
        "body_patterns": [r"react[/\s]([\d.]+)", r"react\.createElement", r"__REACT_DEVTOOLS_GLOBAL_HOOK__"],
        "website": "https://reactjs.org",
    },
    {
        "name": "Vue.js",
        "category": "library",
        "body_patterns": [r"vue[/\s]([\d.]+)", r"Vue\.config", r"__VUE_DEVTOOLS_GLOBAL_HOOK__"],
        "website": "https://vuejs.org",
    },
    {
        "name": "Angular",
        "category": "library",
        "body_patterns": [r"angular[/\s]([\d.]+)", r"ng-version", r"__NG_CLI__"],
        "website": "https://angular.io",
    },
    {
        "name": "Bootstrap",
        "category": "library",
        "body_patterns": [r"bootstrap[/\s]([\d.]+)", r"bootstrap\.min\.css", r"bootstrap\.min\.js"],
        "website": "https://getbootstrap.com",
    },
    {
        "name": "Tailwind CSS",
        "category": "library",
        "body_patterns": [r"tailwind", r"tailwindcss"],
        "website": "https://tailwindcss.com",
    },

    # Misc
    {
        "name": "WebSocket",
        "category": "protocol",
        "headers": {"upgrade": r"websocket", "connection": r"upgrade"},
        "website": "https://websocket.org",
    },
    {
        "name": "HTTP/2",
        "category": "protocol",
        "headers": {},
        "http2": True,
        "website": "https://http2.github.io",
    },
    {
        "name": "HTTP/3",
        "category": "protocol",
        "headers": {"alt-svc": r"h3"},
        "website": "https://httpwg.org/specs/rfc9114.html",
    },
    {
        "name": "GraphQL",
        "category": "api",
        "body_patterns": [r"graphql", r"__schema", r"__typename"],
        "website": "https://graphql.org",
    },
    {
        "name": "REST API",
        "category": "api",
        "headers": {"content-type": r"application/json"},
        "body_patterns": [r"api/v\d+", r"swagger", r"openapi"],
        "website": "https://restfulapi.net",
    },
]


class TechnologyFingerprinter:
    """Technology fingerprinting engine."""

    def __init__(self, custom_signatures: Optional[List[Dict]] = None):
        self.signatures = TECHNOLOGY_SIGNATURES
        if custom_signatures:
            self.signatures.extend(custom_signatures)

        # Compile regex patterns
        self._compiled = []
        for sig in self.signatures:
            compiled = {
                "name": sig["name"],
                "category": sig["category"],
                "website": sig.get("website"),
                "headers": {},
                "cookies": [c.lower() for c in sig.get("cookies", [])],
                "body_patterns": [re.compile(p, re.IGNORECASE) for p in sig.get("body_patterns", [])],
                "http2": sig.get("http2", False),
            }
            for header, pattern in sig.get("headers", {}).items():
                compiled["headers"][header.lower()] = re.compile(pattern, re.IGNORECASE)
            self._compiled.append(compiled)

    def analyze(
        self,
        status_code: int,
        headers: Dict[str, str],
        body: bytes,
        http_version: str = "HTTP/1.1",
    ) -> FingerprintResult:
        """Analyze response for technologies."""
        result = FingerprintResult()
        headers_lower = {k.lower(): v for k, v in headers.items()}
        body_text = body.decode("utf-8", errors="ignore")
        cookies = headers_lower.get("set-cookie", "").lower()

        detected = {}  # name -> Technology

        for sig in self._compiled:
            matches = []
            version = None
            confidence = 0.0

            # Check headers
            for header_name, pattern in sig["headers"].items():
                if header_name in headers_lower:
                    match = pattern.search(headers_lower[header_name])
                    if match:
                        matches.append(f"Header {header_name}: {headers_lower[header_name]}")
                        if match.groups():
                            version = match.group(1)
                        confidence += 0.4

            # Check cookies
            for cookie in sig["cookies"]:
                if cookie in cookies:
                    matches.append(f"Cookie: {cookie}")
                    confidence += 0.2

            # Check body patterns
            for pattern in sig["body_patterns"]:
                match = pattern.search(body_text)
                if match:
                    matches.append(f"Body pattern: {pattern.pattern}")
                    if match.groups() and not version:
                        version = match.group(1)
                    confidence += 0.15

            # Check HTTP/2
            if sig["http2"] and http_version.startswith("h2"):
                matches.append(f"HTTP/2 detected")
                confidence += 0.3

            # Check HTTP/3 via Alt-Svc
            if sig["name"] == "HTTP/3":
                alt_svc = headers_lower.get("alt-svc", "")
                if "h3" in alt_svc:
                    matches.append(f"Alt-Svc: {alt_svc}")
                    confidence += 0.5

            if matches:
                # Deduplicate by name, keep highest confidence
                if sig["name"] not in detected or detected[sig["name"]].confidence < confidence:
                    detected[sig["name"]] = Technology(
                        name=sig["name"],
                        category=sig["category"],
                        version=version,
                        confidence=min(confidence, 1.0),
                        evidence=matches,
                        website=sig.get("website"),
                    )

        # Sort by confidence
        result.technologies = sorted(detected.values(), key=lambda t: t.confidence, reverse=True)

        # Identify WAF and Server
        for tech in result.technologies:
            if tech.category == "cdn" and not result.waf:
                result.waf = tech
            elif tech.category == "server" and not result.server:
                result.server = tech

        return result


async def fingerprint_technology(
    target: str,
    port: int = 443,
    client: Optional[AsyncHTTPClient] = None,
) -> FingerprintResult:
    """Convenience function to fingerprint technology."""
    if client is None:
        client = await get_http_client()

    protocol = "https" if port == 443 else "http"
    url = f"{protocol}://{target}:{port}" if port not in (80, 443) else f"{protocol}://{target}"

    try:
        async with client.get(url) as (response, body):
            if response:
                fingerprinter = TechnologyFingerprinter()
                http_version = getattr(response, "version", "HTTP/1.1")
                return fingerprinter.analyze(
                    response.status,
                    dict(response.headers),
                    body,
                    str(http_version),
                )
    except Exception:
        pass

    return FingerprintResult()
