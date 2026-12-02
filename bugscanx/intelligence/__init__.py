"""
Intelligence package - Subdomain enumeration, IP lookup, WAF detection, tech fingerprinting.
"""

from bugscanx.intelligence.subfinder.sources import (
    get_sources,
    enumerate_subdomains,
    SubdomainSource,
)
from bugscanx.intelligence.iplookup.sources import (
    get_ip_sources,
    reverse_ip_lookup,
    IPSource,
)
from bugscanx.intelligence.waf_detector import (
    detect_waf,
    WAFDetector,
    AggressiveWAFDetector,
    WAFDetectionResult,
)
from bugscanx.intelligence.tech_fingerprint import (
    fingerprint_technology,
    TechnologyFingerprinter,
    FingerprintResult,
    Technology,
)
from bugscanx.intelligence.cert_transparency import (
    query_ct_logs,
    get_subdomains_from_ct,
    CTMonitor,
    CTLogClient,
    CTMonitorResult,
    CTLogEntry,
)

__all__ = [
    # Subfinder
    "get_sources",
    "enumerate_subdomains",
    "SubdomainSource",
    # IP Lookup
    "get_ip_sources",
    "reverse_ip_lookup",
    "IPSource",
    # WAF Detection
    "detect_waf",
    "WAFDetector",
    "AggressiveWAFDetector",
    "WAFDetectionResult",
    # Tech Fingerprinting
    "fingerprint_technology",
    "TechnologyFingerprinter",
    "FingerprintResult",
    "Technology",
    # Certificate Transparency
    "query_ct_logs",
    "get_subdomains_from_ct",
    "CTMonitor",
    "CTLogClient",
    "CTMonitorResult",
    "CTLogEntry",
]
