"""
Basic import tests for BugScanX v2.0
"""

import pytest


def test_main_imports():
    """Test that main modules can be imported."""
    from bugscanx import banner, ascii
    from bugscanx.config import get_config, ConfigManager
    from bugscanx.export.base import export_results, get_exporter
    from bugscanx.scanner.base import AsyncBaseScanner, ScanResult
    from bugscanx.intelligence import (
        get_sources,
        enumerate_subdomains,
        get_ip_sources,
        reverse_ip_lookup,
        detect_waf,
        fingerprint_technology,
        query_ct_logs,
    )
    assert True


def test_config():
    """Test configuration loading."""
    from bugscanx.config import BugScanXConfig, ScannerConfig
    config = BugScanXConfig()
    assert config.scanner.default_timeout == 10
    assert config.scanner.max_threads == 100


def test_scan_result():
    """Test ScanResult dataclass."""
    from bugscanx.scanner.base import ScanResult
    result = ScanResult(target="example.com", port=443, method="GET", status_code=200)
    assert result.target == "example.com"
    assert result.port == 443
    assert result.method == "GET"
    assert result.status_code == 200
    d = result.to_dict()
    assert d["target"] == "example.com"


def test_waf_detection():
    """Test WAF detection imports."""
    from bugscanx.intelligence.waf_detector import (
        WAFDetector,
        WAFDetectionResult,
        WAF_SIGNATURES,
    )
    assert len(WAF_SIGNATURES) > 15
    detector = WAFDetector()
    result = detector.detect(200, {"server": "cloudflare"}, b"")
    assert isinstance(result, WAFDetectionResult)


def test_tech_fingerprint():
    """Test technology fingerprinting imports."""
    from bugscanx.intelligence.tech_fingerprint import (
        TechnologyFingerprinter,
        FingerprintResult,
        Technology,
    )
    fingerprinter = TechnologyFingerprinter()
    result = fingerprinter.analyze(200, {"server": "nginx/1.20.1"}, b"", "HTTP/1.1")
    assert isinstance(result, FingerprintResult)
    assert len(result.technologies) >= 0


def test_exporters():
    """Test exporter imports."""
    from bugscanx.export.base import (
        TextExporter,
        JSONExporter,
        CSVExporter,
        HTMLExporter,
        MarkdownExporter,
        SQLiteExporter,
    )
    # Just test they can be instantiated
    for exp_class in [TextExporter, JSONExporter, CSVExporter, HTMLExporter, MarkdownExporter, SQLiteExporter]:
        exp = exp_class()
        assert exp is not None


def test_subfinder_sources():
    """Test subfinder source imports."""
    from bugscanx.intelligence.subfinder.sources import (
        get_sources,
        CrtshSource,
        HackertargetSource,
        SecurityTrailsSource,
    )
    sources = get_sources()
    assert len(sources) >= 9  # Free sources
    sources_paid = get_sources(include_paid=True)
    assert len(sources_paid) >= len(sources)


def test_iplookup_sources():
    """Test IP lookup source imports."""
    from bugscanx.intelligence.iplookup.sources import (
        get_ip_sources,
        RapidDNSSource,
        YouGetSignalSource,
    )
    sources = get_ip_sources()
    assert len(sources) >= 4  # Free sources


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
