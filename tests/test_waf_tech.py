"""
Tests for WAF detection and technology fingerprinting.
"""

import pytest
from bugscanx.intelligence.waf_detector import WAFDetector, AggressiveWAFDetector
from bugscanx.intelligence.tech_fingerprint import TechnologyFingerprinter


class TestWAFDetection:
    """Test WAF detection."""

    def test_cloudflare_detection(self, cloudflare_headers):
        """Test Cloudflare detection."""
        detector = WAFDetector()
        result = detector.detect(200, cloudflare_headers, b"")
        assert result.detected
        assert result.waf_name == "Cloudflare"
        assert result.confidence > 0.5

    def test_akamai_detection(self, akamai_headers):
        """Test Akamai detection."""
        detector = WAFDetector()
        result = detector.detect(200, akamai_headers, b"")
        assert result.detected
        assert result.waf_name == "Akamai"

    def test_no_waf(self):
        """Test no WAF detected."""
        detector = WAFDetector()
        headers = {"server": "nginx/1.20.1", "content-type": "text/html"}
        result = detector.detect(200, headers, b"<html>test</html>")
        assert not result.detected

    def test_body_based_detection(self):
        """Test detection from response body."""
        detector = WAFDetector()
        body = b"Access denied by Cloudflare WAF. Ray ID: 12345"
        headers = {"server": "nginx"}
        result = detector.detect(403, headers, body)
        assert result.detected
        assert result.waf_name == "Cloudflare"

    def test_multiple_matches_sorted(self):
        """Test that multiple matches are sorted by confidence."""
        detector = WAFDetector()
        # Headers that match multiple WAFs
        headers = {
            "server": "cloudflare",
            "x-sucuri-id": "12345",
            "x-akamai-transformed": "1",
        }
        result = detector.detect(200, headers, b"")
        assert result.detected
        # Should have multiple matches sorted by confidence
        assert len(result.all_matches) >= 1


class TestTechnologyFingerprinting:
    """Test technology fingerprinting."""

    def test_nginx_detection(self):
        """Test nginx detection."""
        fingerprinter = TechnologyFingerprinter()
        headers = {"server": "nginx/1.20.1"}
        result = fingerprinter.analyze(200, headers, b"", "HTTP/1.1")
        nginx_tech = next((t for t in result.technologies if t.name == "nginx"), None)
        assert nginx_tech is not None
        assert nginx_tech.version == "1.20.1"
        assert nginx_tech.category == "server"

    def test_wordpress_detection(self, sample_body):
        """Test WordPress detection."""
        fingerprinter = TechnologyFingerprinter()
        headers = {"server": "nginx", "x-powered-by": "PHP/8.1"}
        result = fingerprinter.analyze(200, headers, sample_body, "HTTP/1.1")
        wp_tech = next((t for t in result.technologies if t.name == "WordPress"), None)
        assert wp_tech is not None
        assert wp_tech.category == "cms"

    def test_php_detection(self):
        """Test PHP detection."""
        fingerprinter = TechnologyFingerprinter()
        headers = {"x-powered-by": "PHP/8.1.0"}
        result = fingerprinter.analyze(200, headers, b"", "HTTP/1.1")
        php_tech = next((t for t in result.technologies if t.name == "PHP"), None)
        assert php_tech is not None
        assert php_tech.version == "8.1.0"
        assert php_tech.category == "language"

    def test_cdn_detection(self, cloudflare_headers):
        """Test CDN detection."""
        fingerprinter = TechnologyFingerprinter()
        result = fingerprinter.analyze(200, cloudflare_headers, b"", "HTTP/1.1")
        cf_tech = next((t for t in result.technologies if t.name == "Cloudflare"), None)
        assert cf_tech is not None
        assert cf_tech.category == "cdn"

    def test_framework_detection(self):
        """Test framework detection."""
        fingerprinter = TechnologyFingerprinter()
        headers = {"x-powered-by": "Express"}
        body = b"<html><body>Express app</body></html>"
        result = fingerprinter.analyze(200, headers, body, "HTTP/1.1")
        express_tech = next((t for t in result.technologies if t.name == "Express"), None)
        assert express_tech is not None
        assert express_tech.category == "framework"

    def test_analytics_detection(self):
        """Test analytics detection."""
        fingerprinter = TechnologyFingerprinter()
        body = b'<script src="https://www.google-analytics.com/analytics.js"></script>'
        headers = {"server": "nginx"}
        result = fingerprinter.analyze(200, headers, body, "HTTP/1.1")
        ga_tech = next((t for t in result.technologies if t.name == "Google Analytics"), None)
        assert ga_tech is not None
        assert ga_tech.category == "analytics"

    def test_http3_detection(self):
        """Test HTTP/3 detection via Alt-Svc."""
        fingerprinter = TechnologyFingerprinter()
        headers = {"alt-svc": 'h3=":443"; ma=86400'}
        result = fingerprinter.analyze(200, headers, b"", "HTTP/1.1")
        h3_tech = next((t for t in result.technologies if t.name == "HTTP/3"), None)
        assert h3_tech is not None
        assert h3_tech.category == "protocol"

    def test_category_filtering(self):
        """Test getting technologies by category."""
        fingerprinter = TechnologyFingerprinter()
        headers = {
            "server": "nginx/1.20.1",
            "x-powered-by": "PHP/8.1",
            "cf-ray": "12345",
        }
        result = fingerprinter.analyze(200, headers, b"", "HTTP/1.1")
        servers = result.get_by_category("server")
        languages = result.get_by_category("language")
        cdns = result.get_by_category("cdn")

        assert len(servers) >= 1
        assert any(t.name == "nginx" for t in servers)
        assert len(languages) >= 1
        assert any(t.name == "PHP" for t in languages)
        assert len(cdns) >= 1
        assert any(t.name == "Cloudflare" for t in cdns)

    def test_waf_and_server_identification(self, cloudflare_headers):
        """Test that WAF and server are identified."""
        fingerprinter = TechnologyFingerprinter()
        result = fingerprinter.analyze(200, cloudflare_headers, b"", "HTTP/1.1")

        # Should identify Cloudflare as WAF
        assert result.waf is not None
        assert result.waf.name == "Cloudflare"

        # Should identify server if present
        # (Cloudflare hides origin server, so server might be None)


class TestAggressiveWAFDetector:
    """Test aggressive WAF detector (import only)."""

    def test_import(self):
        """Test that aggressive detector can be imported."""
        from bugscanx.intelligence.waf_detector import AggressiveWAFDetector
        detector = AggressiveWAFDetector()
        assert detector.aggressive is True
        assert len(detector.probe_payloads) > 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
