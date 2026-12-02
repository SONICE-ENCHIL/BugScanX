"""
Pytest configuration for BugScanX tests.
"""

import pytest
import asyncio


@pytest.fixture(scope="session")
def event_loop():
    """Create event loop for async tests."""
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest.fixture
def sample_headers():
    """Sample HTTP headers for testing."""
    return {
        "server": "nginx/1.20.1",
        "content-type": "text/html; charset=utf-8",
        "cf-ray": "1234567890abcdef",
        "x-powered-by": "PHP/8.1.0",
    }


@pytest.fixture
def sample_body():
    """Sample HTML body for testing."""
    return b"""
    <html>
    <head><title>Test</title></head>
    <body>
        <script src="/wp-content/themes/test.js"></script>
        <meta name="generator" content="WordPress 6.0">
    </body>
    </html>
    """


@pytest.fixture
def cloudflare_headers():
    """Cloudflare headers for WAF testing."""
    return {
        "server": "cloudflare",
        "cf-ray": "1234567890abcdef",
        "cf-cache-status": "HIT",
        "set-cookie": "__cfduid=abc123; path=/",
    }


@pytest.fixture
def akamai_headers():
    """Akamai headers for WAF testing."""
    return {
        "server": "AkamaiGHost",
        "x-akamai-transformed": "1",
        "akamai-cache-status": "HIT",
    }
