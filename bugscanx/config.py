"""
Configuration management for BugScanX.
Supports YAML/JSON config files and environment variables.
"""

import os
import json
from pathlib import Path
from typing import Any, Dict, Optional, Union
from dataclasses import dataclass, field, asdict

import yaml
from dotenv import load_dotenv


@dataclass
class ScannerConfig:
    """Scanner configuration settings."""
    default_timeout: int = 10
    max_threads: int = 100
    max_concurrent_connections: int = 500
    follow_redirects: bool = False
    verify_ssl: bool = False
    user_agent_rotation: bool = True
    default_ports: list = field(default_factory=lambda: [80, 443, 8080, 8443])
    excluded_ports: list = field(default_factory=list)
    retry_attempts: int = 3
    retry_backoff_factor: float = 1.5
    retry_backoff_max: float = 30.0


@dataclass
class RateLimitConfig:
    """Rate limiting configuration."""
    enabled: bool = True
    requests_per_second: float = 10.0
    burst_limit: int = 20
    per_domain: bool = True
    per_ip: bool = True


@dataclass
class ProxyConfig:
    """Proxy configuration."""
    enabled: bool = False
    http_proxy: Optional[str] = None
    https_proxy: Optional[str] = None
    socks_proxy: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    rotate_proxies: bool = False
    proxy_list: list = field(default_factory=list)


@dataclass
class OutputConfig:
    """Output configuration."""
    default_format: str = "txt"  # txt, json, csv, xml, html, sqlite
    output_dir: str = "./results"
    include_metadata: bool = True
    include_timestamp: bool = True
    compress_output: bool = False


@dataclass
class DatabaseConfig:
    """Database configuration."""
    enabled: bool = False
    path: str = "./bugscanx.db"
    pool_size: int = 5
    max_overflow: int = 10


@dataclass
class SourceConfig:
    """Intelligence source configuration."""
    subfinder_sources: list = field(default_factory=lambda: [
        "crtsh", "hackertarget", "rapiddns", "anubisdb", 
        "alienvault", "certspotter"
    ])
    iplookup_sources: list = field(default_factory=lambda: [
        "rapiddns", "yougetsignal"
    ])
    # API keys (loaded from environment)
    securitytrails_api_key: Optional[str] = None
    virustotal_api_key: Optional[str] = None
    shodan_api_key: Optional[str] = None
    censys_api_id: Optional[str] = None
    censys_api_secret: Optional[str] = None
    fofa_email: Optional[str] = None
    fofa_key: Optional[str] = None
    zoomeye_api_key: Optional[str] = None
    binaryedge_api_key: Optional[str] = None


@dataclass
class WAFConfig:
    """WAF detection configuration."""
    enabled: bool = True
    aggressive: bool = False
    custom_signatures: list = field(default_factory=list)


@dataclass
class FingerprintConfig:
    """Technology fingerprinting configuration."""
    enabled: bool = True
    include_headers: bool = True
    include_cookies: bool = True
    include_html: bool = True
    include_scripts: bool = True
    custom_patterns: dict = field(default_factory=dict)


@dataclass
class LoggingConfig:
    """Logging configuration."""
    level: str = "INFO"
    format: str = "json"  # json, text
    file_enabled: bool = True
    file_path: str = "./logs/bugscanx.log"
    file_max_size: int = 10 * 1024 * 1024  # 10MB
    file_backup_count: int = 5
    console_enabled: bool = True
    syslog_enabled: bool = False


@dataclass
class TUIConfig:
    """TUI configuration."""
    enabled: bool = False
    theme: str = "dark"
    refresh_rate: int = 10  # Hz
    max_results_display: int = 1000


@dataclass
class SchedulerConfig:
    """Scan scheduling configuration."""
    enabled: bool = False
    timezone: str = "UTC"
    checkpoint_interval: int = 60  # seconds


@dataclass
class BugScanXConfig:
    """Main configuration class."""
    scanner: ScannerConfig = field(default_factory=ScannerConfig)
    rate_limit: RateLimitConfig = field(default_factory=RateLimitConfig)
    proxy: ProxyConfig = field(default_factory=ProxyConfig)
    output: OutputConfig = field(default_factory=OutputConfig)
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    sources: SourceConfig = field(default_factory=SourceConfig)
    waf: WAFConfig = field(default_factory=WAFConfig)
    fingerprint: FingerprintConfig = field(default_factory=FingerprintConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    tui: TUIConfig = field(default_factory=TUIConfig)
    scheduler: SchedulerConfig = field(default_factory=SchedulerConfig)

    # Runtime fields (not serialized)
    _config_path: Optional[Path] = field(default=None, repr=False)
    _env_loaded: bool = field(default=False, repr=False)


class ConfigManager:
    """Manages configuration loading, saving, and access."""

    DEFAULT_CONFIG_PATHS = [
        Path.cwd() / "bugscanx.yaml",
        Path.cwd() / "bugscanx.yml",
        Path.cwd() / "config.yaml",
        Path.cwd() / "config.yml",
        Path.home() / ".config" / "bugscanx" / "config.yaml",
        Path.home() / ".config" / "bugscanx" / "config.yml",
        Path.home() / ".bugscanx.yaml",
        Path.home() / ".bugscanx.yml",
    ]

    def __init__(self, config_path: Optional[Union[str, Path]] = None):
        self.config = BugScanXConfig()
        self._config_path = Path(config_path) if config_path else None
        self._load_env()

    def _load_env(self):
        """Load environment variables from .env file."""
        if self.config._env_loaded:
            return

        # Try to load .env from current dir and config dir
        for env_path in [
            Path.cwd() / ".env",
            Path.cwd() / ".bugscanx.env",
            Path.home() / ".config" / "bugscanx" / ".env",
        ]:
            if env_path.exists():
                load_dotenv(env_path, override=False)

        # Also load system environment variables
        load_dotenv(override=False)
        self.config._env_loaded = True

    def load(self, config_path: Optional[Union[str, Path]] = None) -> BugScanXConfig:
        """Load configuration from file."""
        path = Path(config_path) if config_path else self._config_path

        if path is None:
            # Auto-discover config file
            for p in self.DEFAULT_CONFIG_PATHS:
                if p.exists():
                    path = p
                    break

        if path and path.exists():
            self._config_path = path
            self._load_from_file(path)
            self._load_from_env()

        return self.config

    def _load_from_file(self, path: Path):
        """Load configuration from YAML/JSON file."""
        with open(path, "r", encoding="utf-8") as f:
            if path.suffix in (".yaml", ".yml"):
                data = yaml.safe_load(f)
            elif path.suffix == ".json":
                data = json.load(f)
            else:
                raise ValueError(f"Unsupported config format: {path.suffix}")

        if not data:
            return

        self._apply_dict(data)

    def _load_from_env(self):
        """Load configuration from environment variables."""
        # Scanner settings
        if timeout := os.getenv("BUGSCANX_TIMEOUT"):
            self.config.scanner.default_timeout = int(timeout)
        if threads := os.getenv("BUGSCANX_THREADS"):
            self.config.scanner.max_threads = int(threads)
        if retry := os.getenv("BUGSCANX_RETRY"):
            self.config.scanner.retry_attempts = int(retry)

        # Rate limiting
        if rps := os.getenv("BUGSCANX_RPS"):
            self.config.rate_limit.requests_per_second = float(rps)
        if burst := os.getenv("BUGSCANX_BURST"):
            self.config.rate_limit.burst_limit = int(burst)

        # Proxy
        if http_proxy := os.getenv("BUGSCANX_HTTP_PROXY"):
            self.config.proxy.enabled = True
            self.config.proxy.http_proxy = http_proxy
        if https_proxy := os.getenv("BUGSCANX_HTTPS_PROXY"):
            self.config.proxy.enabled = True
            self.config.proxy.https_proxy = https_proxy

        # API Keys
        if key := os.getenv("SECURITYTRAILS_API_KEY"):
            self.config.sources.securitytrails_api_key = key
        if key := os.getenv("VIRUSTOTAL_API_KEY"):
            self.config.sources.virustotal_api_key = key
        if key := os.getenv("SHODAN_API_KEY"):
            self.config.sources.shodan_api_key = key
        if key := os.getenv("CENSYS_API_ID"):
            self.config.sources.censys_api_id = key
        if key := os.getenv("CENSYS_API_SECRET"):
            self.config.sources.censys_api_secret = key
        if key := os.getenv("FOFA_EMAIL"):
            self.config.sources.fofa_email = key
        if key := os.getenv("FOFA_KEY"):
            self.config.sources.fofa_key = key
        if key := os.getenv("ZOOMEYE_API_KEY"):
            self.config.sources.zoomeye_api_key = key
        if key := os.getenv("BINARYEDGE_API_KEY"):
            self.config.sources.binaryedge_api_key = key

        # Output
        if fmt := os.getenv("BUGSCANX_OUTPUT_FORMAT"):
            self.config.output.default_format = fmt
        if dir := os.getenv("BUGSCANX_OUTPUT_DIR"):
            self.config.output.output_dir = dir

        # Database
        if db := os.getenv("BUGSCANX_DB_PATH"):
            self.config.database.enabled = True
            self.config.database.path = db

        # Logging
        if level := os.getenv("BUGSCANX_LOG_LEVEL"):
            self.config.logging.level = level

    def _apply_dict(self, data: Dict[str, Any]):
        """Apply configuration from dictionary."""
        # Scanner
        if "scanner" in data:
            for k, v in data["scanner"].items():
                if hasattr(self.config.scanner, k):
                    setattr(self.config.scanner, k, v)

        # Rate limit
        if "rate_limit" in data:
            for k, v in data["rate_limit"].items():
                if hasattr(self.config.rate_limit, k):
                    setattr(self.config.rate_limit, k, v)

        # Proxy
        if "proxy" in data:
            for k, v in data["proxy"].items():
                if hasattr(self.config.proxy, k):
                    setattr(self.config.proxy, k, v)

        # Output
        if "output" in data:
            for k, v in data["output"].items():
                if hasattr(self.config.output, k):
                    setattr(self.config.output, k, v)

        # Database
        if "database" in data:
            for k, v in data["database"].items():
                if hasattr(self.config.database, k):
                    setattr(self.config.database, k, v)

        # Sources
        if "sources" in data:
            for k, v in data["sources"].items():
                if hasattr(self.config.sources, k):
                    setattr(self.config.sources, k, v)

        # WAF
        if "waf" in data:
            for k, v in data["waf"].items():
                if hasattr(self.config.waf, k):
                    setattr(self.config.waf, k, v)

        # Fingerprint
        if "fingerprint" in data:
            for k, v in data["fingerprint"].items():
                if hasattr(self.config.fingerprint, k):
                    setattr(self.config.fingerprint, k, v)

        # Logging
        if "logging" in data:
            for k, v in data["logging"].items():
                if hasattr(self.config.logging, k):
                    setattr(self.config.logging, k, v)

        # TUI
        if "tui" in data:
            for k, v in data["tui"].items():
                if hasattr(self.config.tui, k):
                    setattr(self.config.tui, k, v)

        # Scheduler
        if "scheduler" in data:
            for k, v in data["scheduler"].items():
                if hasattr(self.config.scheduler, k):
                    setattr(self.config.scheduler, k, v)

    def save(self, config_path: Optional[Union[str, Path]] = None):
        """Save configuration to file."""
        path = Path(config_path) if config_path else self._config_path

        if path is None:
            path = Path.cwd() / "bugscanx.yaml"

        self._config_path = path
        path.parent.mkdir(parents=True, exist_ok=True)

        data = self.to_dict()

        with open(path, "w", encoding="utf-8") as f:
            if path.suffix in (".yaml", ".yml"):
                yaml.dump(data, f, default_flow_style=False, sort_keys=False)
            elif path.suffix == ".json":
                json.dump(data, f, indent=2)
            else:
                raise ValueError(f"Unsupported config format: {path.suffix}")

    def to_dict(self) -> Dict[str, Any]:
        """Convert configuration to dictionary."""
        return {
            "scanner": asdict(self.config.scanner),
            "rate_limit": asdict(self.config.rate_limit),
            "proxy": asdict(self.config.proxy),
            "output": asdict(self.config.output),
            "database": asdict(self.config.database),
            "sources": asdict(self.config.sources),
            "waf": asdict(self.config.waf),
            "fingerprint": asdict(self.config.fingerprint),
            "logging": asdict(self.config.logging),
            "tui": asdict(self.config.tui),
            "scheduler": asdict(self.config.scheduler),
        }

    def get(self, key: str, default: Any = None) -> Any:
        """Get configuration value by dot-notation key."""
        parts = key.split(".")
        obj = self.config

        for part in parts:
            if hasattr(obj, part):
                obj = getattr(obj, part)
            else:
                return default

        return obj

    def set(self, key: str, value: Any):
        """Set configuration value by dot-notation key."""
        parts = key.split(".")
        obj = self.config

        for part in parts[:-1]:
            if hasattr(obj, part):
                obj = getattr(obj, part)
            else:
                raise KeyError(f"Configuration path not found: {key}")

        if hasattr(obj, parts[-1]):
            setattr(obj, parts[-1], value)
        else:
            raise KeyError(f"Configuration key not found: {key}")

    @classmethod
    def create_default(cls, path: Union[str, Path]) -> "ConfigManager":
        """Create a default configuration file."""
        manager = cls()
        manager.save(path)
        return manager


# Global config instance
_config_manager: Optional[ConfigManager] = None


def get_config(config_path: Optional[Union[str, Path]] = None) -> BugScanXConfig:
    """Get global configuration instance."""
    global _config_manager
    if _config_manager is None:
        _config_manager = ConfigManager(config_path)
        _config_manager.load()
    return _config_manager.config


def reload_config(config_path: Optional[Union[str, Path]] = None) -> BugScanXConfig:
    """Reload configuration from file."""
    global _config_manager
    _config_manager = ConfigManager(config_path)
    return _config_manager.load()
