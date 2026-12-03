"""Application configuration.

All settings are read from environment variables (or a local ``.env`` file).
The AbuseIPDB API key is stored as a ``SecretStr`` so that it is masked
(``**********``) if the settings object is ever printed or logged.

The risk-scoring weights also live in this file (see ``RISK_WEIGHTS``) so they
can be tuned in one place.
"""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables / ``.env``."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "IP Threat Enrichment Tool"
    app_version: str = "1.0.0"

    # Empty / missing key => demo mode (offline fixtures).
    abuseipdb_api_key: SecretStr | None = None
    abuseipdb_base_url: str = "https://api.abuseipdb.com/api/v2"
    abuseipdb_timeout_seconds: float = 10.0
    max_age_in_days: int = Field(default=90, ge=1, le=365)

    database_url: str = "sqlite:///./ip_threat.db"

    # Cache window: an IP looked up within this many hours is served from the cache.
    cache_ttl_hours: float = Field(default=24, ge=0)

    # Defensive limits on input size.
    max_bulk_ips: int = Field(default=100, ge=1)
    max_upload_bytes: int = Field(default=1_048_576, ge=1)  # 1 MiB
    max_ips_per_import: int = Field(default=500, ge=1)

    # How long to back off (seconds) after AbuseIPDB answers 429 without a Retry-After header.
    rate_limit_default_backoff_seconds: int = 60

    log_level: str = "INFO"

    @property
    def demo_mode(self) -> bool:
        """True when no API key is configured: use the offline sample responses."""
        key = self.abuseipdb_api_key.get_secret_value().strip() if self.abuseipdb_api_key else ""
        return key == ""


@lru_cache
def get_settings() -> Settings:
    """Return the (cached) settings object. Tests override this via dependency injection."""
    return Settings()


# ---------------------------------------------------------------------------
# Risk-scoring configuration (used by app/risk.py, explained in README.md)
# ---------------------------------------------------------------------------
# Each factor contributes up to the number of points below. They add up to 100.
RISK_WEIGHTS: dict[str, float] = {
    "abuse_confidence": 50,  # AbuseIPDB's own 0-100 confidence, scaled to 0-50
    "report_volume": 15,  # total number of reports (log scale)
    "distinct_reporters": 15,  # number of distinct users who reported it
    "recency": 10,  # how recently it was last reported
    "tor": 10,  # flat bonus for Tor exit nodes
}

# Saturation points: at or beyond these values a factor earns its full weight.
REPORT_VOLUME_SATURATION = 100  # reports
DISTINCT_REPORTERS_SATURATION = 50  # distinct users
RECENCY_FULL_DAYS = 1  # reported within this many days => full recency points
RECENCY_ZERO_DAYS = 90  # reported this long ago (or never) => zero recency points

# Whitelisted IPs (known-good per AbuseIPDB) have their final score multiplied by this.
WHITELIST_MULTIPLIER = 0.25

# Tier lower bounds (inclusive), checked from highest to lowest.
RISK_TIERS: list[tuple[str, float]] = [
    ("Critical", 75),
    ("High", 50),
    ("Medium", 25),
    ("Low", 0),
]
