from functools import lru_cache
import ipaddress
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded safely from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    APP_NAME: str = "JobGuard Bureau API"
    APP_ENV: str = "development"
    APP_PHASE: str = "phase-6-external-intel"
    DEBUG: bool = False

    ALLOWED_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Supabase Configuration (Phase 3 & 4)
    SUPABASE_URL: str = ""
    SUPABASE_ANON_KEY: str = ""
    SUPABASE_SERVICE_ROLE_KEY: str = ""
    SUPABASE_JWT_SECRET: str = ""
    SUPABASE_STORAGE_BUCKET: str = "investigation-uploads"

    # AI Engine — Phase 5 (Google Gemini)
    AI_PROVIDER: str = "gemini"
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-3.5-flash-lite"
    GEMINI_TIMEOUT_SECONDS: float = Field(default=12.0, ge=2.0, le=60.0)
    OPENAI_API_KEY: str = ""

    # External Verification APIs (Phase 6)
    GOOGLE_SAFE_BROWSING_API_KEY: str = ""
    VIRUSTOTAL_API_KEY: str = ""
    EXTERNAL_INTEL_TIMEOUT_SECONDS: float = Field(default=6.0, ge=1.0, le=30.0)
    EXTERNAL_INTEL_MAX_RESPONSE_BYTES: int = Field(default=524288, ge=4096, le=2097152)
    URL_INSPECTOR_TOTAL_TIMEOUT_SECONDS: float = Field(default=25.0, ge=1.0, le=120.0)
    RDAP_BOOTSTRAP_BASE_URL: str = "https://rdap.org/domain"
    RDAP_NEW_DOMAIN_WARNING_DAYS: int = Field(default=90, ge=1, le=3650)

    RATE_LIMIT_PER_MINUTE: int = Field(default=30, ge=1, le=600)
    ANALYSIS_MAX_CONCURRENT: int = Field(default=20, ge=1, le=200)
    OCR_ENGINE: str = "auto"  # auto | tesseract | windows_ocr
    TESSERACT_CMD: str = ""
    OCR_TIMEOUT_SECONDS: float = Field(default=10.0, ge=1.0, le=60.0)
    OCR_MAX_CONCURRENT: int = Field(default=4, ge=1, le=16)
    # Comma-separated verified reverse-proxy IPs/CIDRs (empty ignores X-Forwarded-For).
    # Leaving this empty behind a reverse proxy causes visitors to share one proxy IP bucket.
    TRUSTED_PROXY_IPS: str = ""
    MAX_UPLOAD_SIZE_MB: int = Field(default=10, ge=1, le=50)
    RETAIN_ORIGINAL_CONTENT_DEFAULT: bool = False

    @property
    def cors_origins(self) -> list[str]:
        return [origin.strip() for origin in self.ALLOWED_ORIGINS.split(",") if origin.strip()]

    @property
    def trusted_proxy_networks(
        self,
    ) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for raw in self.TRUSTED_PROXY_IPS.split(","):
            item = raw.strip()
            if not item:
                continue
            try:
                networks.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                continue
        return tuple(networks)

    @property
    def supabase_auth_configured(self) -> bool:
        return bool(self.SUPABASE_URL and (self.SUPABASE_ANON_KEY or self.SUPABASE_JWT_SECRET))

    @property
    def supabase_rls_configured(self) -> bool:
        return bool(self.SUPABASE_URL and self.SUPABASE_ANON_KEY)

    @property
    def supabase_admin_configured(self) -> bool:
        return bool(self.SUPABASE_URL and self.SUPABASE_SERVICE_ROLE_KEY)

    @property
    def gemini_configured(self) -> bool:
        return bool(self.GEMINI_API_KEY.strip())

    @property
    def google_safe_browsing_configured(self) -> bool:
        return bool(self.GOOGLE_SAFE_BROWSING_API_KEY.strip())

    @property
    def virustotal_configured(self) -> bool:
        return bool(self.VIRUSTOTAL_API_KEY.strip())

    def integration_readiness(self) -> dict[str, bool]:
        """Return non-sensitive boolean flags showing which integrations have keys set."""
        return {
            "supabase": bool(self.SUPABASE_URL and self.SUPABASE_ANON_KEY),
            "supabase_admin": self.supabase_admin_configured,
            "gemini": self.gemini_configured,
            "openai": bool(self.OPENAI_API_KEY),
            "google_safe_browsing": self.google_safe_browsing_configured,
            "virustotal": self.virustotal_configured,
        }


@lru_cache
def get_settings() -> Settings:
    return Settings()
