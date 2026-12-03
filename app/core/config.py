from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    ENVIRONMENT: str = "development"
    DATABASE_URL: str = "sqlite:///./cyberfusion.db"
    SECRET_KEY: str = "dev-only-change-me"       # local development only
    TOKEN_MINUTES: int = 60
    RISK_THRESHOLD: int = 60
    CORRELATION_WINDOW_MIN: int = 30
    INTEL_ENABLED: bool = True
    NVD_API_KEY: str = ""
    SIM_DEFAULT_SEED: int = 42
    CORS_ORIGINS: str = "http://localhost:8000"
    SEED_DEMO: bool = True                       # create demo users, rules, assets on first start
    DEMO_PASSWORD: str = "CyberFusion@2026"      # local development only

    def validate_deployment(self) -> None:
        """Fail closed on known unsafe defaults in a production deployment."""
        if self.ENVIRONMENT.strip().lower() not in {"prod", "production"}:
            return

        if (
            len(self.SECRET_KEY) < 32
            or self.SECRET_KEY == "dev-only-change-me"
            or self.SECRET_KEY.lower().startswith("change-")
        ):
            raise RuntimeError("Production requires a unique SECRET_KEY of at least 32 characters.")

        if self.SEED_DEMO and (
            len(self.DEMO_PASSWORD) < 16
            or self.DEMO_PASSWORD == "CyberFusion@2026"
            or self.DEMO_PASSWORD.lower().startswith("change-")
        ):
            raise RuntimeError(
                "Production demo seeding requires a private DEMO_PASSWORD of at least 16 characters."
            )


settings = Settings()
