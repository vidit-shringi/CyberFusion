import pytest

from app.core.config import Settings


def test_development_allows_local_defaults():
    config = Settings(
        _env_file=None,
        ENVIRONMENT="development",
        SECRET_KEY="dev-only-change-me",
        DEMO_PASSWORD="CyberFusion@2026",
    )
    config.validate_deployment()


def test_production_rejects_development_secret():
    config = Settings(
        _env_file=None,
        ENVIRONMENT="production",
        SECRET_KEY="dev-only-change-me",
        DEMO_PASSWORD="A-long-private-demo-password-123",
    )
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        config.validate_deployment()


def test_production_rejects_placeholder_secret():
    config = Settings(
        _env_file=None,
        ENVIRONMENT="production",
        SECRET_KEY="CHANGE-to-a-unique-random-secret-at-least-32-characters",
        DEMO_PASSWORD="A-long-private-demo-password-123",
    )
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        config.validate_deployment()


def test_production_rejects_default_demo_password():
    config = Settings(
        _env_file=None,
        ENVIRONMENT="production",
        SECRET_KEY="a-unique-production-secret-key-with-at-least-32-chars",
        DEMO_PASSWORD="CyberFusion@2026",
    )
    with pytest.raises(RuntimeError, match="DEMO_PASSWORD"):
        config.validate_deployment()


def test_production_accepts_private_secrets():
    config = Settings(
        _env_file=None,
        ENVIRONMENT="production",
        SECRET_KEY="a-unique-production-secret-key-with-at-least-32-chars",
        DEMO_PASSWORD="A-long-private-demo-password-123",
    )
    config.validate_deployment()


def test_production_without_demo_seeding_does_not_require_demo_password():
    config = Settings(
        _env_file=None,
        ENVIRONMENT="production",
        SECRET_KEY="a-unique-production-secret-key-with-at-least-32-chars",
        SEED_DEMO=False,
        DEMO_PASSWORD="CyberFusion@2026",
    )
    config.validate_deployment()
