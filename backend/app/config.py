from pathlib import Path
from pydantic_settings import BaseSettings

BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    APP_NAME: str = "DarkIntel"
    DATABASE_URL: str = f"sqlite:///{BASE_DIR / 'darkintel.db'}"

    JWT_SECRET: str = "CHANGE_ME"
    JWT_ALGORITHM: str = "HS256"
    # Absolute session lifetime: even an active session must re-login after this.
    JWT_EXPIRE_MINUTES: int = 1440
    # Sliding inactivity timeout: each access token lives this long and is only
    # renewed (via /api/auth/refresh) while the analyst is active.
    SESSION_IDLE_MINUTES: int = 30
    # Public self-registration. Off by default: administrators create accounts.
    ALLOW_SELF_REGISTRATION: bool = False

    SEED_ADMIN_EMAIL: str = "admin@darkintel.local"
    SEED_ADMIN_PASSWORD: str = "Password@123"

    # Elasticsearch
    ELASTICSEARCH_URL: str = "https://localhost:9200"
    ELASTICSEARCH_USERNAME: str = "elastic"
    ELASTICSEARCH_PASSWORD: str = "StrongPassword@1234"
    ELASTICSEARCH_VERIFY_CERTS: bool = False

    class Config:
        env_file = ".env"


settings = Settings()