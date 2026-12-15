from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="AUTHWATCH_",
    )

    app_name: str = "AUTH Watch"
    base_url: str = "http://localhost:8200"
    database_url: str = "sqlite:///./authwatch.db"
    brute_force_threshold: int = 5
    brute_force_window_seconds: int = 300


@lru_cache
def get_settings() -> Settings:
    return Settings()
