"""Settings, read from the environment."""

from functools import lru_cache
from pathlib import Path

from pydantic import SecretStr
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    neo4j_uri: str = "bolt://localhost:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: SecretStr = SecretStr("")
    gemini_api_key: SecretStr = SecretStr("")
    groq_api_key: SecretStr = SecretStr("")
    # Tried in order. Flash-Lite is first: it is fast and has the larger free quota.
    gemini_models: list[str] = ["gemini-3.5-flash-lite", "gemini-3.6-flash"]
    groq_models: list[str] = ["openai/gpt-oss-120b", "openai/gpt-oss-20b", "qwen/qwen3.8-27b"]
    searxng_url: str = ""
    # Names in the address bar under which the app may be used.
    allowed_hosts: list[str] = ["localhost", "127.0.0.1", "::1"]
    static_dir: Path = Path("static")
    data_dir: Path = Path("data")
    embedder: Path = Path("embedder")  # folder with the ONNX model, filled by the Dockerfile


@lru_cache
def get_settings() -> Settings:
    return Settings()
