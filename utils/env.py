import os
import threading
from typing import Optional


class EnvironmentConfig:
    """
    Singleton class to securely load and cache environment variables.
    Ensures sensitive keys are never logged or exposed.
    Provides thread-safe access to environment configuration.
    """

    _instance = None
    _lock = threading.Lock()

    def __new__(cls):
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super(EnvironmentConfig, cls).__new__(cls)
                    cls._instance._initialized = False
        return cls._instance

    def __init__(self):
        if self._initialized:
            return
        self._env_cache = {}
        self._initialized = True

    def _load_env_var(self, key: str, default: Optional[str] = None) -> Optional[str]:
        """
        Internal method to load an environment variable securely.
        Does not log or expose the value.
        Caches the value for subsequent calls.
        """
        if key in self._env_cache:
            return self._env_cache[key]

        value = os.getenv(key, default)
        if value is None:
            # Fail-safe: environment variable missing and no default provided
            # Raise an error to prevent silent failures
            raise EnvironmentError(f"Required environment variable '{key}' is not set and no default provided.")
        self._env_cache[key] = value
        return value

    def get(self, key: str, default: Optional[str] = None) -> Optional[str]:
        """
        Public method to get an environment variable value.
        Returns the cached value if available.
        """
        try:
            return self._load_env_var(key, default)
        except EnvironmentError:
            # For non-critical keys, return default if provided
            if default is not None:
                return default
            raise

    def get_openai_api_key(self) -> str:
        """
        Retrieve the OpenAI API key securely.
        Raises EnvironmentError if not set.
        """
        return self._load_env_var("OPENAI_API_KEY")


def safe_get_env_var(key: str, default: Optional[str] = None) -> Optional[str]:
    """
    Safely get an environment variable without logging or exposing its value.
    Returns the default if the variable is not set.
    """
    try:
        return EnvironmentConfig().get(key, default)
    except EnvironmentError:
        return default


def get_openai_api_key() -> str:
    """
    Securely retrieve the OpenAI API key from environment variables.
    Raises EnvironmentError if the key is missing.
    """
    return EnvironmentConfig().get_openai_api_key()