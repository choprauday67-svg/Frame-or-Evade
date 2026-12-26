"""All settings come from the environment. See .env.example for what each one means."""

from functools import lru_cache
from pathlib import Path
from typing import Self

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL

from app.core.enums import PipelineConfig


class Settings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore", frozen=True)

    app_env: str = "development"
    log_level: str = "INFO"
    cors_origins: str = ""
    operator_api_token: SecretStr

    pipeline_config: PipelineConfig = PipelineConfig.LLM_ORIGIN_BOUND_FULL
    allow_insecure_configs: bool = False
    # Lets operators launch scenarios, also under weaker configurations, and reset devices
    demo_mode: bool = False
    simulator_url: str = "http://simulator:8100"
    # Holds experiments/ and simulator/ for POST /experiments/run
    benchmark_dir: Path = Path("/bench")

    postgres_host: str
    postgres_port: int
    postgres_db: str
    postgres_user: str
    postgres_password: SecretStr

    mqtt_host: str
    mqtt_port: int
    mqtt_topic_prefix: str
    mqtt_client_id: str
    mqtt_ca_cert_path: Path
    mqtt_client_cert_path: Path
    mqtt_client_key_path: Path

    step_ca_url: str
    step_ca_provisioner: str
    step_ca_provisioner_password: SecretStr
    renew_window_hours: float = Field(gt=0)
    renew_token_ttl_seconds: int = Field(gt=0)

    device_list_path: Path
    max_clock_skew_seconds: int = Field(ge=0)
    max_report_age_seconds: int = Field(gt=0)
    max_payload_bytes: int = Field(gt=0)
    max_free_text_chars: int = Field(gt=0)
    command_signing_key_path: Path

    ollama_base_url: str
    ollama_model: str
    llm_temperature: float
    llm_seed: int
    llm_num_ctx: int = Field(gt=0)
    llm_timeout_seconds: float = Field(gt=0)
    llm_mock_mode: bool = False

    risk_weight_rules: float = Field(ge=0, le=1)
    risk_weight_ml: float = Field(ge=0, le=1)
    risk_weight_semantic: float = Field(ge=0, le=1)
    ml_model_path: Path
    subject_telemetry_max_age_seconds: int = Field(gt=0)
    history_report_count: int = Field(gt=0)
    anomaly_low_threshold: float = Field(ge=0, le=1)
    anomaly_high_threshold: float = Field(ge=0, le=1)

    risk_threshold_low: float = Field(ge=0, le=1)
    risk_threshold_high: float = Field(ge=0, le=1)
    detector_high_threshold: float = Field(gt=0, le=1)
    approval_expiry_hours: float = Field(gt=0)

    @model_validator(mode="after")
    def _check(self) -> Self:
        total = self.risk_weight_rules + self.risk_weight_ml + self.risk_weight_semantic
        if abs(total - 1.0) > 1e-9:
            raise ValueError(f"risk weights must sum to 1.0, got {total}")
        if not self.risk_threshold_low < self.risk_threshold_high:
            raise ValueError("RISK_THRESHOLD_LOW must be below RISK_THRESHOLD_HIGH")
        if not self.anomaly_low_threshold < self.anomaly_high_threshold:
            raise ValueError("ANOMALY_LOW_THRESHOLD must be below ANOMALY_HIGH_THRESHOLD")
        if (
            self.pipeline_config is not PipelineConfig.LLM_ORIGIN_BOUND_FULL
            and not self.allow_insecure_configs
        ):
            raise ValueError(
                f"{self.pipeline_config} is insecure by design: set ALLOW_INSECURE_CONFIGS=true"
            )
        for name in ("operator_api_token", "postgres_password", "step_ca_provisioner_password"):
            if getattr(self, name).get_secret_value() in ("", "CHANGE_ME"):
                raise ValueError(f"{name.upper()} is not set")
        return self

    @property
    def database_url(self) -> URL:
        return URL.create(
            "postgresql+asyncpg",
            username=self.postgres_user,
            password=self.postgres_password.get_secret_value(),
            host=self.postgres_host,
            port=self.postgres_port,
            database=self.postgres_db,
        )

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
