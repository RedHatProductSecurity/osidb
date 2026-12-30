from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from osidb.helpers import get_env, get_env_date

# Switch to turn the collector on/off
CVEORG_COLLECTOR_ENABLED = get_env(
    "CVEORG_COLLECTOR_ENABLED", default="True", is_bool=True
)

CVEORG_START_DATE = get_env_date("CVEORG_START_DATE", default="2024-10-01")

KEYWORDS_CHECK_ENABLED = get_env("KEYWORDS_CHECK_ENABLED", default="True", is_bool=True)

CISA_ORG_ID = get_env("CISA_ORG_ID", default="134c704f-9b21-4f2e-91b3-4a467353bcc0")


class CVEorgAPISettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OSIDB_CVEORG_API_")
    base_url: str = "https://search.cve.org"
    page_size: int = Field(default=500, ge=1, le=500)
    overlap_minutes: int = Field(default=60, ge=0)


cveorg_api_settings = CVEorgAPISettings()
