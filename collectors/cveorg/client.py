from collections.abc import Iterator
from datetime import datetime, timezone

import requests
from celery.utils.log import get_task_logger
from django.conf import settings
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from collectors.cveorg.constants import cveorg_api_settings

logger = get_task_logger(__name__)

# the Search API only serves the first 10,000 results of a query
MAX_WINDOW = 10_000


class CVEorgAPIError(Exception):
    """Any failure talking to the CVE.org Search API"""


def _api_date(dt: datetime) -> str:
    """Format as 2024-01-01T00:00:00.000Z"""
    return (
        dt.astimezone(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


class CVEorgAPIClient:
    def __init__(self) -> None:
        self.base_url = cveorg_api_settings.base_url.rstrip("/")
        self.page_size = cveorg_api_settings.page_size
        self.max_window = (MAX_WINDOW // self.page_size) * self.page_size
        self.session = requests.Session()
        retry = Retry(
            total=5,
            backoff_factor=2,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["GET", "POST"],
        )
        self.session.mount("https://", HTTPAdapter(max_retries=retry))

    def is_ready(self) -> bool:
        """Outage check against the API's ready-check endpoint"""
        try:
            response = self.session.get(
                f"{self.base_url}/api/ready-check",
                timeout=settings.DEFAULT_REQUEST_TIMEOUT,
            )
            return bool(response.ok)
        except requests.RequestException:
            return False

    def _post_search(self, payload: dict) -> dict:
        try:
            response = self.session.post(
                f"{self.base_url}/search",
                json=payload,
                timeout=settings.DEFAULT_REQUEST_TIMEOUT,
            )
        except requests.RequestException as e:
            raise CVEorgAPIError(f"CVE.org API request failed: {e}") from e
        if response.status_code != 200:
            raise CVEorgAPIError(
                f"CVE.org API returned {response.status_code} "
                f"(request id {response.headers.get('X-Request-ID')}): "
                f"{response.text[:500]}"
            )
        try:
            data: dict = response.json()
            if not isinstance(data["pagination"], dict):
                raise TypeError("pagination is not an object")
            if not isinstance(data["records"], list):
                raise TypeError("records is not a list")
        except (ValueError, KeyError, TypeError) as e:
            raise CVEorgAPIError(f"unexpected CVE.org API response: {e}") from e
        return data

    def search(self, start: datetime, end: datetime) -> Iterator[dict]:
        """Yield every CVE record modified between start and end"""
        page = 1
        while True:
            payload = {
                "lastModStartDate": _api_date(start),
                "lastModEndDate": _api_date(end),
                "resultsPerPage": self.page_size,
                "pageNumber": page,
            }
            data = self._post_search(payload)
            pagination = data["pagination"]
            try:
                total_results = int(pagination["totalResults"])
                total_pages = int(pagination["totalPages"])
            except (KeyError, TypeError, ValueError) as e:
                raise CVEorgAPIError(f"unexpected CVE.org API pagination: {e}") from e
            if total_results > self.max_window:
                raise CVEorgAPIError(
                    f"{total_results} results exceed the {self.max_window} "
                    "result API limit, narrow the time window"
                )
            for warning in data.get("warnings", []):
                logger.warning("CVE.org API warning: %s", warning)
            yield from data["records"]
            if page >= total_pages:
                break
            page += 1

    def fetch_record(self, cve_id: str) -> dict | None:
        """Return the record of one CVE, or None if the API has none"""
        payload = {"cveIds": cve_id, "resultsPerPage": 1, "pageNumber": 1}
        records: list = self._post_search(payload)["records"]
        return records[0] if records else None
