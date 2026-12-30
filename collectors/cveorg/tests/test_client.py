from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
import requests

from collectors.cveorg.client import CVEorgAPIClient, CVEorgAPIError

pytestmark = pytest.mark.unit
START = datetime(2024, 1, 1, tzinfo=timezone.utc)
END = datetime(2024, 1, 2, tzinfo=timezone.utc)


def make_response(records, total_pages=1, total_results=None, status=200):
    response = MagicMock()
    response.status_code = status
    response.headers = {"X-Request-ID": "test-id"}
    response.text = "error body"
    response.json.return_value = {
        "warnings": [],
        "pagination": {
            "totalResults": (len(records) if total_results is None else total_results),
            "totalPages": total_pages,
        },
        "records": records,
    }
    return response


class TestCVEorgAPIClient:
    def test_search_pages_through_all_results(self):
        client = CVEorgAPIClient()
        pages = [
            make_response([{"id": 1}, {"id": 2}], total_pages=2, total_results=3),
            make_response([{"id": 3}], total_pages=2, total_results=3),
        ]
        with patch.object(client.session, "post", side_effect=pages) as post:
            records = list(client.search(START, END))
        assert records == [{"id": 1}, {"id": 2}, {"id": 3}]
        assert post.call_count == 2
        assert post.call_args_list[0].kwargs["json"]["pageNumber"] == 1
        assert post.call_args_list[1].kwargs["json"]["pageNumber"] == 2
        sent = post.call_args_list[0].kwargs["json"]
        assert sent["lastModStartDate"] == "2024-01-01T00:00:00.000Z"
        assert sent["lastModEndDate"] == "2024-01-02T00:00:00.000Z"

    def test_search_fails_when_window_too_large(self):
        client = CVEorgAPIClient()
        response = make_response([], total_results=10_001)
        with patch.object(client.session, "post", return_value=response):
            with pytest.raises(CVEorgAPIError):
                list(client.search(START, END))

    def test_search_fails_on_http_error(self):
        client = CVEorgAPIClient()
        response = make_response([], status=500)
        with patch.object(client.session, "post", return_value=response):
            with pytest.raises(CVEorgAPIError):
                list(client.search(START, END))

    def test_search_fails_on_connection_error(self):
        client = CVEorgAPIClient()
        with patch.object(
            client.session, "post", side_effect=requests.ConnectionError("down")
        ):
            with pytest.raises(CVEorgAPIError):
                list(client.search(START, END))

    def test_is_ready_false_when_unreachable(self):
        client = CVEorgAPIClient()
        with patch.object(
            client.session, "get", side_effect=requests.ConnectionError("down")
        ):
            assert client.is_ready() is False

    def test_fetch_record_returns_record(self):
        client = CVEorgAPIClient()
        response = make_response([{"id": 1}])
        with patch.object(client.session, "post", return_value=response) as post:
            assert client.fetch_record("CVE-2024-0181") == {"id": 1}
        assert post.call_args.kwargs["json"]["cveIds"] == "CVE-2024-0181"

    def test_fetch_record_returns_none_when_missing(self):
        client = CVEorgAPIClient()
        response = make_response([])
        with patch.object(client.session, "post", return_value=response):
            assert client.fetch_record("CVE-2024-0181") is None
