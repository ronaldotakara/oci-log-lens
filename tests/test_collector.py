import unittest
from datetime import datetime, timezone

from oci_log_lens.collector import (
    build_search_query,
    collection_window,
    deduplicate,
    redact_url,
    search_all_pages,
)


class FakeResponse:
    def __init__(self, results, next_page=None):
        self.data = type("Data", (), {"results": results})()
        self.headers = {"opc-next-page": next_page} if next_page else {}


class FakeClient:
    def __init__(self):
        self.calls = []

    def search_logs(self, search_logs_details, limit, page):
        self.calls.append((search_logs_details, limit, page))
        if page is None:
            return FakeResponse([{"id": 1}, {"id": 2}], next_page="pagina-2")
        return FakeResponse([{"id": 3}])


class CollectorTest(unittest.TestCase):
    def test_build_search_query(self):
        query = build_search_query("ocid1.compartment", "ocid1.loggroup", "ocid1.log")
        self.assertEqual(
            query,
            'search "ocid1.compartment/ocid1.loggroup/ocid1.log" | sort by datetime asc',
        )

    def test_collection_window_uses_overlap(self):
        last = datetime(2026, 12, 14, 22, 0, tzinfo=timezone.utc)
        now = datetime(2026, 12, 14, 22, 15, tzinfo=timezone.utc)
        start, end = collection_window(last, now=now, overlap_minutes=2)
        self.assertEqual(start, datetime(2026, 12, 14, 21, 58, tzinfo=timezone.utc))
        self.assertEqual(end, now)

    def test_redact_url(self):
        self.assertEqual(
            redact_url("/login?token=abc&next=/admin&password=segredo"),
            "/login?token=%5BREDACTED%5D&next=%2Fadmin&password=%5BREDACTED%5D",
        )

    def test_deduplicate(self):
        events = [{"id": "a"}, {"id": "a"}, {"id": "b"}]
        self.assertEqual(deduplicate(events), [{"id": "a"}, {"id": "b"}])

    def test_search_all_pages(self):
        client = FakeClient()
        results = search_all_pages(client, object(), page_limit=2)
        self.assertEqual([item["id"] for item in results], [1, 2, 3])
        self.assertEqual(len(client.calls), 2)


if __name__ == "__main__":
    unittest.main()
