import unittest
from datetime import datetime, timezone

from types import SimpleNamespace

from oci_log_lens.collector import (
    build_search_query,
    classify_source,
    collection_window,
    deduplicate,
    normalize_raw_event,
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

    def test_deduplicate_keeps_repeated_requests_without_id(self):
        # Polling/health check: mesmo segundo, IP, caminho e status são
        # requisições distintas, não duplicatas.
        event = {
            "timestamp": "2026-12-16T17:13:48Z",
            "source": "waf",
            "client_ip": "203.0.113.10",
            "method": "GET",
            "path": "/api/status",
            "status": 200,
        }
        self.assertEqual(len(deduplicate([dict(event), dict(event), dict(event)])), 3)

    def test_classify_and_normalize_waf_event(self):
        log = SimpleNamespace(
            display_name="waf-production",
            log_type="SERVICE",
            configuration=SimpleNamespace(
                source=SimpleNamespace(service="waf", category="access", resource="")
            ),
        )
        self.assertEqual(classify_source(log), "waf")

        event = normalize_raw_event(
            "waf",
            {
                "data": {
                    "clientAddr": "203.0.113.10",
                    "request": "GET /login?token=secret HTTP/1.1",
                    "status": 403,
                    "action": "BLOCK",
                    "destinationPort": 443,
                }
            },
        )
        self.assertEqual(event["client_ip"], "203.0.113.10")
        self.assertEqual(event["path"], "/login?token=%5BREDACTED%5D")
        self.assertEqual(event["action"], "BLOCK")

    def test_normalize_unwraps_log_content_json_message(self):
        # Formato real diagnosticado em 2026-12-16: payload dentro de
        # data.logContent.data.message, não na raiz do resultado.
        import json as _json

        event = normalize_raw_event(
            "waf",
            {
                "data": {
                    "datetime": 1765900000000,
                    "logContent": {
                        "id": "evento-1",
                        "time": "2026-12-16T17:13:48Z",
                        "data": {
                            "level": "INFO",
                            "messageType": "exemplo",
                            "message": _json.dumps(
                                {
                                    "action": "BLOCK",
                                    "status": 403,
                                    "method": "POST",
                                    "clientAddr": "203.0.113.10",
                                    "request": "POST /login HTTP/1.1",
                                }
                            ),
                        },
                    },
                }
            },
        )
        self.assertEqual(event["id"], "evento-1")
        self.assertEqual(event["action"], "BLOCK")
        self.assertEqual(event["status"], 403)
        self.assertEqual(event["method"], "POST")
        self.assertEqual(event["client_ip"], "203.0.113.10")

    def test_normalize_unwraps_log_content_key_value_message(self):
        event = normalize_raw_event(
            "waf",
            {
                "data": {
                    "logContent": {
                        "id": "evento-2",
                        "data": {
                            "level": "INFO",
                            "message": "action=DETECT status=200 method=GET",
                        },
                    }
                }
            },
        )
        self.assertEqual(event["action"], "DETECT")
        self.assertEqual(event["status"], 200)

    def test_normalize_real_waf_structure(self):
        # Estrutura diagnosticada em 2026-12-16 nas fontes de tráfego.
        event = normalize_raw_event(
            "waf",
            {
                "data": {
                    "datetime": 1765900000000,
                    "logContent": {
                        "id": "evento-waf-1",
                        "time": "2026-12-16T18:11:55Z",
                        "data": {
                            "action": "ALLOW",
                            "backendStatusCode": "200",
                            "clientAddr": "203.0.113.10",
                            "countryCode": "BR",
                            "host": "exemplo.invalido",
                            "listenerPort": "443",
                            "request": {
                                "agent": "Mozilla/5.0",
                                "cookie": "sessao=segredo-que-nao-pode-vazar",
                                "method": "POST",
                                "path": "/login?token=segredo",
                                "referrer": "https://exemplo.invalido/",
                                "time": "0.042",
                            },
                            "requestAccessControl": {"matchedRules": "regra1"},
                            "response": {"code": "200", "size": "512", "backendTime": "0.030"},
                            "timestamp": "2026-12-16T18:11:55Z",
                        },
                    },
                }
            },
        )
        self.assertEqual(event["action"], "ALLOW")
        self.assertEqual(event["status"], 200)
        self.assertEqual(event["backend_status"], 200)
        self.assertEqual(event["destination_port"], 443)
        self.assertEqual(event["method"], "POST")
        self.assertEqual(event["client_ip"], "203.0.113.10")
        self.assertEqual(event["country"], "BR")
        self.assertEqual(event["user_agent"], "Mozilla/5.0")
        self.assertEqual(event["rule"], "regra1")
        self.assertEqual(event["bytes"], 512)
        self.assertAlmostEqual(event["latency_ms"], 42.0)
        serialized = str(event)
        self.assertNotIn("segredo-que-nao-pode-vazar", serialized)
        self.assertNotIn("exemplo.invalido", serialized)

    def test_connector_run_log_is_not_waf_traffic(self):
        log = SimpleNamespace(
            display_name="waf-connector-run-log",
            log_type="SERVICE",
            configuration=SimpleNamespace(
                source=SimpleNamespace(service="serviceconnector", category="run", resource="")
            ),
        )
        self.assertEqual(classify_source(log), "other")

        runlog = SimpleNamespace(
            display_name="waf-alguma-coisa_runlog",
            log_type="SERVICE",
            configuration=SimpleNamespace(
                source=SimpleNamespace(service="waf", category="run", resource="")
            ),
        )
        self.assertEqual(classify_source(runlog), "other")

    def test_search_all_pages(self):
        client = FakeClient()
        results = search_all_pages(client, object(), page_limit=2)
        self.assertEqual([item["id"] for item in results], [1, 2, 3])
        self.assertEqual(len(client.calls), 2)

    def test_search_all_pages_transform_and_sampling(self):
        client = FakeClient()
        seen = {"n": 0}

        def convert(item):
            seen["n"] += 1
            return item["id"] * 10 if seen["n"] % 2 == 1 else None

        results = search_all_pages(client, object(), page_limit=2, transform=convert)
        self.assertEqual(results, [10, 30])

    def test_search_all_pages_reports_progress(self):
        client = FakeClient()
        calls = []
        search_all_pages(
            client,
            object(),
            page_limit=2,
            progress=lambda raw, kept: calls.append((raw, kept)),
            progress_every_pages=1,
        )
        self.assertEqual(calls, [(2, 2), (3, 3)])

    def test_search_all_pages_truncates_instead_of_aborting(self):
        client = FakeClient()
        results = search_all_pages(client, object(), page_limit=2, max_events=2)
        self.assertEqual([item["id"] for item in results], [1, 2])


if __name__ == "__main__":
    unittest.main()
