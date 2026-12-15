from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SENSITIVE_PARAMS = {"token", "password", "senha", "secret", "api_key", "apikey", "authorization", "auth"}


def build_search_query(compartment_ocid: str, log_group_ocid: str, log_ocid: str) -> str:
    """Monta a consulta de uma fonte específica do OCI Logging."""
    for value in (compartment_ocid, log_group_ocid, log_ocid):
        if not value or '"' in value or "\n" in value:
            raise ValueError("OCID inválido para consulta de logs")
    return f'search "{compartment_ocid}/{log_group_ocid}/{log_ocid}" | sort by datetime asc'


def collection_window(
    last_successful_end: datetime | None,
    *,
    now: datetime | None = None,
    window_minutes: int = 15,
    overlap_minutes: int = 2,
) -> tuple[datetime, datetime]:
    """Calcula a janela UTC com sobreposição para tolerar atraso de ingestão."""
    end = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if last_successful_end is None:
        start = end - timedelta(minutes=window_minutes)
    else:
        start = last_successful_end.astimezone(timezone.utc) - timedelta(minutes=overlap_minutes)
    if start >= end:
        start = end - timedelta(minutes=window_minutes)
    return start, end


def redact_url(value: str) -> str:
    """Remove valores de parâmetros sensíveis mantendo o caminho para análise."""
    parts = urlsplit(value)
    query = [
        (key, "[REDACTED]" if key.lower() in SENSITIVE_PARAMS else item)
        for key, item in parse_qsl(parts.query, keep_blank_values=True)
    ]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))


def event_identity(event: dict[str, Any]) -> str:
    """Identidade estável para deduplicar coletas sobrepostas."""
    explicit_id = event.get("id") or event.get("log_id") or event.get("event_id")
    if explicit_id:
        return f"id:{explicit_id}"
    stable = {
        key: event.get(key)
        for key in (
            "timestamp",
            "source",
            "client_ip",
            "method",
            "path",
            "status",
            "backend_status",
            "destination_port",
            "action",
        )
    }
    payload = json.dumps(stable, sort_keys=True, ensure_ascii=False, default=str)
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def deduplicate(events: Iterable[dict[str, Any]], seen: set[str] | None = None) -> list[dict[str, Any]]:
    known = set(seen or set())
    unique: list[dict[str, Any]] = []
    for event in events:
        identity = event_identity(event)
        if identity in known:
            continue
        known.add(identity)
        unique.append(event)
    return unique


def search_all_pages(client: Any, search_details: Any, *, page_limit: int = 1000, max_events: int = 50000) -> list[Any]:
    """
    Pagina SearchLogs sem acoplar os testes ao SDK da OCI.

    O cliente real é oci.loggingsearch.LogSearchClient. A função apenas
    orquestra limit/page e falha explicitamente se o teto for atingido.
    """
    results: list[Any] = []
    page: str | None = None

    while True:
        response = client.search_logs(
            search_logs_details=search_details,
            limit=page_limit,
            page=page,
        )
        data = getattr(response, "data", response)
        items = getattr(data, "results", None)
        if items is None and isinstance(data, dict):
            items = data.get("results", [])
        items = list(items or [])
        results.extend(items)

        if len(results) > max_events:
            raise RuntimeError(
                f"Coleta excedeu o teto de {max_events} eventos; reduza a janela ou aumente o limite conscientemente"
            )

        headers = getattr(response, "headers", {}) or {}
        page = headers.get("opc-next-page") or getattr(data, "opc_next_page", None)
        if not page:
            return results


def contains_placeholder(value: str) -> bool:
    return bool(re.search(r"SUBSTITUIR|example|placeholder", value, re.I))
