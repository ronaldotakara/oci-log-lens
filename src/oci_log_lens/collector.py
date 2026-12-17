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
    """Remove apenas duplicatas com ID explícito.

    Requisições legítimas repetidas (polling de API, health check, NAT
    compartilhado) podem ter mesmo segundo, IP, caminho e status. Sem ID
    explícito, tratá-las como duplicata distorce o volume real — numa
    coleta WAF real de 5 minutos isso apagou 43% dos eventos.
    """
    known = set(seen or set())
    unique: list[dict[str, Any]] = []
    for event in events:
        explicit_id = event.get("id") or event.get("log_id") or event.get("event_id")
        if explicit_id:
            identity = f"id:{explicit_id}"
            if identity in known:
                continue
            known.add(identity)
        unique.append(event)
    return unique


def search_all_pages(
    client: Any,
    search_details: Any,
    *,
    page_limit: int = 1000,
    max_events: int = 50000,
    transform: Any = None,
    progress: Any = None,
    progress_every_pages: int = 20,
) -> list[Any]:
    """
    Pagina SearchLogs sem acoplar os testes ao SDK da OCI.

    O cliente real é oci.loggingsearch.LogSearchClient. Se o teto for
    atingido, trunca e avisa em vez de abortar a coleta inteira — uma
    fonte WAF de alto volume não pode derrubar as demais.

    Com transform, cada página é convertida e descartada na hora:
    o evento bruto do WAF carrega cookie de sessão de vários KB, e
    acumular centenas de milhares deles estoura a memória. Transform
    pode devolver None para descartar o evento (amostragem).
    """
    results: list[Any] = []
    raw_seen = 0
    pages_seen = 0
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
        raw_seen += len(items)
        pages_seen += 1
        if transform is None:
            results.extend(items)
        else:
            for item in items:
                converted = transform(item)
                if converted is not None:
                    results.append(converted)

        # Janela longa em fonte de alto volume são centenas de páginas;
        # sem progresso, a coleta parece travada no terminal.
        if progress is not None and pages_seen % progress_every_pages == 0:
            progress(raw_seen, len(results))

        if raw_seen > max_events:
            import sys

            print(
                f"Aviso: fonte truncada no teto de {max_events} eventos; "
                "reduza a janela para cobertura completa desta fonte.",
                file=sys.stderr,
            )
            return results if transform is not None else results[:max_events]

        headers = getattr(response, "headers", {}) or {}
        page = headers.get("opc-next-page") or getattr(data, "opc_next_page", None)
        if not page:
            return results


def contains_placeholder(value: str) -> bool:
    return bool(re.search(r"SUBSTITUIR|example|placeholder", value, re.I))


def _get(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def classify_source(log: Any) -> str:
    """Classify an OCI log object from its type, source and display name."""
    configuration = _get(log, "configuration", {}) or {}
    source = _get(configuration, "source", {}) or {}
    text = " ".join(
        str(value or "")
        for value in (
            _get(log, "display_name"),
            _get(log, "log_type"),
            _get(source, "service"),
            _get(source, "category"),
            _get(source, "resource"),
        )
    ).lower()
    # Logs de execução do Service Connector (CONNECTOR_RUN_STARTED/
    # COMPLETED) costumam ter "waf" no nome por encaminharem logs do
    # WAF, mas não são tráfego: não classificar como WAF.
    service_text = " ".join(
        str(value or "")
        for value in (_get(source, "service"), _get(source, "category"))
    ).lower()
    display_name = str(_get(log, "display_name") or "").lower()
    if (
        "connector" in service_text
        or "connector" in display_name
        or "runlog" in display_name.replace("-", "").replace("_", "")
    ):
        return "other"
    if "waf" in text or "web-application-firewall" in text:
        return "waf"
    if "flow" in text or "vcn" in text:
        return "vcn_flow"
    if "load" in text and "error" in text:
        return "load_balancer_error"
    if "load" in text or "loadbalancer" in text or "load-balancer" in text:
        return "load_balancer_access"
    return "other"


def _all_sdk_results(call: Any, *args: Any, **kwargs: Any) -> list[Any]:
    import oci  # type: ignore

    return list(oci.pagination.list_call_get_all_results(call, *args, **kwargs).data or [])


def discover_sources(management_client: Any, compartment_ocid: str) -> list[dict[str, Any]]:
    """Discover enabled log objects in one compartment without changing OCI."""
    sources: list[dict[str, Any]] = []
    log_groups = _all_sdk_results(
        management_client.list_log_groups,
        compartment_id=compartment_ocid,
    )
    for group in log_groups:
        if str(_get(group, "lifecycle_state", "ACTIVE")).upper() != "ACTIVE":
            continue
        group_id = str(_get(group, "id", "") or "")
        if not group_id:
            continue
        logs = _all_sdk_results(management_client.list_logs, log_group_id=group_id)
        for log in logs:
            if not bool(_get(log, "is_enabled", True)):
                continue
            if str(_get(log, "lifecycle_state", "ACTIVE")).upper() != "ACTIVE":
                continue
            log_id = str(_get(log, "id", "") or "")
            if not log_id:
                continue
            sources.append(
                {
                    "name": str(_get(log, "display_name", "log") or "log"),
                    "type": classify_source(log),
                    "log_group_ocid": group_id,
                    "log_ocid": log_id,
                }
            )
    return sources


def _parse_message_payload(message: Any) -> dict[str, Any]:
    """Extrai campos de logContent.data.message (JSON ou chave=valor)."""
    if isinstance(message, dict):
        return dict(message)
    if not isinstance(message, str):
        return {}
    try:
        parsed = json.loads(message)
    except ValueError:
        parsed = None
    if isinstance(parsed, dict):
        return parsed
    pairs = re.findall(r'([A-Za-z_][A-Za-z0-9_.-]*)=("[^"]*"|\S+)', message)
    return {key: value.strip('"') for key, value in pairs}


def _unwrap_log_content(merged: dict[str, Any]) -> dict[str, Any]:
    """Desembrulha data.logContent, formato real do OCI Logging Search.

    O payload fica em logContent.data (level/message/messageType) e os
    campos do evento podem vir dentro de message como JSON ou
    chave=valor. Sem desembrulhar, ação/status/método caem em padrão.
    """
    log_content = merged.get("logContent")
    if not isinstance(log_content, dict):
        return merged
    result = {key: value for key, value in merged.items() if key != "logContent"}
    if log_content.get("id") and not result.get("id"):
        result["id"] = log_content["id"]
    if log_content.get("time") and not result.get("time"):
        result["time"] = log_content["time"]
    inner = log_content.get("data")
    if isinstance(inner, dict):
        for key, value in inner.items():
            if key != "message" and key not in result:
                result[key] = value
        for key, value in _parse_message_payload(inner.get("message")).items():
            if key not in result:
                result[key] = value
    return result


def _flatten_raw_event(raw: Any) -> dict[str, Any]:
    """Extract the event payload from OCI Logging Search result shapes."""
    if isinstance(raw, dict):
        data = raw.get("data")
        if isinstance(data, dict):
            merged = dict(data)
            for key in ("id", "datetime", "time", "timestamp"):
                if key in raw and key not in merged:
                    merged[key] = raw[key]
            return _unwrap_log_content(merged)
        return _unwrap_log_content(dict(raw))

    data = _get(raw, "data")
    if isinstance(data, dict):
        merged = dict(data)
    elif data is not None:
        merged = {
            key: _get(data, key)
            for key in dir(data)
            if not key.startswith("_") and not callable(_get(data, key))
        }
    else:
        merged = {}
    for key in ("id", "datetime", "time", "timestamp"):
        value = _get(raw, key)
        if value is not None and key not in merged:
            merged[key] = value
    return _unwrap_log_content(merged)


def _first_value(data: dict[str, Any], *keys: str, default: Any = "") -> Any:
    for key in keys:
        value = data.get(key)
        if value not in (None, ""):
            return value
    # OCI fields are not perfectly consistent across services; try a
    # case/underscore-insensitive match before giving up.
    normalized = {re.sub(r"[^a-z0-9]", "", key.lower()): value for key, value in data.items()}
    for key in keys:
        value = normalized.get(re.sub(r"[^a-z0-9]", "", key.lower()))
        if value not in (None, ""):
            return value
    return default


def _to_int(value: Any, default: int = 0) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _to_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def normalize_raw_event(source_type: str, raw: Any) -> dict[str, Any]:
    data = _flatten_raw_event(raw)
    # Formato real do WAF OCI (diagnosticado em 2026-12-16):
    # logContent.data traz action/clientAddr/backendStatusCode e objetos
    # aninhados request{method,path,agent,cookie,...} e
    # response{code,size,backendTime}. Cookie, referrer e host NUNCA
    # são copiados para o evento normalizado.
    nested_request = data.get("request") if isinstance(data.get("request"), dict) else {}
    nested_response = data.get("response") if isinstance(data.get("response"), dict) else {}
    access_control = (
        data.get("requestAccessControl")
        if isinstance(data.get("requestAccessControl"), dict)
        else {}
    )
    protection = (
        data.get("requestProtection")
        if isinstance(data.get("requestProtection"), dict)
        else {}
    )
    request = _first_value(
        data,
        "path",
        "request_path",
        "requestPath",
        "url",
        "request_url",
        "requestUrl",
        "request",
        default="/",
    )
    if isinstance(request, dict):
        request = request.get("path") or request.get("url") or "/"
    path = redact_url(str(request or "/"))
    # A request line can contain a method and protocol around the path.
    parts = path.split()
    if len(parts) >= 2 and parts[0].isupper() and parts[1].startswith("/"):
        path = parts[1]

    timestamp = _first_value(
        data, "timestamp", "datetime", "time", "timeObserved", "event_time", default=""
    )
    return {
        "id": str(_first_value(data, "id", "log_id", "event_id", default="") or ""),
        "timestamp": timestamp.isoformat() if hasattr(timestamp, "isoformat") else str(timestamp),
        "source": source_type,
        "client_ip": str(
            _first_value(
                data,
                "client_ip",
                "clientAddr",
                "client_address",
                "sourceAddress",
                "source_address",
                "srcaddr",
                "clientAdd",
                default="desconhecido",
            )
        ),
        "country": str(
            _first_value(data, "country", "country_code", "countryCode", "country_name", default="??")
        ),
        "method": str(
            _first_value(data, "method", "http_method", "httpMethod", default="")
            or nested_request.get("method")
            or "GET"
        ).upper(),
        "path": path,
        "status": _to_int(
            _first_value(
                data,
                "status",
                "status_code",
                "response_code",
                "responseCode",
                "lbStatusCode",
                default=nested_response.get("code", 0),
            )
        ),
        "backend_status": _to_int(
            _first_value(
                data, "backend_status", "backendStatusCode", "backend_status_code", default=0
            )
        ),
        "destination_port": _to_int(
            _first_value(
                data,
                "destination_port",
                "destinationPort",
                "dstport",
                "dest_port",
                "listenerPort",
                "port",
                default=0,
            )
        ),
        "user_agent": str(
            _first_value(data, "user_agent", "userAgent", default="")
            or nested_request.get("agent")
            or ""
        ),
        "action": str(
            _first_value(data, "action", "waf_action", "decision", "flow_action", default="")
        ).upper(),
        "rule": str(
            _first_value(
                data, "rule", "matched_rule", "matchedRule", "protection_rule_key", default=""
            )
            or protection.get("matchedRules")
            or access_control.get("matchedRules")
            or ""
        ),
        "bytes": _to_int(
            _first_value(
                data,
                "bytes",
                "bytes_sent",
                "bytesSent",
                "byte_count",
                default=nested_response.get("size", 0),
            )
        ),
        # request.time do WAF vem em segundos (texto curto); converte p/ ms.
        "latency_ms": _to_float(
            _first_value(
                data, "latency_ms", "response_time_ms", "request_time_ms", "latency", default=0
            )
        )
        or _to_float(nested_request.get("time")) * 1000,
    }


def collect_source_events(
    search_client: Any,
    compartment_ocid: str,
    source: dict[str, Any],
    *,
    start: datetime,
    end: datetime,
    page_limit: int = 1000,
    max_events: int = 50000,
    sample_every: int = 1,
) -> list[dict[str, Any]]:
    import oci  # type: ignore

    details = oci.loggingsearch.models.SearchLogsDetails(
        time_start=start,
        time_end=end,
        search_query=build_search_query(
            compartment_ocid,
            str(source["log_group_ocid"]),
            str(source["log_ocid"]),
        ),
        is_return_field_info=False,
    )
    counter = {"seen": 0}

    def convert(raw: Any) -> dict[str, Any] | None:
        counter["seen"] += 1
        if sample_every > 1 and (counter["seen"] - 1) % sample_every != 0:
            return None
        return normalize_raw_event(str(source["type"]), raw)

    def report_progress(raw_seen: int, kept: int) -> None:
        print(
            f"  ... {source['type']}: {raw_seen} eventos lidos, {kept} mantidos",
            flush=True,
        )

    return search_all_pages(
        search_client,
        details,
        page_limit=page_limit,
        max_events=max_events,
        transform=convert,
        progress=report_progress,
    )


def main() -> int:
    import argparse
    import os
    from collections import Counter
    from pathlib import Path

    parser = argparse.ArgumentParser(
        description="Descobre e coleta logs OCI somente leitura para o OCI Log Lens."
    )
    parser.add_argument(
        "--compartment-id",
        default=os.environ.get("OCI_LOG_LENS_COMPARTMENT_ID"),
        help="OCID do compartimento (ou variável OCI_LOG_LENS_COMPARTMENT_ID)",
    )
    parser.add_argument("--profile", default="DEFAULT")
    parser.add_argument("--config-file", default="~/.oci/config")
    parser.add_argument("--window-minutes", type=int, default=60)
    parser.add_argument("--page-limit", type=int, default=1000)
    parser.add_argument("--max-events", type=int, default=50000)
    parser.add_argument("--output-dir", type=Path, default=Path.home() / "oci-log-lens-data")
    parser.add_argument("--discover-only", action="store_true")
    parser.add_argument(
        "--source-type",
        choices=["waf", "load_balancer_access", "load_balancer_error", "vcn_flow", "other"],
        help="Coleta somente um tipo de fonte, por exemplo waf.",
    )
    parser.add_argument(
        "--include-other",
        action="store_true",
        help="Coleta também logs que não foram classificados como WAF, LB ou flow.",
    )
    parser.add_argument(
        "--source-index",
        type=int,
        default=0,
        help="Coleta só a fonte N da lista numerada do tipo escolhido (0 = todas).",
    )
    parser.add_argument(
        "--choose-source",
        action="store_true",
        help="Mostra a lista numerada e pede o número da fonte no terminal.",
    )
    parser.add_argument(
        "--sample-every",
        type=int,
        default=1,
        help="Mantém 1 a cada N eventos (janelas longas em fonte de alto volume).",
    )
    args = parser.parse_args()

    if not args.compartment_id:
        parser.error("informe --compartment-id ou defina OCI_LOG_LENS_COMPARTMENT_ID")

    try:
        import oci  # type: ignore
    except ImportError as exc:
        raise SystemExit("OCI SDK não instalado. Execute: py -3 -m pip install oci") from exc

    config = oci.config.from_file(
        file_location=str(Path(args.config_file).expanduser()),
        profile_name=args.profile,
    )
    management = oci.logging.LoggingManagementClient(config)
    sources = discover_sources(management, args.compartment_id)
    counts = Counter(source["type"] for source in sources)
    print(f"Fontes de log habilitadas encontradas: {len(sources)}")
    for source_type in sorted(counts):
        print(f"- {source_type}: {counts[source_type]}")

    args.output_dir.mkdir(parents=True, exist_ok=True)
    discovery_file = args.output_dir / "sources.local.json"
    discovery_file.write_text(
        json.dumps(
            {"compartment_ocid": args.compartment_id, "sources": sources},
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"Inventário local de fontes: {discovery_file}")

    relevant = {"waf", "load_balancer_access", "load_balancer_error", "vcn_flow"}
    if args.source_type:
        selected = [source for source in sources if source["type"] == args.source_type]
    else:
        selected = [source for source in sources if args.include_other or source["type"] in relevant]
    if not selected:
        wanted = args.source_type or "WAF, Load Balancer ou VCN Flow"
        print(f"Nenhuma fonte {wanted} foi encontrada neste compartimento.")
        print("Verifique se os logs estão habilitados ou rode novamente com --include-other.")
        return 2

    # Lista numerada só no terminal local: o nome ajuda a escolher a
    # fonte, mas não deve ser colado em conversa nem publicado.
    print("Fontes selecionadas (nome só local, não compartilhe):")
    for index, source in enumerate(selected, start=1):
        print(f"  {index}. [{source['type']}] {source['name']}")
    if args.choose_source and not args.source_index and not args.discover_only:
        answer = input("Escolha o número da fonte (Enter = todas): ").strip()
        if answer:
            try:
                args.source_index = int(answer)
            except ValueError:
                print("Resposta inválida; coletando todas as fontes.")
    if args.source_index:
        if not 1 <= args.source_index <= len(selected):
            print(f"Índice {args.source_index} fora da lista (1..{len(selected)}).")
            return 2
        selected = [selected[args.source_index - 1]]
        print(f"Coletando somente a fonte {args.source_index}.")
    if args.sample_every > 1:
        print(f"Amostragem: mantendo 1 a cada {args.sample_every} eventos.")

    if args.discover_only:
        return 0

    start, end = collection_window(None, window_minutes=args.window_minutes, overlap_minutes=0)
    search_client = oci.loggingsearch.LogSearchClient(config)
    events: list[dict[str, Any]] = []
    for source in selected:
        collected = collect_source_events(
            search_client,
            args.compartment_id,
            source,
            start=start,
            end=end,
            page_limit=args.page_limit,
            max_events=args.max_events,
            sample_every=args.sample_every,
        )
        print(f"{source['type']}: {len(collected)} eventos")
        events.extend(collected)

    raw_total = len(events)
    events = deduplicate(events)
    stamp = end.strftime("%Y%m%d-%H%M%S")
    events_file = args.output_dir / f"events-{stamp}.jsonl"
    dashboard_file = args.output_dir / f"dashboard-{stamp}.html"
    summary_file = args.output_dir / f"summary-{stamp}.md"
    events_file.write_text(
        "\n".join(json.dumps(event, ensure_ascii=False) for event in events),
        encoding="utf-8",
    )

    from .analyzer import analyze_events, render_dashboard, render_markdown

    result = analyze_events(events)
    note = ""
    if args.sample_every > 1:
        estimated = result["total"] * args.sample_every
        note = (
            f"Amostra de 1 a cada {args.sample_every} eventos: as contagens "
            f"abaixo são da amostra (total real estimado: ~{estimated}). "
            "Taxas e distribuições são representativas; IPs únicos e "
            "eventos raros ficam subestimados."
        )
        print(note)
    dashboard_file.write_text(render_dashboard(result, note=note), encoding="utf-8")
    summary_file.write_text(render_markdown(result, note=note), encoding="utf-8")

    print(f"Eventos coletados: {raw_total}")
    print(f"Duplicatas removidas (mesmo ID): {raw_total - len(events)}")
    print(f"Eventos únicos: {result['total']}")
    # Diagnóstico de mapeamento: só contagens, nenhum dado real.
    # Se ação/status vierem vazios em massa, o formato do log mudou e o
    # normalizador precisa de ajuste antes de confiar nos zeros.
    actions = Counter(str(event.get("action") or "(vazia)") for event in events)
    statuses = Counter(str(event.get("status") or "(sem status)") for event in events)
    print("Ações: " + ", ".join(f"{name}={count}" for name, count in actions.most_common()))
    print("Status: " + ", ".join(f"{name}={count}" for name, count in statuses.most_common(8)))
    print(f"Path raiz (/): {sum(1 for event in events if event.get('path') == '/')}")
    print(f"IP desconhecido: {sum(1 for event in events if event.get('client_ip') == 'desconhecido')}")
    print(f"User-Agent vazio: {sum(1 for event in events if not event.get('user_agent'))}")
    print(f"IPs únicos: {result['unique_ips']}")
    print(f"Suspeitos: {result['suspicious']}")
    print(f"Bloqueios WAF: {result['blocked']}")
    print(f"Erros backend/LB: {result['errors']}")
    print(f"Portas altas: {result['high_ports']}")
    print(f"Eventos: {events_file}")
    print(f"Dashboard: {dashboard_file}")
    print(f"Resumo: {summary_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
