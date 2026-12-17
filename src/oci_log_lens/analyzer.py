from __future__ import annotations

import html
import re
from collections import Counter, defaultdict
from typing import Any
from urllib.parse import unquote, urlparse

COMMON_PORTS = {80, 443, 8080, 8443}
SCANNER_AGENTS = ("sqlmap", "nikto", "nmap", "masscan", "zgrab", "dirbuster", "gobuster", "hydra")
SUSPICIOUS_PATHS = (
    "/.env",
    "/wp-admin",
    "/wp-login.php",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/admin/config",
    "/.git/",
    "/actuator/env",
)
ATTACK_PATTERNS = (
    (re.compile(r"union\s+select|or\s+1\s*=\s*1|'\s*or\s*'", re.I), "Possível tentativa de SQL injection"),
    (re.compile(r"<script|onerror\s*=|javascript:", re.I), "Possível tentativa de XSS"),
    (re.compile(r"\.\./|\.\.%2f|%2e%2e", re.I), "Possível tentativa de path traversal"),
    (re.compile(r"(?:;|\|\||&&)\s*(?:cat|wget|curl|bash|sh|powershell)\b", re.I), "Possível tentativa de execução de comando"),
)


def _first(event: dict[str, Any], *keys: str, default: Any = "") -> Any:
    data = event.get("data") if isinstance(event.get("data"), dict) else {}
    for key in keys:
        if event.get(key) not in (None, ""):
            return event[key]
        if data.get(key) not in (None, ""):
            return data[key]
    return default


def _path_from_event(event: dict[str, Any]) -> str:
    request = _first(event, "path", "request_path", "requestPath", "url", "request_url", "requestUrl", "request")
    if isinstance(request, dict):
        request = request.get("path") or request.get("url") or ""
    text = unquote(str(request or "/"))
    # Load balancer logs may store the full request line: GET /path HTTP/1.1
    parts = text.split()
    if len(parts) >= 2 and parts[0].isupper() and parts[1].startswith("/"):
        text = parts[1]
    parsed = urlparse(text)
    if parsed.scheme and parsed.netloc:
        return parsed.path + (f"?{parsed.query}" if parsed.query else "")
    return text if text.startswith("/") else f"/{text}"


def normalize_event(event: dict[str, Any]) -> dict[str, Any]:
    client = str(_first(event, "client_ip", "clientAddr", "client_address", "sourceAddress", "clientAdd", default="desconhecido"))
    # OCI load balancer clientAdd can include the source port.
    client_ip = client.rsplit(":", 1)[0] if client.count(":") == 1 and client.rsplit(":", 1)[1].isdigit() else client
    status = _first(event, "status", "status_code", "response_code", "responseCode", "lbStatusCode", default=0)
    backend_status = _first(event, "backend_status", "backendStatusCode", default=0)
    destination_port = _first(event, "destination_port", "destinationPort", "port", default=0)
    try:
        status = int(status)
    except (TypeError, ValueError):
        status = 0
    try:
        backend_status = int(backend_status)
    except (TypeError, ValueError):
        backend_status = 0
    try:
        destination_port = int(destination_port)
    except (TypeError, ValueError):
        destination_port = 0

    return {
        "timestamp": str(_first(event, "timestamp", "time", "datetime", "timeObserved", default="")),
        "source": str(_first(event, "source", "log_type", "logType", default="oci")),
        "client_ip": client_ip,
        "country": str(_first(event, "country", "country_code", "countryCode", "country_name", default="??")),
        "method": str(_first(event, "method", "http_method", "httpMethod", default="GET")).upper(),
        "path": _path_from_event(event),
        "status": status,
        "backend_status": backend_status,
        "user_agent": str(_first(event, "user_agent", "userAgent", default="")),
        "action": str(_first(event, "action", "waf_action", default="")).upper(),
        "rule": str(_first(event, "rule", "matched_rule", "matchedRule", "protection_rule_key", default="")),
        "destination_port": destination_port,
        "bytes": int(_first(event, "bytes", "bytes_sent", "bytesSent", default=0) or 0),
        "latency_ms": float(_first(event, "latency_ms", "response_time_ms", "request_time_ms", default=0) or 0),
    }


def classify_event(event: dict[str, Any]) -> dict[str, Any]:
    reasons: list[str] = []
    score = 0
    path_lower = event["path"].lower()
    ua_lower = event["user_agent"].lower()

    if event["action"] in {"BLOCK", "BLOCKED", "DENY", "DENIED"}:
        reasons.append("WAF bloqueou a requisição")
        score += 40
    elif event["action"] in {"DETECT", "DETECTED", "LOG"}:
        # Detecção do próprio WAF já é sinal forte: conta como suspeito
        # mesmo sem outro indício no caminho ou no User-Agent.
        reasons.append("WAF detectou comportamento suspeito")
        score += 30

    for pattern, label in ATTACK_PATTERNS:
        if pattern.search(event["path"]):
            reasons.append(label)
            score += 35

    if any(path_lower.startswith(prefix) or prefix in path_lower for prefix in SUSPICIOUS_PATHS):
        reasons.append("Acesso a caminho frequentemente procurado por scanners")
        score += 30

    if any(agent in ua_lower for agent in SCANNER_AGENTS):
        reasons.append("User-Agent associado a ferramenta de varredura")
        score += 30

    port = event["destination_port"]
    if port and port not in COMMON_PORTS:
        if port >= 10000:
            reasons.append(f"Destino em porta alta incomum ({port})")
            score += 20
        elif port > 1024:
            reasons.append(f"Destino em porta não padrão ({port})")
            score += 10

    if event["status"] in {401, 403} and any(word in path_lower for word in ("login", "auth", "admin")):
        reasons.append("Falha de autenticação/autorização em área sensível")
        score += 15
    if event["status"] == 404:
        reasons.append("Recurso não encontrado; pode indicar varredura se repetir")
        score += 5
    if event["backend_status"] >= 500 or event["status"] >= 500:
        reasons.append("Erro no backend ou no balanceador")
        score += 10
    if event["latency_ms"] >= 3000:
        reasons.append("Latência alta")
        score += 5

    score = min(score, 100)
    if score >= 60:
        level = "alto"
    elif score >= 30:
        level = "médio"
    elif score > 0:
        level = "baixo"
    else:
        level = "normal"

    return {**event, "risk_score": score, "risk_level": level, "reasons": reasons}


def _top(counter: Counter, limit: int = 8) -> list[dict[str, Any]]:
    return [{"label": str(label), "count": count} for label, count in counter.most_common(limit)]


def analyze_events(raw_events: list[dict[str, Any]]) -> dict[str, Any]:
    events = [classify_event(normalize_event(event)) for event in raw_events]
    suspicious = [event for event in events if event["risk_score"] >= 30]
    blocked = [event for event in events if event["action"] in {"BLOCK", "BLOCKED", "DENY", "DENIED"}]
    errors = [event for event in events if event["status"] >= 500 or event["backend_status"] >= 500]
    high_ports = [event for event in events if event["destination_port"] >= 10000]

    by_ip: dict[str, dict[str, Any]] = {}
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        grouped[event["client_ip"]].append(event)
    for ip, ip_events in grouped.items():
        not_found = sum(1 for event in ip_events if event["status"] == 404)
        auth_failures = sum(1 for event in ip_events if event["status"] in {401, 403})
        max_score = max(event["risk_score"] for event in ip_events)
        # Taxa importa mais que contagem: IP de NAT institucional faz
        # milhares de requisições e acumula 401/404 normais. Só pontua
        # quando a proporção também é alta.
        total_ip = len(ip_events)
        auth_rate = auth_failures / total_ip if total_ip else 0
        not_found_rate = not_found / total_ip if total_ip else 0
        aggregate_score = max_score
        if auth_failures >= 10 and auth_rate >= 0.20:
            aggregate_score += 25
        elif auth_failures >= 5 and auth_rate >= 0.10:
            aggregate_score += 10
        if not_found >= 10 and not_found_rate >= 0.20:
            aggregate_score += 25
        elif not_found >= 5 and not_found_rate >= 0.10:
            aggregate_score += 10
        aggregate_score = min(100, aggregate_score)
        signals = []
        if not_found >= 5:
            signals.append(f"{not_found} respostas 404 ({not_found_rate:.0%} do IP)")
        if auth_failures >= 5:
            signals.append(f"{auth_failures} falhas 401/403 ({auth_rate:.0%} do IP)")
        if any(event["action"] in {"BLOCK", "BLOCKED", "DENY", "DENIED"} for event in ip_events):
            signals.append("bloqueio pelo WAF")
        by_ip[ip] = {
            "ip": ip,
            "country": Counter(event["country"] for event in ip_events).most_common(1)[0][0],
            "requests": len(ip_events),
            "suspicious": sum(1 for event in ip_events if event["risk_score"] >= 30),
            "risk_score": aggregate_score,
            "signals": signals,
        }

    hourly = Counter(event["timestamp"][11:13] + ":00" for event in events if len(event["timestamp"]) >= 13)

    return {
        "total": len(events),
        "suspicious": len(suspicious),
        "blocked": len(blocked),
        "errors": len(errors),
        "high_ports": len(high_ports),
        "unique_ips": len(grouped),
        "events": events,
        "suspicious_events": sorted(suspicious, key=lambda event: event["risk_score"], reverse=True),
        "top_ips": sorted(by_ip.values(), key=lambda item: (item["risk_score"], item["requests"]), reverse=True)[:10],
        "top_countries": _top(Counter(event["country"] for event in events)),
        "top_paths": _top(Counter(event["path"].split("?")[0] for event in events)),
        "top_status": _top(Counter(str(event["status"] or "sem status") for event in events)),
        "top_ports": _top(Counter(str(event["destination_port"] or "não informado") for event in events)),
        "top_actions": _top(Counter(event["action"] or "sem ação WAF" for event in events)),
        "top_methods": _top(Counter(event["method"] for event in events)),
        "auth_failures": sum(1 for event in events if event["status"] in {401, 403}),
        "not_found": sum(1 for event in events if event["status"] == 404),
        "hourly": [{"label": hour, "count": hourly[hour]} for hour in sorted(hourly)],
    }


def _bars(items: list[dict[str, Any]]) -> str:
    if not items:
        return "<p class='muted'>Sem dados.</p>"
    maximum = max(item["count"] for item in items) or 1
    rows = []
    for item in items:
        width = max(4, round(item["count"] / maximum * 100))
        rows.append(
            f"<div class='bar-row'><span>{html.escape(str(item['label']))}</span>"
            f"<div class='bar'><i style='width:{width}%'></i></div><strong>{item['count']}</strong></div>"
        )
    return "".join(rows)


def render_dashboard(
    result: dict[str, Any], title: str = "OCI Log Lens", note: str = ""
) -> str:
    suspicious_rows = []
    for event in result["suspicious_events"][:30]:
        reasons = "; ".join(event["reasons"]) or "Sem motivo registrado"
        suspicious_rows.append(
            "<tr>"
            f"<td><span class='badge {event['risk_level']}'>{event['risk_score']}</span></td>"
            f"<td>{html.escape(event['timestamp'])}</td>"
            f"<td>{html.escape(event['client_ip'])}<br><small>{html.escape(event['country'])}</small></td>"
            f"<td>{html.escape(event['method'])} {html.escape(event['path'])}</td>"
            f"<td>{event['status'] or '-'} / {event['backend_status'] or '-'}</td>"
            f"<td>{event['destination_port'] or '-'}</td>"
            f"<td>{html.escape(event['action'] or '-')}</td>"
            f"<td>{html.escape(reasons)}</td>"
            "</tr>"
        )
    if not suspicious_rows:
        suspicious_rows.append("<tr><td colspan='8'>Nenhum evento suspeito acima do limite atual.</td></tr>")

    ip_rows = []
    for item in result["top_ips"]:
        signals = "; ".join(item["signals"]) or "sem sinal agregado forte"
        ip_rows.append(
            "<tr>"
            f"<td>{html.escape(item['ip'])}</td><td>{html.escape(item['country'])}</td>"
            f"<td>{item['requests']}</td><td>{item['suspicious']}</td>"
            f"<td>{item['risk_score']}</td><td>{html.escape(signals)}</td></tr>"
        )

    return f"""<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>
:root {{ color-scheme: dark; --bg:#0b1020; --card:#151b31; --muted:#9aa7c7; --text:#eef2ff; --accent:#58a6ff; --red:#ff6b6b; --amber:#ffb454; --green:#51cf66; }}
* {{ box-sizing:border-box; }} body {{ margin:0; font-family:Inter,system-ui,-apple-system,Segoe UI,sans-serif; background:var(--bg); color:var(--text); }}
main {{ max-width:1280px; margin:auto; padding:28px; }} h1 {{ margin:0 0 6px; font-size:34px; }} .subtitle,.muted {{ color:var(--muted); }}
.grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:14px; margin:22px 0; }}
.card,.panel {{ background:var(--card); border:1px solid #263154; border-radius:16px; padding:18px; }} .kpi {{ font-size:34px; font-weight:800; }} .label {{ color:var(--muted); }}
.panels {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(300px,1fr)); gap:14px; margin:14px 0; }}
.bar-row {{ display:grid; grid-template-columns:minmax(110px,1.4fr) 2fr 42px; gap:10px; align-items:center; margin:9px 0; font-size:14px; }}
.bar {{ height:10px; background:#0b1020; border-radius:99px; overflow:hidden; }} .bar i {{ display:block; height:100%; background:var(--accent); border-radius:99px; }}
table {{ width:100%; border-collapse:collapse; font-size:14px; }} th,td {{ padding:10px; border-bottom:1px solid #263154; text-align:left; vertical-align:top; }} th {{ color:var(--muted); }}
.badge {{ display:inline-block; min-width:38px; text-align:center; padding:4px 8px; border-radius:99px; font-weight:800; background:#263154; }}
.badge.alto {{ background:#5c1f28; color:#ffd7d7; }} .badge.médio {{ background:#5c421f; color:#ffe5bd; }}
.decision {{ border-left:4px solid var(--amber); }} code {{ color:#bcd7ff; }} small {{ color:var(--muted); }}
@media(max-width:760px) {{ main{{padding:16px}} table{{display:block;overflow-x:auto}} }}
</style>
</head>
<body><main>
<h1>{html.escape(title)}</h1>
<p class="subtitle">Leitura humana de logs OCI WAF, Load Balancer e fluxo de rede para decidir o que bloquear, investigar ou ignorar.</p>
{('<p class="subtitle"><strong>' + html.escape(note) + '</strong></p>') if note else ''}

<section class="grid">
<div class="card"><div class="kpi">{result['total']}</div><div class="label">eventos analisados</div></div>
<div class="card"><div class="kpi">{result['unique_ips']}</div><div class="label">IPs únicos</div></div>
<div class="card"><div class="kpi">{result['suspicious']}</div><div class="label">eventos suspeitos</div></div>
<div class="card"><div class="kpi">{result['blocked']}</div><div class="label">bloqueios do WAF</div></div>
<div class="card"><div class="kpi">{result['errors']}</div><div class="label">erros 5xx</div></div>
<div class="card"><div class="kpi">{result['high_ports']}</div><div class="label">destinos em porta alta</div></div>
</section>

<section class="panels">
<div class="panel"><h2>Países de origem</h2>{_bars(result['top_countries'])}</div>
<div class="panel"><h2>Caminhos mais acessados</h2>{_bars(result['top_paths'])}</div>
<div class="panel"><h2>Status HTTP</h2>{_bars(result['top_status'])}</div>
<div class="panel"><h2>Portas de destino</h2>{_bars(result['top_ports'])}</div>
<div class="panel"><h2>Ações do WAF</h2>{_bars(result['top_actions'])}</div>
<div class="panel"><h2>Volume por hora</h2>{_bars(result['hourly'])}</div>
</section>

<section class="panel">
<h2>IPs que merecem atenção</h2>
<table><thead><tr><th>IP</th><th>País</th><th>Req.</th><th>Suspeitas</th><th>Risco</th><th>Sinais</th></tr></thead>
<tbody>{''.join(ip_rows)}</tbody></table>
</section>

<section class="panel" style="margin-top:14px">
<h2>Eventos suspeitos explicados</h2>
<table><thead><tr><th>Risco</th><th>Horário</th><th>Origem</th><th>Requisição</th><th>Status LB/backend</th><th>Porta</th><th>WAF</th><th>Por que chamou atenção</th></tr></thead>
<tbody>{''.join(suspicious_rows)}</tbody></table>
</section>

<section class="panel decision" style="margin-top:14px">
<h2>Como decidir</h2>
<ul>
<li><strong>Bloquear ou limitar:</strong> IP com risco alto, repetição, varredura e bloqueio do WAF.</li>
<li><strong>Investigar:</strong> caminho sensível permitido, muitas falhas de login ou porta alta inesperada.</li>
<li><strong>Corrigir aplicação/backend:</strong> erros 5xx e latência mesmo sem sinal de ataque.</li>
<li><strong>Ignorar por enquanto:</strong> evento isolado de baixo risco, sem repetição e sem acesso a área sensível.</li>
</ul>
<p class="muted">A pontuação é um apoio à decisão, não uma sentença. Valide falso positivo, NAT compartilhado e origem legítima antes de bloquear.</p>
</section>
</main></body></html>"""


def render_markdown(result: dict[str, Any], note: str = "") -> str:
    lines = [
        "# Resumo OCI Log Lens",
        "",
    ]
    if note:
        lines.extend([f"> **{note}**", ""])
    lines.extend([
        f"- Eventos: **{result['total']}**",
        f"- IPs únicos: **{result['unique_ips']}**",
        f"- Suspeitos: **{result['suspicious']}**",
        f"- Bloqueios WAF: **{result['blocked']}**",
        f"- Erros 5xx: **{result['errors']}**"
        + (f" ({result['errors'] / result['total']:.2%} dos eventos)" if result["total"] else ""),
        f"- Falhas 401/403: **{result.get('auth_failures', 0)}**",
        f"- Respostas 404: **{result.get('not_found', 0)}**",
        f"- Destinos em porta alta: **{result['high_ports']}**",
        "",
        "## Distribuições",
        "",
        "- Ações WAF: "
        + ", ".join(f"{item['label']}={item['count']}" for item in result["top_actions"]),
        "- Status: "
        + ", ".join(f"{item['label']}={item['count']}" for item in result["top_status"]),
        "- Métodos: "
        + ", ".join(f"{item['label']}={item['count']}" for item in result.get("top_methods", [])),
        "",
        "## IPs prioritários",
        "",
        "_IP com milhares de requisições tende a ser NAT institucional; "
        "julgue pela taxa de falhas, não só pela contagem._",
        "",
    ])
    for item in result["top_ips"][:10]:
        signals = "; ".join(item["signals"]) or "sem sinal agregado forte"
        lines.append(
            f"- `{item['ip']}` ({item['country']}): risco {item['risk_score']}/100, "
            f"{item['requests']} requisições, {item['suspicious']} suspeitas — {signals}."
        )
    lines.extend(["", "## Eventos suspeitos", ""])
    for event in result["suspicious_events"][:20]:
        lines.append(
            f"- Risco {event['risk_score']}/100 — {event['client_ip']} {event['method']} {event['path']} "
            f"status {event['status'] or '-'} porta {event['destination_port'] or '-'}: {'; '.join(event['reasons'])}."
        )
    return "\n".join(lines) + "\n"
