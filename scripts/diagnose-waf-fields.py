"""Diagnóstico de formato do log WAF: imprime só nomes e tipos de campos.

Nenhum valor real é exibido: sem IP, caminho, OCID, namespace ou nome de
recurso. Serve para ajustar o mapeamento do normalizador quando ação e
status vêm vazios na coleta.

Uso (na pasta oci-log-lens):
    py -3 .\\scripts\\diagnose-waf-fields.py
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


def describe(value: Any, prefix: str = "") -> list[str]:
    """Lista campos como 'nome: tipo', recursivo em dicts, sem valores."""
    lines: list[str] = []
    if isinstance(value, dict):
        for key in sorted(value):
            item = value[key]
            path = f"{prefix}{key}"
            if isinstance(item, dict):
                lines.append(f"{path}: objeto")
                lines.extend(describe(item, prefix=f"{path}."))
            elif isinstance(item, list):
                kind = type(item[0]).__name__ if item else "vazia"
                lines.append(f"{path}: lista[{kind}] x{len(item)}")
                if item and isinstance(item[0], dict):
                    lines.extend(describe(item[0], prefix=f"{path}[]."))
            elif isinstance(item, bool):
                lines.append(f"{path}: bool")
            elif isinstance(item, (int, float)):
                lines.append(f"{path}: numero")
            elif isinstance(item, str):
                lines.append(f"{path}: texto({len(item)} chars)")
            elif item is None:
                lines.append(f"{path}: nulo")
            else:
                lines.append(f"{path}: {type(item).__name__}")
    return lines


def describe_message(message: str) -> list[str]:
    """Descreve o formato de logContent.data.message sem exibir valores.

    O payload real do WAF pode vir como JSON dentro de message, como
    pares chave=valor ou como texto livre. Nomes de chaves são seguros;
    valores nunca são impressos.
    """
    import json as _json
    import re

    lines = [f"message: texto({len(message)} chars)"]
    try:
        parsed = _json.loads(message)
    except (ValueError, TypeError):
        parsed = None
    if isinstance(parsed, dict):
        lines.append("message é JSON (objeto). Campos:")
        lines.extend(f"message.{line}" for line in describe(parsed))
        return lines
    if isinstance(parsed, list):
        lines.append(f"message é JSON (lista x{len(parsed)})")
        return lines

    pairs = re.findall(r"([A-Za-z_][A-Za-z0-9_.-]*)\s*=", message)
    if pairs:
        lines.append("message parece chave=valor. Chaves: " + ", ".join(sorted(set(pairs))))
        return lines

    tokens = message.split()
    kinds = []
    for token in tokens:
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}(:\d+)?", token):
            kinds.append("ip")
        elif "://" in token:
            kinds.append("url")
        elif token.startswith("/"):
            kinds.append("caminho")
        elif re.fullmatch(r"\d+", token):
            kinds.append("numero")
        elif re.fullmatch(r"[A-Z]{3,10}", token):
            kinds.append("palavra-maiuscula")
        else:
            kinds.append(f"texto({len(token)})")
    lines.append(f"message é texto livre: {len(tokens)} tokens -> " + " ".join(kinds))
    return lines


def main() -> int:
    try:
        import oci  # type: ignore
    except ImportError as exc:
        raise SystemExit("OCI SDK não instalado. Execute: py -3 -m pip install oci") from exc

    inventory_file = Path.home() / "oci-log-lens-data" / "sources.local.json"
    if not inventory_file.exists():
        raise SystemExit(
            "Inventário não encontrado. Rode a coleta uma vez antes "
            "(run-log-lens-windows.ps1 -WafOnly -WindowMinutes 5)."
        )
    inventory = json.loads(inventory_file.read_text(encoding="utf-8"))
    compartment_id = inventory["compartment_ocid"]
    waf_sources = [s for s in inventory["sources"] if s["type"] == "waf"]
    if not waf_sources:
        raise SystemExit("Nenhuma fonte WAF no inventário local.")

    config = oci.config.from_file(
        file_location=str(Path("~/.oci/config").expanduser()),
        profile_name="DEFAULT",
    )
    search_client = oci.loggingsearch.LogSearchClient(config)

    end = datetime.now(timezone.utc)
    start = end - timedelta(minutes=15)

    # Amostra de TODAS as fontes: a primeira pode ser um log de baixo
    # volume com formato diferente da fonte dominante de tráfego.
    # level/messageType são rótulos de classificação do schema, não dado
    # do evento, por isso os valores deles são exibidos.
    found_any = False
    for index, source in enumerate(waf_sources, start=1):
        query = (
            f'search "{compartment_id}/{source["log_group_ocid"]}/{source["log_ocid"]}"'
            " | sort by datetime desc"
        )
        details = oci.loggingsearch.models.SearchLogsDetails(
            time_start=start,
            time_end=end,
            search_query=query,
            is_return_field_info=False,
        )
        response = search_client.search_logs(search_logs_details=details, limit=3)
        results = list(getattr(response.data, "results", []) or [])
        print(f"Fonte WAF {index}/{len(waf_sources)}: {len(results)} evento(s) de amostra")
        structure_printed = False
        for raw in results:
            found_any = True
            data = getattr(raw, "data", None)
            if not isinstance(data, dict):
                print(f"- data é {type(data).__name__}, não dict — formato inesperado.")
                continue
            inner = {}
            log_content = data.get("logContent")
            if isinstance(log_content, dict) and isinstance(log_content.get("data"), dict):
                inner = log_content["data"]
            print(f"- level={inner.get('level')!r} messageType={inner.get('messageType')!r}")
            if inner.get("level") is None and inner.get("messageType") is None:
                # Estrutura diferente (provável log de tráfego real):
                # mostra a árvore inteira de campos, só nomes e tipos,
                # uma vez por fonte para a saída não explodir.
                if not structure_printed:
                    structure_printed = True
                    print("  estrutura completa (sem valores):")
                    for line in describe(data):
                        print(f"  data.{line}")
                continue
            # Campos fora de logContent.data também importam: se houver
            # ação/status/IP estruturados, eles aparecem aqui pelo nome.
            extra = [key for key in data if key not in ("datetime", "logContent")]
            if extra:
                print(f"- campos extras em data: {sorted(extra)}")
            message = inner.get("message")
            if isinstance(message, str):
                for line in describe_message(message):
                    print(f"  {line}")
            elif message is not None:
                print(f"  message: {type(message).__name__}")

    if not found_any:
        print("Nenhuma fonte WAF teve evento nos últimos 15 minutos. Tente de novo em horário de pico.")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
