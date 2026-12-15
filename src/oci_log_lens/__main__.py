from __future__ import annotations

import argparse
import json
from pathlib import Path

from .analyzer import analyze_events, render_dashboard, render_markdown


def load_events(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    if text.startswith("["):
        data = json.loads(text)
        return data if isinstance(data, list) else []
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def main() -> int:
    parser = argparse.ArgumentParser(description="Transforma logs OCI WAF/LB em dashboard legível.")
    parser.add_argument("logs", type=Path, help="Arquivo JSON ou JSONL com logs")
    parser.add_argument("--dashboard", type=Path, default=Path("reports/dashboard.html"))
    parser.add_argument("--summary", type=Path, default=Path("reports/summary.md"))
    args = parser.parse_args()

    result = analyze_events(load_events(args.logs))
    args.dashboard.parent.mkdir(parents=True, exist_ok=True)
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.dashboard.write_text(render_dashboard(result), encoding="utf-8")
    args.summary.write_text(render_markdown(result), encoding="utf-8")

    print(f"Eventos: {result['total']}")
    print(f"Suspeitos: {result['suspicious']}")
    print(f"Bloqueios WAF: {result['blocked']}")
    print(f"Dashboard: {args.dashboard}")
    print(f"Resumo: {args.summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
