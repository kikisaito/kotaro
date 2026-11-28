"""Resume los resultados de audits/before y audits/after (Fase 4.3).

    python audits/summarize.py            # imprime la tabla en Markdown
    python audits/summarize.py --write    # además la guarda en docs/metricas.md

Lee solo los archivos que generó audits/run.sh; si una herramienta no corrió
en alguna fase, la fila lo indica en lugar de inventar un número.
"""

from __future__ import annotations

import collections
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PHASES = ("before", "after")
LABEL = {"before": "Antes (VAmPI)", "after": "Después (endurecida)"}


def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def newman(phase: str) -> dict | None:
    data = load_json(ROOT / "audits" / phase / "newman.json")
    if not data:
        return None
    # Una aserción cuenta una vez por petición: el reporter JSON la repite en
    # cada pm.sendRequest() que hace su script (la prueba de fuerza bruta).
    results: dict[tuple[str, str], bool] = {}
    for ex in data["run"]["executions"]:
        for a in ex.get("assertions", []):
            results[(ex["item"]["id"], a["assertion"])] = "error" not in a

    res = collections.defaultdict(lambda: [0, 0])  # tag -> [pasan, total]
    bola = [0, 0]
    for (_item, name), ok in results.items():
        tag = "SEC" if name.startswith("[SEC]") else "FUNC" if name.startswith("[FUNC]") else "OTRA"
        res[tag][0] += ok
        res[tag][1] += 1
        if "BOLA" in name:
            bola[0] += ok
            bola[1] += 1
    return {"sec": res["SEC"], "func": res["FUNC"], "bola": bola}


def k6(phase: str, spoof: int) -> dict | None:
    return load_json(ROOT / "audits" / phase / f"k6-bruteforce-spoof{spoof}.json")


def semgrep(phase: str) -> collections.Counter | None:
    data = load_json(ROOT / "audits" / phase / "semgrep.json")
    if data is None:
        return None
    return collections.Counter(r["extra"]["severity"] for r in data.get("results", []))


ZAP_RISK = {"3": "Alta", "2": "Media", "1": "Baja", "0": "Informativa"}


def zap(phase: str) -> collections.Counter | None:
    data = load_json(ROOT / "audits" / phase / "zap" / "zap.json")
    if data is None:
        return None
    c = collections.Counter()
    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            c[ZAP_RISK.get(str(alert.get("riskcode")), "?")] += 1
    return c


def zap_alerts(phase: str) -> list[tuple[str, str]]:
    data = load_json(ROOT / "audits" / phase / "zap" / "zap.json") or {}
    out = []
    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            out.append((ZAP_RISK.get(str(alert.get("riskcode")), "?"), alert.get("name", "?")))
    return sorted(set(out), key=lambda x: ["Alta", "Media", "Baja", "Informativa", "?"].index(x[0]))


def nuclei(phase: str) -> collections.Counter | None:
    path = ROOT / "audits" / phase / "nuclei.jsonl"
    if not path.exists():
        return None
    c = collections.Counter()
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            c[json.loads(line)["info"]["severity"]] += 1
        except (ValueError, KeyError):
            pass
    return c


def fmt_ratio(r) -> str:
    return "—" if not r or r[1] == 0 else f"{r[0]}/{r[1]}"


def fmt_counter(c) -> str:
    if c is None:
        return "no corrió"
    if not c:
        return "0"
    return ", ".join(f"{k}: {v}" for k, v in sorted(c.items()))


def main() -> None:
    n = {p: newman(p) for p in PHASES}
    rows = []
    rows.append(("Pruebas de seguridad de Newman que pasan / total", "Newman", "**Principal**",
                 *(fmt_ratio(n[p]["sec"]) if n[p] else "no corrió" for p in PHASES)))
    rows.append(("Ataques BOLA bloqueados / intentados", "Newman", "**Principal**",
                 *(fmt_ratio(n[p]["bola"]) if n[p] else "no corrió" for p in PHASES)))
    for spoof, desc in ((0, "misma IP"), (1, "rotando IPs")):
        vals = []
        for p in PHASES:
            s = k6(p, spoof)
            vals.append("no corrió" if not s else
                        f"{s['processed']} de {s['attempts']}" + ("" if s["throttled"] else " (sin 429)"))
        rows.append((f"Intentos de login evaluados antes de frenar ({desc})", "k6", "Alto", *vals))
    rows.append(("Hallazgos de ZAP por riesgo", "ZAP", "Complementario", *(fmt_counter(zap(p)) for p in PHASES)))
    rows.append(("Hallazgos de Nuclei por severidad", "Nuclei", "Complementario", *(fmt_counter(nuclei(p)) for p in PHASES)))
    rows.append(("Hallazgos de Semgrep por severidad", "Semgrep", "Complementario", *(fmt_counter(semgrep(p)) for p in PHASES)))
    rows.append(("Pruebas funcionales que pasan / total", "Newman", "Control de regresión",
                 *(fmt_ratio(n[p]["func"]) if n[p] else "no corrió" for p in PHASES)))

    lines = [
        "# Métricas comparadas (Fase 4.3)",
        "",
        "Generado con `python audits/summarize.py --write` a partir de `audits/before/` y `audits/after/`.",
        "Las dos fases usan las mismas herramientas, imágenes y parámetros (ver `audits/*/VERSIONS.md`).",
        "",
        f"| Métrica | Fuente | Peso | {LABEL['before']} | {LABEL['after']} |",
        "|---|---|---|---|---|",
        *(f"| {' | '.join(r)} |" for r in rows),
    ]
    for p in PHASES:
        alerts = zap_alerts(p)
        if alerts:
            lines += ["", f"### Alertas de ZAP · {LABEL[p]}", "", "| Riesgo | Alerta |", "|---|---|",
                      *(f"| {risk} | {name} |" for risk, name in alerts)]
    text = "\n".join(lines) + "\n"
    print(text)
    if "--write" in sys.argv:
        (ROOT / "docs" / "metricas.md").write_text(text, encoding="utf-8", newline="\n")
        print("Escrito en docs/metricas.md")


if __name__ == "__main__":
    main()
