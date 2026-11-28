"""Verifica los resultados de una auditoría y falla si alguno no cumple (Fase 5).

    python audits/check.py after

Lo usa el CI después de `bash audits/run.sh after newman k6 semgrep zap`.
Cada criterio solo se evalúa si su herramienta corrió (si falta el archivo de
resultados, falla: un CI que no corrió la prueba no puede quedar en verde).

Criterios:
- Newman: todas las pruebas [FUNC] y [SEC] pasan.
- k6: la API frena con 429 antes del 6º intento, con y sin rotar IPs.
- Semgrep: ningún hallazgo de severidad ERROR.
- ZAP: ninguna alerta de riesgo alto.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Importa summarize.py de esta misma carpeta (también con python -I).
sys.path.insert(0, str(Path(__file__).resolve().parent))
import summarize as s  # noqa: E402

MAX_LOGIN_ATTEMPTS = 5


def main() -> int:
    phase = sys.argv[1] if len(sys.argv) > 1 else "after"
    tools = set(sys.argv[2:]) or {"newman", "k6", "semgrep", "zap"}
    failures: list[str] = []
    ok: list[str] = []

    if "newman" in tools:
        n = s.newman(phase)
        if n is None:
            failures.append("Newman: no hay resultados (newman.json)")
        else:
            for tag in ("sec", "func"):
                passed, total = n[tag]
                (ok if total and passed == total else failures).append(
                    f"Newman [{tag.upper()}]: {passed}/{total}")

    if "k6" in tools:
        for spoof in (0, 1):
            r = s.k6(phase, spoof)
            label = "rotando IPs" if spoof else "misma IP"
            if r is None:
                failures.append(f"k6 ({label}): no hay resultados")
            elif r["throttled"] and r["processed"] <= MAX_LOGIN_ATTEMPTS:
                ok.append(f"k6 ({label}): {r['processed']} intentos evaluados antes del 429")
            else:
                failures.append(f"k6 ({label}): {r['processed']} intentos evaluados sin frenar a tiempo")

    if "semgrep" in tools:
        c = s.semgrep(phase)
        if c is None:
            failures.append("Semgrep: no hay resultados (semgrep.json)")
        else:
            (failures if c.get("ERROR") else ok).append(f"Semgrep: {dict(c) or 'sin hallazgos'}")

    if "zap" in tools:
        c = s.zap(phase)
        if c is None:
            failures.append("ZAP: no hay resultados (zap/zap.json)")
        else:
            (failures if c.get("Alta") else ok).append(f"ZAP: {dict(c) or 'sin alertas'}")

    for line in ok:
        print(f"OK    {line}")
    for line in failures:
        print(f"FALLA {line}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
