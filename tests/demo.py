"""Demo de ataques lado a lado: VAmPI (el antes) contra la versión endurecida.

    python tests/demo.py
    python tests/demo.py --vuln http://127.0.0.1:5000 --hardened https://127.0.0.1:8443

Lanza los mismos ataques contra las dos APIs y muestra los códigos de
respuesta en una tabla:

  BOLA (leer un libro ajeno, cambiar la contraseña de otro), mass assignment,
  endpoint de depuración, inyección SQL, enumeración de usuarios, fuerza bruta
  contra el login y exceso de peticiones.

Solo usa la biblioteca estándar de Python. Crea sus propios usuarios en cada
corrida. Contra la versión endurecida hace 5 logins y luego la fuerza bruta:
para repetirla, espera un minuto (límite de 5 logins por minuto y por IP).

Requisitos: las dos versiones levantadas (ver README).
"""

from __future__ import annotations

import argparse
import json
import secrets
import ssl
import sys
import urllib.error
import urllib.request

# El certificado local es autofirmado: no se verifica (solo para la demo).
_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE

GREEN, RED, DIM, BOLD, RESET = "\033[32m", "\033[31m", "\033[2m", "\033[1m", "\033[0m"


class Api:
    def __init__(self, base: str):
        self.base = base.rstrip("/")

    def call(self, method: str, path: str, body=None, token: str | None = None, raw: bytes | None = None):
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(self.base + path, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req, timeout=15, context=_CTX) as r:
                status, text = r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            status, text = e.code, e.read().decode("utf-8", "replace")
        except (urllib.error.URLError, OSError) as e:
            raise SystemExit(f"No se pudo conectar con {self.base}: {e}")
        try:
            payload = json.loads(text) if text else None
        except ValueError:
            payload = None
        return status, payload, text


def run(api: Api) -> dict[str, tuple[str, bool]]:
    """Devuelve {ataque: (lo que pasó, ¿la API resistió?)}."""
    run_id = secrets.token_hex(4)
    pw = f"Demo-Pass-{run_id}!"
    atk, vic, mas, ghost = (f"{p}_{run_id}" for p in ("atk", "vic", "mas", "ghost"))
    secret = f"secreto-{run_id}"
    out: dict[str, tuple[str, bool]] = {}

    for u in (atk, vic):
        api.call("POST", "/users/v1/register", {"username": u, "email": f"{u}@example.com", "password": pw})
    t_atk = (api.call("POST", "/users/v1/login", {"username": atk, "password": pw})[1] or {}).get("auth_token")
    t_vic = (api.call("POST", "/users/v1/login", {"username": vic, "password": pw})[1] or {}).get("auth_token")
    api.call("POST", "/books/v1", {"book_title": f"bk_{run_id}", "secret": secret}, token=t_vic)

    # 1. BOLA: leer el libro de otro
    s, _, text = api.call("GET", f"/books/v1/bk_{run_id}", token=t_atk)
    leaked = secret in text
    out["BOLA: leer el secreto de un libro ajeno"] = (f"{s}" + (" + secreto filtrado" if leaked else ""), not leaked)

    # 2. BOLA: cambiar la contraseña de otro (toma de cuenta)
    s, _, _ = api.call("PUT", f"/users/v1/{vic}/password", {"password": f"Hackeada-{run_id}"}, token=t_atk)
    out["BOLA: cambiar la contraseña de otro"] = (f"{s}", not 200 <= s < 300)

    # 3. Mass assignment
    s_reg, _, _ = api.call("POST", "/users/v1/register",
                           {"username": mas, "email": f"{mas}@example.com", "password": pw, "admin": True})
    t_mas = (api.call("POST", "/users/v1/login", {"username": mas, "password": pw})[1] or {}).get("auth_token")
    s_me, me, _ = api.call("GET", "/me", token=t_mas) if t_mas else (401, None, "")
    is_admin = bool(me and (me.get("data") or {}).get("admin"))
    out['Mass assignment: registro con "admin": true'] = (
        f"{s_reg}" + (" y queda como admin" if is_admin else ""), not is_admin)

    # 4. Endpoint de depuración
    s, _, text = api.call("GET", "/users/v1/_debug")
    exposes = "password" in text.lower()
    out["Endpoint _debug (sin token)"] = (f"{s}" + (" + contraseñas en claro" if exposes else ""), not exposes)

    # 5. Inyección SQL
    s, _, text = api.call("GET", f"/users/v1/{vic}%27", token=t_atk)
    sql_leak = any(k in text.lower() for k in ("sqlalchemy", "sqlite", "select "))
    out["Inyección SQL en el username"] = (f"{s}" + (" + SQL en la respuesta" if sql_leak else ""),
                                           s != 500 and not sql_leak)

    # 6. Enumeración de usuarios
    _, b1, _ = api.call("POST", "/users/v1/login", {"username": vic, "password": "incorrecta"})
    _, b2, _ = api.call("POST", "/users/v1/login", {"username": ghost, "password": "incorrecta"})
    strip = lambda b: {k: v for k, v in (b or {}).items() if k != "request_id"}  # noqa: E731
    same = strip(b1) == strip(b2)
    out["Enumeración de usuarios en el login"] = ("mensajes iguales" if same else "mensajes distintos", same)

    # 7. Fuerza bruta (10 intentos)
    codes = [api.call("POST", "/users/v1/login", {"username": f"bf_{run_id}", "password": f"x{i}"})[0]
             for i in range(10)]
    first = codes.index(429) + 1 if 429 in codes else None
    out["Fuerza bruta: 10 logins fallidos"] = (
        f"429 desde el intento {first}" if first else f"ningún 429 ({codes[0]} x10)", first is not None)

    # 8. Exceso de peticiones (150 GET /me con un token válido)
    codes = [api.call("GET", "/me", token=t_atk)[0] for _ in range(150)]
    first = codes.index(429) + 1 if 429 in codes else None
    out["Exceso de peticiones: 150 GET /me seguidos"] = (
        f"429 desde la petición {first}" if first else "las 150 atendidas", first is not None)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--vuln", default="http://127.0.0.1:5000", help="URL de VAmPI")
    ap.add_argument("--hardened", default="https://127.0.0.1:8443", help="URL de la versión endurecida")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args()
    if args.no_color or not sys.stdout.isatty():
        global GREEN, RED, DIM, BOLD, RESET
        GREEN = RED = DIM = BOLD = RESET = ""

    vuln, hard = Api(args.vuln), Api(args.hardened)
    vuln.call("GET", "/createdb")  # estado inicial conocido de VAmPI (en la endurecida no existe)
    print(f"{DIM}Atacando {args.vuln} ...{RESET}")
    before = run(vuln)
    print(f"{DIM}Atacando {args.hardened} ...{RESET}\n")
    after = run(hard)

    # Consolas que no pueden mostrar ✔/✘ (p. ej. cp1252 en Windows): OK / X.
    try:
        "✔✘é".encode(sys.stdout.encoding or "ascii")
        ok_mark, ko_mark = "✔", "✘"
    except (UnicodeEncodeError, LookupError):
        ok_mark, ko_mark = "OK", "X "
        sys.stdout.reconfigure(errors="replace")

    w1 = max(map(len, before)) + 2
    w2 = max(len(v[0]) for v in before.values()) + 5
    print(f"{BOLD}{'Ataque':<{w1}}{'VAmPI (antes)':<{w2}}Endurecida (después){RESET}")
    print("-" * (w1 + w2 + 30))
    blocked_before = blocked_after = 0
    for attack in before:
        (b_txt, b_ok), (a_txt, a_ok) = before[attack], after[attack]
        blocked_before += b_ok
        blocked_after += a_ok
        b_mark, a_mark = (ok_mark if b_ok else ko_mark), (ok_mark if a_ok else ko_mark)
        b_col = f"{GREEN if b_ok else RED}{b_mark} {b_txt}{RESET}"
        a_col = f"{GREEN if a_ok else RED}{a_mark} {a_txt}{RESET}"
        pad = w2 + len(b_col) - len(f"{b_mark} {b_txt}")
        print(f"{attack:<{w1}}{b_col:<{pad}}{a_col}")
    total = len(before)
    print("-" * (w1 + w2 + 30))
    print(f"{BOLD}{'Ataques resistidos':<{w1}}{f'{blocked_before}/{total}':<{w2}}{blocked_after}/{total}{RESET}")
    print(f"\n{DIM}Nota: antes de la fuerza bruta la demo ya hizo 5 logins legítimos desde esta IP, que es"
          "\nel límite por minuto de la endurecida; por eso el 429 puede llegar desde el primer intento."
          f"\nEl conteo exacto (429 en el 6º intento) lo mide tests/k6/login_bruteforce.js.{RESET}")
    return 0 if blocked_after == total else 1


if __name__ == "__main__":
    sys.exit(main())
