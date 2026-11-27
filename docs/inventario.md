# Inventario de endpoints de VAmPI (línea base del "antes")

## Versión auditada

| Dato | Valor |
|---|---|
| Imagen | `erev0s/vampi@sha256:0a5a224b6e14ae7da6a6ea265178ff71286ff903aec74adee98f660bb0e4ca12` (`latest` al 2026-11-27, build 2026-04-07) |
| Código fuente | [erev0s/VAmPI](https://github.com/erev0s/VAmPI) commit `f16052dce83f05847133ec98f01c5193a41de7d8` (2026-04-07), el mismo del build de la imagen |
| Modo | `vulnerable=1`, `tokentimetolive=60` (el JWT dura 60 s) |
| Servidor | `Werkzeug/2.2.3 Python/3.11.15` (servidor de desarrollo de Flask) |
| Especificación | [`openapi-vampi.yml`](openapi-vampi.yml), copia de `openapi_specs/openapi3.yml` del repo; equivalente a la que sirve `/openapi.json`, salvo `servers` |
| Levantar | `docker compose -f vulnerable/docker-compose.yml up -d` y luego `curl http://localhost:5000/createdb` |

## Endpoints

"Auth" es lo que declara la especificación. "Verificado" indica que el riesgo se reprodujo a mano contra el contenedor el 2026-11-27.

| Método | Ruta | Auth | Datos sensibles | Riesgo (OWASP API 2023) | Verificado |
|---|---|---|---|---|---|
| GET | `/` | No | — | API8: expone `"vulnerable": 1` y la cabecera `Server` con versiones | Sí |
| GET | `/createdb` | No | — | API9 / API5: cualquiera reinicia y repuebla la BD | Sí |
| GET | `/me` | Sí | email, flag `admin` | Refleja el mass assignment (muestra `admin: true`) | Sí |
| GET | `/users/v1` | No | usernames, **emails** | API3: exposición de datos sin auth | Sí |
| GET | `/users/v1/_debug` | No | **contraseñas en texto plano**, flag `admin` | API3 / API9: endpoint de depuración en producción | Sí |
| POST | `/users/v1/register` | No | password | API3: mass assignment, `"admin": true` crea un administrador | Sí |
| POST | `/users/v1/login` | No | credenciales | API2: enumeración de usuarios (mensajes distintos); API4: sin rate limiting | Enumeración: sí. Fuerza bruta: pendiente de k6 (Fase 4.1) |
| GET | `/users/v1/{username}` | No | email | API8 (inyección): **SQLi**, el SQL concatenado y la traza salen en la respuesta | Sí |
| PUT | `/users/v1/{username}/email` | Sí | email | API1: BOLA; API4: regex DoS en la validación del email | Pendiente (Newman) |
| PUT | `/users/v1/{username}/password` | Sí | password | **API1 BOLA**: cualquier usuario cambia la contraseña de otro (responde 204) | Sí |
| DELETE | `/users/v1/{username}` | Sí (admin) | — | API5: autorización por función. Combinado con el mass assignment, cualquiera se vuelve admin y borra usuarios | Pendiente (Newman) |
| GET | `/books/v1` | No | títulos y dueños | API3: lista los libros de todos sin auth | Sí |
| POST | `/books/v1` | Sí | secret | — | — |
| GET | `/books/v1/{book_title}` | Sí | **secret de otros** | **API1 BOLA**: cualquier usuario autenticado lee el secreto de otro | Sí |

## Diferencias con la lista de referencia del plan

- **`/me`** y **`/`** no estaban en la tabla del plan; se agregaron.
- **`/createdb`** está en la especificación y se trata como endpoint expuesto (API9).
- El JWT de VAmPI lleva el **username** en `sub` y caduca en 60 s con este `tokentimetolive`. La colección de Newman debe hacer login justo antes de cada prueba autenticada.

## Contrato que la versión endurecida debe respetar

Para que la misma colección de Newman sirva en ambas versiones (ver "Contrato compartido" en `PLAN.md`):

| Endpoint | Request (VAmPI) | Respuesta exitosa (VAmPI) |
|---|---|---|
| `POST /users/v1/register` | `{"username", "password", "email"}` | `{"message": "...", "status": "success"}` |
| `POST /users/v1/login` | `{"username", "password"}` | `{"auth_token": "<JWT>", "message": "...", "status": "success"}` |
| `POST /books/v1` | `{"book_title", "secret"}` | — |
| `GET /books/v1/{book_title}` | — | `{"book_title", "owner", "secret"}` |
| `GET /books/v1` | — | `{"Books": [{"book_title", "user"}]}` |
| `GET /users/v1` | — | `{"users": [{"email", "username"}]}` (la endurecida quita `email`) |
| `PUT /users/v1/{username}/password` | `{"password"}` | 204 (la endurecida exige además la contraseña actual) |

Nombres a conservar: `auth_token`, `book_title`, `secret`, `Books`, `users`. La versión endurecida agrega `refresh_token` al login sin quitar `auth_token`.
