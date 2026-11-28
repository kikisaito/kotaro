# ADR-003 · Row-Level Security contra BOLA

- **Estado**: Aceptada · **Fecha**: 2026-11-28
- **Controles**: API1, ISO 27002 8.3

## Contexto

BOLA (API1) es la vulnerabilidad más común y más grave de VAmPI: cualquier usuario lee los libros de otro.

## Decisión

Además del filtro por dueño en cada consulta, `books` tiene **RLS**: la API fija `app.user_id` por transacción y la política `books_owner_only` solo devuelve sus filas. Si la variable no se fija, no ve ninguna fila (falla cerrado).

## Consecuencias

Doble control independiente. Costo: cada transacción fija la variable y el seed/migraciones corren como owner (exento de RLS, sin `FORCE`).

## Alternativas descartadas

Solo el filtro en la API.
