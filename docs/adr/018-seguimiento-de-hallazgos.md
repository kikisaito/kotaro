# ADR-018 · Seguimiento de hallazgos por huella y cobertura

- **Estado**: Aceptada · **Fecha**: 2026-11-28 · **Basada en**: ADR-014 de hindama

## Contexto

El valor de Kotaro está en el ciclo completo: detectar, que el usuario corrija, volver a probar y confirmar. Para eso un hallazgo tiene que reconocerse como "el mismo" entre ejecuciones, y no se puede dar por resuelto algo que la nueva ejecución ni siquiera evaluó (por ejemplo, porque se canceló o porque la credencial venció).

## Decisión

- **Tres tablas**: `findings` (la falla lógica, con su estado actual), `finding_occurrences` (cada detección, con su evidencia enmascarada y truncada a 10 KB) y `finding_events` (cada cambio de estado, solo inserción).
- **Huella**: `(proyecto, módulo, tipo de hallazgo, operación, identidad)`. La operación es estable por `(método, ruta normalizada)` y sobrevive a nuevas versiones del contrato; las identidades se borran de forma lógica. Sin identidad concreta se usa la anónima.
- **Cobertura**: `results` guarda una fila por cada celda `(ejecución, módulo, operación, identidad)` evaluada **por completo**. Un hallazgo abierto solo pasa a `resolved` si la ejecución tiene esa celda con veredicto `pass` o `fail` y no lo volvió a detectar. Lo no evaluado conserva su estado.
- **Estados**: `new`, `persistent`, `resolved`, `regression`, `accepted` (con `accepted_risk` o `false_positive` y una justificación obligatoria). Las transiciones válidas las comprueba la BD.
- **Catálogo**: cada hallazgo usa un tipo de `finding_types`, que trae OWASP, CWE, severidad por defecto, la **recomendación de hardening** y, cuando existe, la mitigación del gateway que activa el paquete de protección ([ADR-019](019-paquete-de-proteccion.md)).

## Consecuencias

- "Resuelto" significa "se volvió a probar y ya no falla", no "no apareció esta vez".
- La matriz identidad × operación sale de `results` sin datos extra.
- Hay que escribir la celda al **terminar** de evaluarla: una celda a medias no deja fila.

## Alternativas descartadas

- **Comparar solo la lista de hallazgos entre dos ejecuciones**: una ejecución cancelada "resolvería" todo lo que no alcanzó a probar.
- **Un hallazgo nuevo por ejecución**: sin historial ni regresiones.
