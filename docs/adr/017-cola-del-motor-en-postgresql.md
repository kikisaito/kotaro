# ADR-017 · Cola del motor en PostgreSQL

- **Estado**: Aceptada · **Fecha**: 2026-11-28 · **Alternativa a**: ADR-012 de hindama (Redis)

## Contexto

Las ejecuciones duran minutos: no pueden correr dentro de una petición HTTP. Hace falta una cola con cancelación en menos de 5 s, una ejecución activa por proyecto, reconciliación si el worker se cae y progreso en vivo para el frontend. Hindama usa Redis con `arq` o `SAQ`.

## Decisión

- **La tabla `runs` es la cola.** La API inserta la ejecución en `queued`; el worker la toma con `SELECT … FOR UPDATE SKIP LOCKED` y la pasa a `running` en la misma transacción.
- **Una ejecución activa por proyecto**: índice único parcial sobre `project_id` donde el estado es `queued` o `running`. Lo garantiza la BD, no la API.
- **Cancelación**: la API marca `cancel_requested_at`; el worker lo revisa entre peticiones y dentro de cada módulo (≤ 5 s).
- **Latido**: el worker actualiza `heartbeat_at`. Una ejecución `running` sin latido reciente se marca `failed` con motivo `worker_lost`, y se limpian los recursos que creó.
- **Progreso en vivo**: el worker guarda el progreso en `runs` y emite `NOTIFY`; la API lo reenvía por SSE con `LISTEN`.
- El worker es un proceso aparte, con su propio rol de BD (`platform_worker`) y límite de memoria.

## Consecuencias

- Sin Redis: un servicio menos que operar, respaldar y endurecer.
- La cola hereda la durabilidad, los respaldos y el control de acceso de la BD.
- El volumen previsto (decenas de ejecuciones simultáneas) está muy por debajo de lo que `SKIP LOCKED` soporta. Si creciera mucho, la interfaz de la cola es pequeña y se podría cambiar.

## Alternativas descartadas

- **Redis con `arq`/`SAQ`** (hindama): más piezas y otra fuente de verdad sobre el estado de una ejecución.
- **Celery**: mucho más de lo necesario.
- **Hilos dentro de la API**: una ejecución larga bloquearía a Gunicorn y moriría con cada reinicio.

## Nota de implementación (fase 6)

- El progreso por SSE lee la fila de `runs` cada segundo en lugar de usar `LISTEN/NOTIFY`: con el volumen previsto la diferencia no se nota, y no hace falta una conexión dedicada por cliente. Si hiciera falta, la interfaz del stream no cambia.
- Una conexión SSE dura como mucho 5 minutos (el cliente reconecta) para no ocupar indefinidamente uno de los hilos de Gunicorn.
- La cancelación se consulta como mucho cada 0,5 s y antes de cada petición: el worker para en la siguiente petición, muy por debajo de los 5 s del requisito.
