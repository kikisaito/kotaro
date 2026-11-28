-- =============================================================================
--  0005 · Catálogo inicial de tipos de hallazgo con su recomendación (R3, ADR-018)
-- =============================================================================
--  Cada código es estable: forma parte de la huella de los hallazgos. Si una
--  recomendación cambia, se actualiza el texto, nunca el código. Los módulos
--  (fase 7) solo pueden emitir tipos de este catálogo (FK).
--  gateway_mitigation: lo que activa el paquete de protección (ADR-019). Nulo
--  significa que solo se corrige en el código de la API.

INSERT INTO platform.finding_types
    (code, module, owasp_category, cwe, default_severity, title, recommendation, reference_links, gateway_mitigation)
VALUES
-- Autenticación (API2) -----------------------------------------------------------
('authentication.no_auth_required', 'authentication', 'API2:2023', 'CWE-306', 'high',
 'Operación protegida accesible sin credenciales',
 $r$La operación responde con éxito sin enviar credenciales, aunque el contrato declara seguridad. Exige autenticación en el servidor para cada operación protegida (un decorador o middleware que falle cerrado: sin token válido, 401), en lugar de depender de que el cliente envíe el token. Kotaro lo hace con `@require_auth`, que se aplica antes de cualquier lógica de la operación.$r$,
 '["https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/", "https://cwe.mitre.org/data/definitions/306.html"]', NULL),

('authentication.invalid_token_accepted', 'authentication', 'API2:2023', 'CWE-287', 'critical',
 'Se acepta un token vacío, vencido o con la firma alterada',
 $r$La API aceptó un token que debió rechazar. Verifica siempre la firma con un algoritmo fijo (nunca el que indica el propio token, ni `none`), y exige `exp`, `iat`, `aud`, `iss` y el tipo de token. Rechaza con 401 cualquier token que no pase todas las comprobaciones. Ver la ADR-004 de Kotaro.$r$,
 '["https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/", "https://cwe.mitre.org/data/definitions/287.html"]', NULL),

('authentication.weak_token_secret', 'authentication', 'API2:2023', 'CWE-347', 'critical',
 'El secreto de firma de los tokens es débil o conocido',
 $r$Los tokens están firmados con un secreto adivinable, lo que permite forjarlos. Genera un secreto aleatorio de al menos 32 bytes, guárdalo fuera del código (variables de entorno o un gestor de secretos), y haz que la API no arranque si falta o es corto. Rota el secreto de inmediato: todas las sesiones actuales quedarán invalidadas.$r$,
 '["https://cwe.mitre.org/data/definitions/347.html"]', NULL),

-- Configuración (API8) -------------------------------------------------------------
('configuration.missing_header.hsts', 'configuration', 'API8:2023', 'CWE-319', 'medium',
 'Falta Strict-Transport-Security',
 $r$Sin HSTS, un atacante en la red puede degradar la conexión a HTTP. Envía `Strict-Transport-Security` con `max-age` de al menos un año (`31536000`) e `includeSubDomains` en todas las respuestas HTTPS. Lo mejor es ponerlo en el gateway, para que cubra también los errores.$r$,
 '["https://owasp.org/www-project-secure-headers/"]', 'hsts'),

('configuration.missing_header.content_type_options', 'configuration', 'API8:2023', 'CWE-693', 'low',
 'Falta X-Content-Type-Options',
 $r$Sin `X-Content-Type-Options: nosniff`, un navegador puede interpretar una respuesta JSON como otro tipo de contenido. Envíala en todas las respuestas, incluidos los errores.$r$,
 '["https://owasp.org/www-project-secure-headers/"]', 'security_headers'),

('configuration.missing_header.csp', 'configuration', 'API8:2023', 'CWE-693', 'low',
 'Falta Content-Security-Policy',
 $r$Una API JSON no sirve scripts ni HTML, así que su política puede prohibirlo todo: `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`. Así, si alguna respuesta se renderiza en un navegador, no puede ejecutar nada.$r$,
 '["https://owasp.org/www-project-secure-headers/"]', 'security_headers'),

('configuration.missing_header.frame_options', 'configuration', 'API8:2023', 'CWE-1021', 'low',
 'Falta protección contra el enmarcado',
 $r$Envía `X-Frame-Options: DENY` (y `frame-ancestors 'none'` en la CSP) para que ninguna página pueda incrustar las respuestas de la API.$r$,
 '["https://cwe.mitre.org/data/definitions/1021.html"]', 'security_headers'),

('configuration.cors_permissive', 'configuration', 'API8:2023', 'CWE-942', 'high',
 'CORS acepta cualquier origen con credenciales',
 $r$La API refleja cualquier `Origin` y permite credenciales, así que cualquier sitio puede hacer peticiones autenticadas en nombre del usuario. Usa una lista blanca explícita de orígenes, nunca `*` ni el reflejo del origen recibido, y habilita credenciales solo si de verdad las usas con cookies.$r$,
 '["https://cwe.mitre.org/data/definitions/942.html"]', 'cors_restrict'),

('configuration.verbose_errors', 'configuration', 'API8:2023', 'CWE-209', 'medium',
 'Los errores exponen detalles internos',
 $r$Las respuestas de error incluyen trazas, consultas SQL, rutas de archivos o versiones. Devuelve un mensaje genérico con un identificador de petición, y guarda el detalle solo en el log del servidor, enlazado por ese identificador. Desactiva el modo de depuración en producción.$r$,
 '["https://cwe.mitre.org/data/definitions/209.html"]', 'generic_errors'),

('configuration.server_banner', 'configuration', 'API8:2023', 'CWE-200', 'info',
 'El servidor anuncia su software y versión',
 $r$Las cabeceras `Server` o `X-Powered-By` dicen qué software y qué versión usa la API, lo que facilita buscar vulnerabilidades conocidas. Ocúltalas (por ejemplo, `server_tokens off` en Nginx) y mantén el software actualizado de todos modos.$r$,
 '["https://cwe.mitre.org/data/definitions/200.html"]', 'hide_server_info'),

('configuration.no_tls', 'configuration', 'API8:2023', 'CWE-319', 'high',
 'La API acepta tráfico sin cifrar',
 $r$La API responde por HTTP sin redirigir a HTTPS, así que credenciales y tokens viajan en claro. Sirve solo por HTTPS (TLS 1.2 o 1.3), redirige el HTTP con 301 y activa HSTS.$r$,
 '["https://cwe.mitre.org/data/definitions/319.html"]', 'tls_only'),

-- Acceso a objetos (API1, BOLA) -------------------------------------------------------
('object_access.foreign_resource_read', 'object_access', 'API1:2023', 'CWE-639', 'high',
 'Una identidad lee un recurso de otra',
 $r$La operación devuelve un objeto que pertenece a otra identidad: es la vulnerabilidad más común en APIs (BOLA). Comprueba en el servidor, en **cada** operación que recibe un identificador, que el objeto pertenece al usuario autenticado: filtra la consulta por dueño y responde 404 si no es suyo. Como defensa en profundidad, Row-Level Security en la base de datos (ADR-003 de Kotaro). Los identificadores aleatorios ayudan, pero no sustituyen la comprobación.$r$,
 '["https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/", "https://cwe.mitre.org/data/definitions/639.html"]', NULL),

('object_access.foreign_resource_write', 'object_access', 'API1:2023', 'CWE-639', 'critical',
 'Una identidad modifica o borra un recurso de otra',
 $r$Una identidad pudo modificar o borrar un objeto ajeno, lo que puede llevar a la toma de cuentas o la pérdida de datos. Aplica la misma comprobación de propiedad que en la lectura, también en las operaciones de escritura y borrado, y hazla antes de cualquier efecto. Con RLS, usa la misma condición en `USING` y en `WITH CHECK`.$r$,
 '["https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"]', NULL),

-- Acceso a funciones (API5, BFLA) ------------------------------------------------------
('function_access.admin_operation_allowed', 'function_access', 'API5:2023', 'CWE-285', 'critical',
 'Una identidad sin rol de administrador ejecuta una operación de administración',
 $r$Una operación que la política declara solo para administradores la ejecutó una identidad normal. Comprueba el rol en el servidor en cada operación de administración (un decorador que lea el rol actual desde la base de datos, no desde un dato que envía el cliente) y deniega por defecto. Considera exigir un segundo factor para los administradores (ADR-008 de Kotaro).$r$,
 '["https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/", "https://cwe.mitre.org/data/definitions/285.html"]', NULL),

-- Propiedades (API3, BOPLA) ------------------------------------------------------------------
('properties.undeclared_field_exposed', 'properties', 'API3:2023', 'CWE-213', 'medium',
 'La respuesta incluye campos no declarados en el contrato',
 $r$La API devuelve propiedades que el contrato no declara, que pueden incluir datos internos o sensibles (hashes, roles, banderas). Define un esquema de salida explícito por operación y serializa solo esos campos, en lugar de devolver el objeto completo de la base de datos.$r$,
 '["https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/"]', NULL),

('properties.mass_assignment', 'properties', 'API3:2023', 'CWE-915', 'high',
 'La API acepta modificar campos protegidos (mass assignment)',
 $r$La API aceptó un campo que el cliente no debería poder fijar (por ejemplo, un rol o el dueño de un objeto). Valida la entrada con un esquema que rechace los campos no permitidos (`extra="forbid"` en Pydantic) y, como segunda barrera, quita al usuario de la base de datos el permiso de escribir esas columnas (ADR-002 de Kotaro).$r$,
 '["https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/", "https://cwe.mitre.org/data/definitions/915.html"]', NULL),

-- Consumo de recursos (API4) ------------------------------------------------------------------
('resource_consumption.no_rate_limit', 'resource_consumption', 'API4:2023', 'CWE-770', 'medium',
 'Sin límite de peticiones',
 $r$Una ráfaga corta de peticiones se atendió completa, sin ningún 429. Aplica un límite por IP en el gateway y otro por usuario en la API, y responde 429 con `Retry-After` al superarlos.$r$,
 '["https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/", "https://cwe.mitre.org/data/definitions/770.html"]', 'rate_limit_global'),

('resource_consumption.login_no_rate_limit', 'resource_consumption', 'API4:2023', 'CWE-307', 'high',
 'El login no frena los intentos repetidos',
 $r$La operación de login acepta intentos fallidos sin límite, lo que permite adivinar contraseñas. Limita los intentos por IP **y** por nombre de usuario (un ataque desde muchas IPs solo lo frena el segundo), con bloqueo temporal y creciente de la cuenta, y registra cada fallo. Ver la ADR-005 de Kotaro.$r$,
 '["https://cwe.mitre.org/data/definitions/307.html"]', 'rate_limit_route'),

('resource_consumption.no_body_limit', 'resource_consumption', 'API4:2023', 'CWE-770', 'medium',
 'Sin límite de tamaño del cuerpo',
 $r$La API aceptó cuerpos de tamaño creciente sin rechazarlos, lo que permite agotar su memoria. Fija un tamaño máximo en el gateway y otro igual en la aplicación como respaldo, y responde 413 al superarlo.$r$,
 '["https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/"]', 'body_size_limit'),

('resource_consumption.unbounded_pagination', 'resource_consumption', 'API4:2023', 'CWE-770', 'low',
 'La paginación no tiene tamaño máximo',
 $r$La operación de listado acepta un tamaño de página arbitrario y devuelve todos los registros pedidos. Fija un tamaño máximo en el servidor (por ejemplo, 50) e ignora o rechaza valores mayores.$r$,
 '["https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/"]', NULL),

-- Inyección SQL (CWE-89) ------------------------------------------------------------------------
('sql_injection.error_based', 'sql_injection', 'API8:2023', 'CWE-89', 'critical',
 'Indicio de inyección SQL: el parámetro provoca un error de la base de datos',
 $r$Un carácter especial en el parámetro provocó un error de SQL, señal de que el valor se concatena en la consulta. Usa siempre consultas parametrizadas o un ORM, nunca construyas SQL con concatenación o interpolación de cadenas, y no devuelvas los errores de la base de datos al cliente. Como segunda barrera, conecta la API con un usuario de base de datos sin permisos de DDL.$r$,
 '["https://cwe.mitre.org/data/definitions/89.html", "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"]', NULL),

('sql_injection.boolean_based', 'sql_injection', 'API8:2023', 'CWE-89', 'high',
 'Indicio de inyección SQL: la respuesta cambia con condiciones booleanas',
 $r$La respuesta cambia según una condición lógica inyectada en el parámetro, señal de que el valor forma parte de la consulta. La corrección es la misma que para la inyección basada en errores: consultas parametrizadas siempre, y un usuario de base de datos con privilegios mínimos.$r$,
 '["https://cwe.mitre.org/data/definitions/89.html"]', NULL),

-- Escáneres externos (fase 8) ---------------------------------------------------------------------
('zap.alert', 'zap', 'API8:2023', NULL, 'medium',
 'Alerta del escaneo de ZAP',
 $r$ZAP encontró un problema durante el escaneo guiado por el contrato. El detalle de la evidencia indica la regla de ZAP que lo detectó y su recomendación; revísala y corrígela en el gateway o en la API según corresponda.$r$,
 '["https://www.zaproxy.org/docs/alerts/"]', NULL),

('nuclei.template_match', 'nuclei', 'API8:2023', NULL, 'medium',
 'Coincidencia de una plantilla de Nuclei',
 $r$Una plantilla de Nuclei coincidió con la API (exposición o configuración insegura). El detalle de la evidencia indica la plantilla y su referencia; revísala y corrige la configuración afectada.$r$,
 '["https://github.com/projectdiscovery/nuclei-templates"]', NULL);
