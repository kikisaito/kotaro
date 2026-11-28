# ADR-008 · MFA con TOTP, obligatorio para administradores y exigido por la BD

- **Estado**: Aceptada · **Fecha**: 2026-11-28
- **Controles**: ISO 27002 8.5, 5.17; API2, API5

## Contexto

Una contraseña de admin robada da control total. Basado en la ADR de MFA de hindama.

## Decisión

TOTP RFC 6238 (implementación con la stdlib), secretos cifrados con AES-256-GCM, anti-repetición por paso de tiempo. Los endpoints de admin exigen una sesión con `amr` = `otp`. Un trigger impide que exista un admin sin MFA activo, ni siquiera creado por el owner.

## Consecuencias

El MFA de un admin no depende de que la API recuerde comprobarlo. Riesgo aceptado: la primera activación de un usuario normal se hace con una sesión de solo contraseña.

## Alternativas descartadas

WebAuthn (más fuerte, más complejo de implementar y probar) o MFA opcional para todos.
