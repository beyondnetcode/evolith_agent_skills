# Normas públicas de seguridad

Estándares, guías y RFC públicos que alimentan las referencias «(complemento)» de [`seguridad-aplicaciones`](../../skills/seguridad/seguridad-aplicaciones/SKILL.md). No son una fuente única: cada referencia declara en su encabezado qué normas usa.

## Qué se usó

| Norma | Versión | Enlace | Alimenta |
|---|---|---|---|
| OWASP Application Security Verification Standard (ASVS) | 5.0.0 (mayo de 2025) | <https://owasp.org/www-project-application-security-verification-standard/> | `mapeo-asvs-5`, `oauth-oidc-y-tokens`, `aislamiento-multitenant`, `kit-adversarial-saas` |
| OWASP Top 10 | 2025 | <https://owasp.org/Top10/> | `SKILL.md`, `cadena-de-suministro-y-ci`, `mapeo-asvs-5` |
| OWASP API Security Top 10 | 2023 | <https://owasp.org/API-Security/> | `aislamiento-multitenant`, `kit-adversarial-saas`, `mapeo-asvs-5` |
| OWASP Multi-Tenant Security Cheat Sheet | vigente | <https://cheatsheetseries.owasp.org/> | `aislamiento-multitenant` |
| OWASP Web Security Testing Guide | vigente | <https://owasp.org/www-project-web-security-testing-guide/> | `kit-adversarial-saas` |
| NIST SP 800-218 Secure Software Development Framework | 1.1 | <https://csrc.nist.gov/pubs/sp/800/218/final> | `cadena-de-suministro-y-ci` |
| CIS Critical Security Controls | v8 | <https://www.cisecurity.org/controls> | `cadena-de-suministro-y-ci` |
| SLSA | v1.0 | <https://slsa.dev/> | `cadena-de-suministro-y-ci` |
| IETF RFC 9700 (OAuth 2.0 Security BCP), 9068 (JWT access token), 7636 (PKCE), 8725 (JWT BCP), 8693 (token exchange), 9449 (DPoP), 7009, 7662 | — | <https://www.rfc-editor.org/> | `oauth-oidc-y-tokens` |
| Ley 29733 de Protección de Datos Personales y su reglamento DS 016-2024-JUS (vigente desde el 2025-03-30) | — | <https://www.gob.pe/anpd> | `aislamiento-multitenant` (baja y conservación de datos) |

## Método

1. Lectura de las normas y síntesis parafraseada orientada a decisiones de diseño y a pruebas; no se reproduce texto normativo.
2. Contraste con cuatro revisiones de seguridad de una suite SaaS multitenant real (lanzador, datos maestros y proveedor de identidad, 2026-12) para priorizar lo que falla en la práctica; los ejemplos de anti-patrones salen de ahí, anonimizados.
3. Todo lo añadido se marca «(complemento)» respecto de la fuente original de la skill (TheDebugDuck).

## Límites conocidos

- Los identificadores de requisito de ASVS 5.0 (`vX.Y.Z`) **no** se citan: la skill exige cotejarlos con el texto normativo antes de usarlos en un informe.
- Las obligaciones de la Ley 29733 y del DS 016-2024-JUS se nombran a alto nivel; la cita de artículos requiere asesoría legal.
- Fecha de análisis: 2026-12-16. Revisar cuando OWASP publique nuevas versiones de ASVS, Top 10 o API Top 10.
