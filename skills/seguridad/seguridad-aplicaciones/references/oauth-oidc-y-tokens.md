# OAuth 2.0, OIDC y tokens autocontenidos en una suite de sistemas

> Fuente: OWASP ASVS 5.0.0 (V9 Self-contained Tokens, V10 OAuth and OIDC, V7), RFC 9700 (OAuth 2.0 Security BCP), RFC 9068 (perfil JWT de access token), RFC 7636 (PKCE), RFC 8725 (buenas prácticas JWT), RFC 8693 (intercambio de tokens), RFC 9449 (DPoP), RFC 7009 y 7662, borrador IETF «OAuth 2.0 for Browser-Based Applications». Notas parafraseadas; ver [`fuentes/normas-publicas`](../../../../fuentes/normas-publicas/README.md). Actualiza y amplía [`12-jwt-diseno-seguro.md`](12-jwt-diseno-seguro.md); todo este archivo es «(complemento)» respecto de TheDebugDuck.

## Tesis

En una suite, **un** proveedor de identidad firma y **muchos** sistemas confían. Cada sistema debe aceptar solo tokens emitidos para él, de un emisor y una clave que conoce, del tipo correcto y vigentes; y el navegador no debe ver ningún token. Lo que se valida mal en un satélite se convierte en la puerta de toda la suite.

## 1. Validación del access token en el servidor de recursos

| Comprobación | Regla | Fallo típico |
|---|---|---|
| Algoritmo | Lista blanca explícita (p. ej. solo `RS256`/`ES256`/`PS256`); rechazar `none` | Aceptar el `alg` de la cabecera; confusión RS256→HS256 usando la clave pública como secreto |
| Clave | Por `kid` desde un JWKS de URL fija y `https`; `kid` obligatorio; recarga acotada ante `kid` desconocido | Probar todas las claves; recargar el JWKS en cada petición (DoS) |
| `iss` | Igual a la URL del emisor configurada | `issuer` literal no URL (`ums-api`), o tomado del `Host` |
| `aud` | El identificador **de este sistema**; uno por sistema | Audiencia única para toda la suite: un token de un satélite vale en todos |
| `exp`/`nbf` | `exp` obligatorio; margen ≤ 60 s | Margen de minutos; validador paralelo con otra política |
| `typ` | `at+jwt` (RFC 9068) | Aceptar un ID token o un token de otro propósito con la misma audiencia |
| `azp`/`client_id` | Disponible para autorizar operaciones de servicio (qué cliente registra qué) | Autorregistro de sistemas no ligado al cliente que llama |
| Inquilino | Claim de inquilino inmutable obligatorio en APIs de datos | Token sin inquilino que apaga los filtros |
| Firma simétrica | Nunca un secreto HS256 compartido entre sistemas: quien verifica también puede firmar | SDK que acepta HS256 «por compatibilidad» junto al JWKS |

Toda validación paralela (endpoints que validan «a mano» para cambiar de perfil o de inquilino) usa **la misma** política que el manejador principal o desaparece.

## 2. Contenido y semántica del token de la suite

Decide el perfil de token una vez (ADR) y aplícalo igual en emisor y consumidores:

- `sub` opaco y **global** (GUID); nunca correo ni nombre de usuario.
- `tenant_id` inmutable para autorizar; `tenant_code` solo informativo.
- `scope` en formato RFC 8693 (cadena separada por espacios) o un claim por alcance, pero el mismo en todos.
- `sid` en **todos** los tokens de usuario, para poder cerrar la sesión en cualquier sistema.
- `act` (RFC 8693) cuando un operador actúa en nombre de otro o en otro inquilino.
- Nada sensible en el payload: es base64url, no cifrado.
- Grafos de autorización grandes: mejor consultarlos por API con el token que incrustarlos (tamaño de cabecera, caducidad del grafo distinta de la del token).

## 3. Flujos OAuth/OIDC

| Situación | Flujo | Evita |
|---|---|---|
| Aplicación web de la suite (SPA) | **BFF**: el backend hace el flujo de código con PKCE, guarda los tokens y entrega al navegador una cookie de sesión `HttpOnly; Secure; SameSite` con `Path` por sistema | Tokens en `localStorage`/`sessionStorage`; SPA como cliente público con refresh en el navegador |
| Aplicación nativa o CLI | Código de autorización + PKCE (S256); refresh rotado | Concesión implícita |
| Satélite que necesita la identidad del usuario | Redirección al OP (SSO), nunca recibir la contraseña | ROPC: cada satélite recibe la contraseña del usuario (`/client/authenticate` con usuario y clave) |
| Servicio a servicio | `client_credentials` con secreto en bóveda o `private_key_jwt`/mTLS; audiencia del destino | Reusar el token del usuario hacia otro sistema; en su lugar, intercambio de tokens (RFC 8693) con audiencia del destino |
| Traspaso entre sistemas del lanzador | Código de un solo uso de vida corta + PKCE, o SSO del OP | `?tenant=` o sesión en la URL |

Reglas del OP (servidor de autorización):

- `redirect_uri` registrado y comparado **exacto**; sin comodines.
- `state`, `nonce` y `code_verifier` generados y guardados en el servidor (ligados a la sesión de login, un solo uso); nunca aportados por el cliente en la respuesta.
- Refresh tokens opacos, guardados con hash, rotados con detección de reuso que revoca la familia; enviados solo al OP, nunca a APIs de negocio.
- Access token de 5-15 min; la ventana residual tras un robo es su TTL.
- Descubrimiento (`/.well-known/openid-configuration`) con `issuer` y `jwks_uri` fijos por configuración, no derivados del `Host`.
- Rotación de la clave de firma con solape (JWKS con clave actual y siguiente); clave en HSM o bóveda.

Reglas del RP (cliente OIDC, incluido un IdP federado por inquilino):

- Valida `id_token`: firma, `iss` exacto, `aud`, `exp` obligatorio, `nonce` obligatorio.
- Enlaza la cuenta por (`iss`, `sub`); `email_verified` es condición, no clave (clase «nOAuth»).
- Las URLs del IdP que configura un inquilino son salientes: SSRF (API7).

## 4. Revocación en una suite

La revocación local del OP no basta: cada servidor de recursos valida offline y sigue aceptando el token hasta `exp`.

| Opción | Cuándo |
|---|---|
| Access token corto (5-15 min) + revocar refresh | Base mínima siempre |
| Evento de revocación (`sid`, `sub`, `tenant_id`) consumido por los satélites, o lista de `sid`/`jti` denegados en una caché compartida con TTL = vida restante | Cuando la ventana de 15 min es inaceptable (bloqueo por fraude, cambio de contraseña) |
| Tokens opacos + introspección (RFC 7662) en el gateway | Pocos sistemas, latencia aceptable, revocación inmediata |
| DPoP (RFC 9449) o mTLS | Cuando el robo del token es el riesgo principal |

El almacén de revocación es un **control**: en producción, si falta el almacén distribuido, el arranque debe fallar en lugar de degradar a memoria del proceso (A10:2025).

## 5. Navegador

- Ningún token al alcance de JavaScript; BFF o cookie `HttpOnly`.
- Cookies: `Secure` siempre (`CookieSecurePolicy.Always`, no «igual que la petición» detrás de un proxy TLS), `SameSite=Lax/Strict`, antiforgery **validado en el servidor** (un token CSRF que solo genera el cliente no protege), caducidad absoluta además de la deslizante.
- La sesión y los alcances viven en el servidor; lo que el navegador guarda no autoriza nada.
- Sin consolas de terceros (Grafana, Swagger) en el mismo origen: comparten cookies y CSP.

## Pruebas mínimas

Familia TOK de [`kit-adversarial-saas.md`](kit-adversarial-saas.md): otra audiencia, otro emisor, `alg: none`, RS256→HS256, expirado, sin `exp`, `nbf` futuro, `typ` erróneo, `kid` desconocido en ráfaga, firma manipulada, refresh en API de negocio, reuso de refresh, revocación propagada, contrato con tokens del emisor real.

## Preguntas de revisión

1. ¿Cada sistema tiene su `aud` y la valida? ¿Qué pasa si se presenta un token de otro sistema?
2. ¿Qué algoritmos se aceptan y quién más conoce el material de verificación?
3. ¿Se comprueba `typ` y está prohibido aceptar ID tokens como access tokens?
4. ¿Algún sistema recibe la contraseña del usuario o tokens en el navegador?
5. ¿Dónde se generan y guardan `state`, `nonce` y `code_verifier`?
6. ¿Cuánto tarda un bloqueo o un logout global en surtir efecto en cada sistema?
7. ¿Cómo se rota la clave de firma sin invalidar los tokens vivos?
