---
name: seguridad-aplicaciones
description: Criterio de seguridad para aplicaciones y suites SaaS multitenant — aislamiento por inquilino (tenant desde el token verificado, filtros fail-closed, RLS, inquilino en cachés, colas, idempotencia y auditoría, acceso de soporte, baja de inquilinos), OAuth 2.0/OIDC y JWT (audiencia por sistema, typ, PKCE, BFF, revocación entre sistemas, sin tokens en localStorage), archivos subidos (magic bytes, Content-Type del servidor, sandbox), cadena de suministro y puertas de CI (fijación, SBOM, secretos, builds sin mocks ni credenciales de prueba) y revisiones OWASP ASVS 5.0, Top 10:2025 y API Security Top 10 2023 con veredicto por capítulo y kit de pruebas adversariales. Úsala siempre que un diseño, PR, revisión o incidente toque login, logout, tokens, autorización, multi-tenant, IdP federado, subida o descarga de archivos, pipelines o despliegues de un sistema con datos de clientes, o cuando pidan una auditoría de seguridad, aunque el usuario no hable de seguridad ni de OWASP.
license: MIT
metadata:
  categoria: seguridad
  version: "2.0.0"
  idioma: es
  fuentes: "TheDebugDuck: 02, 12; normas públicas: OWASP ASVS 5.0.0, Top 10:2025, API Security Top 10 2023, Multi-Tenant Security Cheat Sheet, NIST SSDF 1.1, RFC 9700/9068/7636/8725/8693"
  relacionadas: "contratos-api, datos-persistencia, resiliencia-operacion, consistencia-distribuida"
---

# Seguridad de aplicaciones

Conocimiento destilado de TheDebugDuck (videos 02 y 12) con correcciones, ampliado «(complemento)» con OWASP ASVS 5.0, Top 10:2025, API Security Top 10 2023, la guía multitenant de OWASP y NIST SSDF. Tesis común: **la forma válida no garantiza un contenido, un estado ni un dueño válidos**. Una extensión correcta no hace segura una "imagen"; una firma JWT correcta no hace legítimo a quien la presenta ni significa que el token sea para este sistema o para este inquilino. El control se pone donde está la confianza (el servidor, el contenido real, un estado revocable, el claim verificado), no donde lo declara el cliente.

## Cómo usar esta skill

1. Identifica el activo y quién lo consume después: ¿quién abre el archivo y con qué sesión? ¿qué puede hacer un token robado, en qué sistemas y durante cuánto tiempo? ¿qué inquilino es dueño de cada dato y de dónde sale ese inquilino en la petición?
2. Elige el modo:
   - **Decisión de diseño o PR concreto:** recorre la matriz, lee la referencia del caso y entrega con el formato A.
   - **Revisión o auditoría de un sistema (ASVS):** fija el nivel (L2 base SaaS; L3 para el IdP o el autorizador), sigue [`references/mapeo-asvs-5.md`](references/mapeo-asvs-5.md), pasa la lista multitenant de [`references/aislamiento-multitenant.md`](references/aislamiento-multitenant.md), propone los casos de [`references/kit-adversarial-saas.md`](references/kit-adversarial-saas.md) que falten y entrega con el formato B.
3. Incluye siempre **la ventana de exposición residual** y **la prueba que lo demuestra** (curl con MIME falsificado, token robado tras logout, portador del inquilino A contra un recurso de B).

## Índice de referencias

| Tema | Archivo | Léelo cuando… |
|---|---|---|
| Validación y servicio de archivos subidos | `references/02-validacion-de-archivos.md` | uploads, adjuntos, previsualizaciones, buckets, URLs prefirmadas |
| JWT, refresh tokens, revocación, almacenamiento en el cliente | `references/12-jwt-diseno-seguro.md` | login/logout, "cerrar sesión en todos", cambio de contraseña, SPA con tokens |
| OAuth 2.0, OIDC y tokens en una suite «(complemento)» | `references/oauth-oidc-y-tokens.md` | varios sistemas confían en un IdP, audiencia, `typ`, PKCE, BFF, SSO, servicio a servicio, revocación entre sistemas, IdP federado |
| Aislamiento multitenant «(complemento)» | `references/aislamiento-multitenant.md` | SaaS con varios clientes, `tenant_id`, filtros globales, RLS, cachés/colas/idempotencia, soporte y suplantación, suspensión y baja de inquilinos |
| Cadena de suministro, CI y build de producción «(complemento)» | `references/cadena-de-suministro-y-ci.md` | lockfiles, imágenes, acciones de CI, SBOM, escaneo de secretos, mocks o credenciales de prueba en el build, entorno por defecto |
| Revisión OWASP ASVS 5.0 «(complemento)» | `references/mapeo-asvs-5.md` | piden una auditoría o revisión de seguridad, nivel L1/L2/L3, veredicto por capítulo, severidad |
| Kit adversarial de la suite «(complemento)» | `references/kit-adversarial-saas.md` | hay que escribir o exigir las pruebas que demuestran los controles (58 casos en 6 familias) |

Temas de seguridad cubiertos en otras skills: ReDoS y reglas WAF → `resiliencia-operacion`; firma HMAC de webhooks → `consistencia-distribuida`; IDs expuestos y autorización por objeto en el modelo de datos → `datos-persistencia`; códigos 401/403 y errores → `contratos-api`.

## Principios (y por qué)

1. **Todo lo que viaja en la petición lo decide quien la envía**: nombre, extensión, MIME, `accept`, claims no verificados, el inquilino en la ruta o en una cabecera. Trátalo como no confiable; el atacante no usa tu formulario, usa curl.
2. **Inspecciona el contenido, no la etiqueta**: magic bytes con una librería de firmas, y decodificar/re-codificar si vas a procesarlo. Aun así, estructura válida ≠ contenido seguro (políglotas, PDF con acciones, XLSX con fórmulas).
3. **El servidor decide cómo se sirve**: `Content-Type` del tipo detectado, `X-Content-Type-Options: nosniff`, `Content-Disposition: attachment` para formatos complejos y, idealmente, un dominio separado sin cookies de sesión. La mayoría del daño ocurre al **servir**, no al subir.
4. **Diseña la revocación antes que el login.** Un token stateless no se puede invalidar: la ventana de exposición es su TTL. Access en minutos + refresh revocable en servidor + evento de seguridad que revoca.
5. **Tokens fuera del alcance de JavaScript**: cookie `HttpOnly` + `Secure` + `SameSite` (con defensa CSRF) o patrón BFF. `localStorage` es legible por cualquier script inyectado.
6. **Elige el modelo por la arquitectura, no por la moda**: sesiones de servidor en un store en memoria son más simples y revocables al instante para un solo backend; JWT paga en entornos multi-servicio o federados.
7. **El código generado por IA reproduce el tutorial promedio** (check de extensión + MIME; JWT largo en `localStorage`): revísalo con estos criterios, no porque "pasa los tests con el navegador".
8. **El inquilino sale del token verificado y su ausencia cierra** «(complemento)». Un filtro que se apaga cuando falta el inquilino convierte un claim olvidado en una fuga de todos los clientes; por eso, sin inquilino, ninguna fila, y una salvaguarda en base de datos (RLS) detrás.
9. **Cada sistema acepta solo tokens emitidos para él** «(complemento)»: `aud` por sistema, `iss` URL fija, `typ: at+jwt`, algoritmo en lista blanca y ningún secreto simétrico compartido. Con audiencia única, el sistema menos protegido es la puerta de todos.
10. **La revocación debe alcanzar a todos los que confían** «(complemento)». El logout del IdP no expulsa de un satélite que valida offline; el TTL del access token es la ventana real de la suite.
11. **Todo estado compartido es una frontera de inquilino** «(complemento)»: cachés, colas, claves de idempotencia, cupos, revocación, índices, logs y trabajos en segundo plano llevan inquilino y sujeto en la clave.
12. **El privilegio de plataforma es un rol, no una pertenencia** «(complemento)». Derivarlo de «ser del inquilino operador» da superadministración a cualquier cuenta de ese inquilino; el acceso de soporte es motivado, corto, con MFA y visible para el cliente.
13. **Una puerta que no bloquea es documentación** «(complemento)». Lo que no corre en CI como check requerido no protege; un build de producción que contiene el mock de login es una credencial publicada.
14. **Las condiciones excepcionales fallan cerradas** «(complemento)» (A10:2025): sin almacén de revocación, sin política, sin JWKS o sin secreto, el sistema no arranca o deniega; nunca degrada en silencio a un modo inseguro.

## Matriz "si ves X → considera Y"

| Si ves… | Riesgo | Considera… |
|---|---|---|
| `originalname.endsWith('.jpg')`, `file.mimetype ===` como validación | archivo activo (HTML/SVG) almacenado | magic bytes + allowlist + re-codificar imágenes + nombre generado por el servidor |
| Servir el archivo con el `Content-Type` recibido o previsualizarlo en `<iframe>` | XSS almacenado con la sesión interna | tipo detectado + `nosniff` + `attachment` + dominio sandbox / `CSP: sandbox` |
| Subida directa a bucket con URL prefirmada | el backend nunca ve el archivo | bucket de cuarentena + escaneo asíncrono por evento antes de publicar |
| Office/PDF que deben abrirse internamente | macros, fórmulas, enlaces de phishing, XXE, zip bombs | CDR, extracción de datos estructurados, límites de descompresión |
| JWT de horas usado para todo, sin refresh | token robado válido hasta que expira | access 5–15 min + refresh revocable y rotado con detección de reuso |
| Logout o cambio de contraseña que solo borra el token local | el atacante sigue dentro | revocar refresh del usuario; `token_version`/`password_changed_at` comparado con `iat` |
| `localStorage.setItem('token', …)` | exfiltración por XSS | cookie HttpOnly/Secure/SameSite + anti-CSRF, o BFF |
| Tabla SQL de tokens revocados consultada en cada request | coste de estado central sin sus ventajas | denylist de `jti` en Redis con TTL = vida restante, o introspección de tokens opacos en el gateway |
| Datos sensibles en el payload del JWT | payload legible (base64url) | solo identificadores y claims mínimos |
| Monolito web con un backend y necesidad de expulsar usuarios al instante | complejidad innecesaria de JWT | sesiones de servidor en Redis |
| `!ctx.TenantId.HasValue \|\| x.TenantId == ctx.TenantId` «(complemento)» | sin inquilino no hay WHERE: fuga de todos los clientes | filtro fail-closed + exención explícita y auditada + RLS |
| `tenantId` tomado de la ruta, una cabecera, el cuerpo, `?tenant=` o `sessionStorage` «(complemento)» | BOLA entre inquilinos | inquilino del claim verificado; comparar con la ruta y denegar si difiere |
| Una sola audiencia para todos los sistemas de la suite «(complemento)» | un token de un satélite vale en todos | `aud` por sistema + `typ: at+jwt` + intercambio de tokens hacia otros sistemas |
| Satélite que recibe usuario y contraseña para pedir un token (ROPC) «(complemento)» | cada sistema ve la contraseña | SSO con código + PKCE y BFF |
| SDK que acepta HS256 con un secreto compartido «(complemento)» | quien verifica puede firmar para todos | solo asimétrico con JWKS; `iss` y `aud` obligatorios |
| `idem:{clave}`, `revoke:{correo}`, cupo solo por usuario «(complemento)» | confusión o DoS entre inquilinos | claves con inquilino y sujeto; cupos por inquilino |
| Consumidor de eventos que cambia roles o estado de inquilino con lo que trae el mensaje «(complemento)» | escalada o reactivación forjada (A08) | permisos de publicación por servicio + revalidar contra el agregado + contexto de inquilino |
| `is_internal_admin` derivado del inquilino; `switch-tenant` sin motivo «(complemento)» | superadministración por pertenencia | permiso de plataforma explícito, step-up MFA, portador corto con `act`, auditoría visible al cliente |
| Configuración de IdP con `TenantId` del cuerpo; enlace por correo «(complemento)» | toma de cuentas de otro inquilino | inquilino del contexto; enlace por (`iss`, `sub`) |
| URLs de IdP, webhooks o `healthUrl` que fija el inquilino «(complemento)» | SSRF (API7) | `https`, resolución DNS, rangos privados denegados, lista permitida de salida |
| Mock de login o usuarios de prueba importados por la raíz de composición «(complemento)» | credencial publicada en el bundle | el build falla si el grafo incluye el mock; prueba sobre `dist/` |
| Chart o imagen con entorno por defecto `Development` «(complemento)» | bypass de autenticación por omisión | producción por defecto; overlays explícitos |
| CI rojo permanente, sin protección de rama, gates solo locales «(complemento)» | nada bloquea (A03/A08) | checks requeridos, jobs separados, gates en CI |
| Almacén de revocación que cae a memoria si falta Redis «(complemento)» | revocación incoherente entre réplicas (A10) | arranque que falla en producción |

## Preguntas de revisión

1. ¿Dónde se inspecciona el contenido real del archivo y quién decide el `Content-Type` al servirlo?
2. ¿Quién abre los archivos después, con qué privilegios de sesión y desde qué dominio?
3. ¿Hay pruebas que atacan la API directamente con MIME/extensión falsificados y archivos políglotas?
4. ¿Cuál es el TTL del access token y la ventana máxima aceptable tras un robo?
5. ¿Qué eventos (cambio de contraseña, logout global, alerta de fraude) revocan qué tokens y dónde?
6. ¿Dónde se guardan los tokens en el cliente y cuál es la defensa contra XSS y CSRF?
7. ¿Se rotan los refresh tokens y se detecta su reutilización?
8. «(complemento)» ¿De qué claim sale el inquilino, es inmutable, se llama igual en el emisor y en cada consumidor, y qué ocurre si falta?
9. «(complemento)» ¿Cada sistema valida su propia `aud`, `iss`, `typ` y lista de algoritmos? ¿Qué pasa con un token de otro sistema?
10. «(complemento)» ¿Cuánto tarda un bloqueo o un logout global en surtir efecto en cada sistema de la suite?
11. «(complemento)» ¿Qué cachés, colas, claves de idempotencia, cupos, índices o trabajos no llevan inquilino?
12. «(complemento)» ¿Cómo se concede, limita y audita (para el cliente) el acceso de soporte o de plataforma?
13. «(complemento)» ¿Qué check requerido impediría fusionar un cambio que rompe el aislamiento o mete el mock en el build de producción?
14. «(complemento)» ¿Qué veredicto tiene cada capítulo de ASVS 5.0 y qué fixture adversarial falta para cada hallazgo?

## Precisiones que los videos simplifican (no las repitas)

- Un SVG en `<img>` **no** ejecuta scripts; el riesgo es abrirlo directamente o embeberlo en `<iframe>`, `<object>` o `<embed>`.
- Vía HTTP el navegador decide por `Content-Type` (y sniffing), no por la extensión. `archivo.jpg.html` no pasa un `endsWith('.jpg')` bien anclado; el problema son validaciones débiles o almacenes que infieren el tipo por la última extensión.
- `.xlsx` no contiene macros (eso es `.xlsm`); su firma ZIP la comparten DOCX, JAR y APK.
- El problema del JWT es la **revocación**, no que "exponga contraseñas"; lo que se expone es el payload.
- `HttpOnly` impide leer el token, no que un XSS haga peticiones autenticadas desde la página; las cookies traen CSRF, que se mitiga con `SameSite` y token anti-CSRF **validado en el servidor** (uno que solo genera el cliente no protege).
- Las sesiones de servidor escalan con un store en memoria; el anti-patrón es la tabla SQL consultada en cada clic. Referencias: RFC 7009 (revocación), RFC 7662 (introspección), RFC 9700 (OAuth 2.0 Security BCP), RFC 9449 (DPoP).
- «(complemento)» Validar la firma no basta: un token bien firmado para otra audiencia, de otro tipo (ID token) o sin `exp` debe rechazarse.
- «(complemento)» Que una API «tome el tenant del claim» no la aísla si el emisor no emite ese claim: contrasta el contrato con tokens del emisor real, no con los que firma tu emisor de pruebas.
- «(complemento)» Un GUID no es un control de acceso: los listados lo publican.
- «(complemento)» En Top 10:2025, SSRF forma parte de A01; A03 es la cadena de suministro y A10 el manejo de condiciones excepcionales. No mezcles la numeración de 2021.
- «(complemento)» ASVS 5.0 renumeró los requisitos: no cites identificadores de 4.0.3 ni inventes `vX.Y.Z`; si no lo cotejaste, cita el capítulo.

## Formato de salida

**A. Decisión o PR concreto**

```
Riesgo: <qué puede hacer un atacante y a quién (qué inquilino) afecta>, en una línea.
Control: <dónde se pone la confianza y el mecanismo concreto>.
Ventana residual: <qué sigue expuesto, en qué sistemas y cuánto tiempo>.
Prueba: <petición o test que demuestra que el control funciona (id del kit si aplica)>.
Trade-offs: <UX, latencia, complejidad, CSRF>.
Fuente: <referencia(s) y video(s) o norma>.
```

**B. Revisión de un sistema** «(complemento)»

```
Alcance: <repositorio, commit, entornos, nivel ASVS por sistema, ADRs de base>
Resumen: <3-5 líneas; tabla de severidades>

### <SISTEMA>-SEC-<nn> — <título>
- Severidad: Crítica | Alta | Media | Baja · Complejidad: Baja | Media | Alta
- Evidencia: <archivo:línea, comando o consulta>
- Ataque / impacto: <quién puede hacer qué a qué inquilino>
- Mapeo: ASVS 5.0 <capítulo> · Top 10:2025 <Axx> · API Top 10 2023 <APIx> · clase multitenant
- Gap existente: <id o "nuevo">
- Recomendación: <control y dónde vive>
- Fixture: <caso del kit o prueba nueva>

Fortalezas: <control — evidencia>
Veredicto por capítulo: | Capítulo | Cumple / Parcial / No cumple / No aplica | Motivo e ids |
Pendientes «A verificar»: <lo que no se pudo comprobar y cómo comprobarlo>
```
