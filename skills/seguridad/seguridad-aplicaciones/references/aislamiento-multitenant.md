# Aislamiento multitenant en aplicaciones SaaS

> Fuente: OWASP Multi-Tenant Security Cheat Sheet, OWASP ASVS 5.0.0 (V8, V14, V15), OWASP API Security Top 10 2023 (API1, API4, API5) y revisiones de seguridad de una suite SaaS real (2026-12). Notas parafraseadas; ver [`fuentes/normas-publicas`](../../../../fuentes/normas-publicas/README.md). Todo este archivo es «(complemento)» respecto de la fuente original de la skill (TheDebugDuck).

## Tesis

En un SaaS multitenant, el inquilino es el **segmentador primario** de datos, configuración, acceso y APIs. La frontera no se defiende con un `WHERE tenant_id = ?` disperso: se defiende con un inquilino que sale **solo** de una identidad verificada, un filtro que **falla cerrado** cuando falta y una salvaguarda en la base de datos que actúa aunque la aplicación se equivoque. Todo estado que se comparte entre peticiones (cachés, colas, claves de idempotencia, cupos, revocación, índices, logs, trabajos en segundo plano) es una frontera más.

## 1. De dónde sale el inquilino

| Origen | Veredicto | Por qué |
|---|---|---|
| Claim verificado del token (`tenant_id` inmutable) | Correcto | Lo firma el emisor; el cliente no lo cambia |
| Subdominio o dominio del correo | Solo para **descubrir** el inquilino antes del login | No autoriza: es una pista |
| Ruta (`/tenants/{id}`), cabecera (`X-Tenant-Id`), cuerpo, `?tenant=` | Nunca autoriza | Lo decide quien envía la petición |
| `localStorage`/`sessionStorage` o sesión fabricada en el navegador | Nunca autoriza | Se edita desde DevTools |

Reglas:

- Usa un identificador **inmutable** (GUID) como claim de autorización; el código legible (`tenant_code`) es informativo. Un código renombrable o reutilizable mezcla inquilinos.
- Si la ruta lleva un id de inquilino (APIs de plataforma), compáralo con el del token y deniega si difiere, salvo rol de plataforma explícito.
- El contrato del token (nombre del claim de inquilino, semántica de `sub`, audiencia) debe ser **el mismo** en el emisor y en cada servidor de recursos. Pruébalo con tokens emitidos por el emisor real, no con un emisor de pruebas que firma lo que el satélite espera.
- `sub` debe ser global y opaco. Si es un correo o nombre de usuario único solo por inquilino, dos personas de inquilinos distintos comparten actor en auditoría, cupos y revocación.

## 2. Filtro fail-closed y salvaguarda en base de datos

| Patrón | Riesgo | Correcto |
|---|---|---|
| `!ctx.TenantId.HasValue \|\| x.TenantId == ctx.TenantId` | Sin contexto, **no hay WHERE**: un token sin inquilino lee todo | Sin contexto, ninguna fila; los caminos de sistema usan una exención explícita y auditada (`IgnoreQueryFilters()` con motivo) |
| Repositorio con sobrecarga `GetById(tenantId, id)` que ignora `tenantId` | La defensa en profundidad es decorativa | El repositorio filtra por el inquilino que recibe y lo comprueba en pruebas |
| Solo filtro de aplicación | Un error de código o un SQL crudo cruza la frontera | Row-Level Security (PostgreSQL `CREATE POLICY`, SQL Server `SECURITY POLICY`) con el inquilino en `SESSION_CONTEXT`/`set_config` por conexión |
| Inserción con `TenantId` del cuerpo | El filtro de lectura no protege las escrituras | El inquilino de toda escritura sale del contexto; los valores globales solo con rol de plataforma |
| Middleware que solo inicializa el contexto «si hay claim» | Portador autenticado sin inquilino atraviesa la API | Rechazar todo portador autenticado sin inquilino resoluble (salvo clientes de sistema declarados) |

Modelos de partición, de más a menos aislamiento: base por inquilino → esquema por inquilino → tabla compartida con `tenant_id` + RLS. La tabla compartida es aceptable con RLS y pruebas adversariales; sin ellas, es la causa habitual de fugas.

## 3. Estado compartido: cada clave lleva inquilino y sujeto

| Estado | Fuga típica | Clave correcta |
|---|---|---|
| Caché de respuestas o de autorización | Se sirve la respuesta del inquilino A al B | `{tenant}:{sub}:{recurso}:{variante}` |
| Idempotencia | `idem:{clave}` global devuelve la respuesta (con tokens) de otro | `{tenant}:{sub}:{método}:{ruta}:{hash del cuerpo}`; excluir endpoints de autenticación |
| Revocación | `revoke:{correo}` expulsa al homónimo de otro inquilino | `revoke:{tenant}:{userId}` o por `sid` |
| Límite de frecuencia | Solo por usuario: un inquilino grande agota la capacidad común | Cupo por usuario **y** por inquilino (según plan) |
| Índice de búsqueda | Un índice común sin filtro obligatorio | Índice por inquilino o filtro forzado en el cliente del índice |
| Logs y métricas | Sin inquilino no se investiga; con datos de otro inquilino se filtra | Inquilino como propiedad estructurada; acceso a logs por inquilino |
| Caché del navegador (React Query, SWR) | Tras cambiar de usuario o inquilino se ven datos anteriores | Clave con inquilino o remontar el cliente de caché al cambiar de sesión o perfil |

## 4. Colas, eventos y trabajos en segundo plano

- Todo mensaje lleva `tenantId`; el consumidor **fija el contexto de inquilino** antes de tocar datos. Un consumidor sin contexto con un filtro fail-open opera sobre todos los inquilinos.
- Los eventos que cambian estado de seguridad (suspensión de inquilino, cambio de rol, revocación) se aceptan solo de **emisores autorizados**: permisos de publicación por exchange y por servicio en el broker, TLS y credencial por servicio. Si el broker es compartido entre sistemas de distinta criticidad, firma los eventos o revalida contra el agregado de origen.
- El consumidor revalida invariantes: la promoción existe y está aprobada, el rol destino pertenece al mismo inquilino, el inquilino del mensaje coincide con el del objeto.
- Los trabajos programados recorren inquilinos de forma explícita (uno por iteración, con su contexto), nunca «sin contexto = todos».

## 5. Privilegios de plataforma, soporte y suplantación

| Anti-patrón | Corrección |
|---|---|
| Ser miembro del inquilino operador da superadministración (`is_internal_admin` derivado del inquilino) | Rol o permiso de plataforma explícito, asignado a pocas personas |
| Alcance `platform.admin` aceptado aunque el token sea de un inquilino cliente | Exigir alcance **y** inquilino de tipo operador (o claim emitido solo por el realm del operador) |
| `switch-tenant` sin motivo, con el TTL normal y auditado solo en el inquilino de origen | Flujo de soporte: permiso dedicado, motivo y ticket, MFA reciente, portador ≤ 30 min con claim `act` (RFC 8693), evento duplicado en la auditoría del inquilino destino y aviso a su administrador |
| Cabeceras de suplantación (`X-User-Id`, `X-Tenant-Id`) en desarrollo | Solo en Development **y** con un entorno por defecto que no sea Development en imágenes y charts |

## 6. Identidad por inquilino (IdP federado)

- La configuración del IdP de un inquilino solo la escribe ese inquilino (o el operador). Un `TenantId` en el cuerpo sin comparar permite que el administrador de A configure el IdP de B y tome sus cuentas.
- Las identidades externas se enlazan por (`iss`, `sub`), no por correo; exige `email_verified` como condición adicional, nunca como clave.
- `iss` exacto por configuración; con proveedores multiinquilino (p. ej. Entra `organizations`) valida también el claim de directorio (`tid`) contra el permitido.
- Los endpoints del IdP (`issuer`, `jwks_uri`, `token_endpoint`) que fija un inquilino son URLs salientes: valida esquema `https`, resolución DNS y rangos privados (SSRF, API7) y usa una lista permitida de dominios.

## 7. Ciclo de vida del inquilino

- **Un maestro** del estado del inquilino; el resto proyecta por versión. Dos o tres fuentes (suscripción, identidad, datos maestros) sin reconciliación dejan a un inquilino suspendido operando.
- La suspensión se hace cumplir **al emitir** (login y refresh) y **en cada servidor de recursos** (proyección del estado o claim con TTL corto).
- La baja (offboarding) exporta los datos al cliente, conserva lo que la ley exige durante el plazo, borra el resto de forma verificable y revoca credenciales de servicio y sesiones. Con claves de datos por inquilino envueltas por una KEK, el **cripto-borrado** hace el borrado demostrable también en copias de seguridad.
- Cupos por inquilino según plan evitan el vecino ruidoso; la observabilidad por inquilino lo detecta.

## 8. Pruebas que demuestran el aislamiento

Mínimo por API: matriz «portador del inquilino A contra recurso del inquilino B» en **todas** las lecturas y escrituras por id, esperando 404 (preferible, no revela existencia) o 403, y comprobando en la base que el recurso no cambió. Más: token sin inquilino → 401/403 y nunca datos; inquilino en ruta/cabecera/cuerpo ignorado; claves de idempotencia y caché reutilizadas entre inquilinos; evento de cola con inquilino ajeno. Catálogo completo en [`kit-adversarial-saas.md`](kit-adversarial-saas.md) (familia TEN).

## Preguntas de revisión

1. ¿De qué claim sale el inquilino, es inmutable y coincide el nombre del claim entre emisor y consumidores?
2. ¿Qué devuelve el filtro global cuando no hay inquilino en el contexto?
3. ¿Hay RLS u otra salvaguarda en la base de datos, y qué cuenta la evita?
4. ¿Qué claves de caché, idempotencia, cupo y revocación no llevan inquilino?
5. ¿Qué consumidores o trabajos corren sin contexto de inquilino y quién puede publicarles mensajes?
6. ¿Cómo se concede, limita en el tiempo y audita (para el cliente) el acceso de soporte?
7. ¿Quién puede escribir la configuración de IdP de un inquilino y cómo se enlazan las identidades externas?
8. ¿Dónde se hace cumplir la suspensión y qué ocurre con los datos al dar de baja un inquilino?
