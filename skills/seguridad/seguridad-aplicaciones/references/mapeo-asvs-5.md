# Cómo hacer una revisión OWASP ASVS 5.0 y registrar veredictos

> Fuente: OWASP Application Security Verification Standard 5.0.0 (mayo de 2025), OWASP Top 10:2025 y OWASP API Security Top 10 2023. Notas parafraseadas; ver [`fuentes/normas-publicas`](../../../../fuentes/normas-publicas/README.md). Todo este archivo es «(complemento)» respecto de TheDebugDuck.

## Tesis

ASVS es una lista de **requisitos verificables**, no una lista de vulnerabilidades. Una revisión útil fija el nivel por sistema, recorre los capítulos con evidencia, separa «no cumple» de «no comprobado» y deja un veredicto por capítulo que otro revisor puede reproducir.

## 1. Elegir el nivel

| Nivel | Para qué sistemas | Nota |
|---|---|---|
| L1 | Superficie pública de bajo riesgo | Mínimo; no basta para SaaS con datos de clientes |
| L2 | **Línea base de todo sistema SaaS** que guarda datos de clientes o personales | Nivel por defecto |
| L3 | Proveedores de identidad, autorizadores, sistemas con claves de firma, credenciales o datos altamente sensibles | El IdP de una suite es L3: su fallo es el de todos |

## 2. Capítulos de ASVS 5.0 y qué cambió frente a 4.0.3

| Capítulo | Qué verificar (resumen) |
|---|---|
| V1 Encoding and Sanitization | Codificación de salida, consultas parametrizadas, SSRF, deserialización segura |
| V2 Validation and Business Logic | Validación en servidor, lógica de negocio, antiautomatización |
| V3 Web Frontend Security *(nuevo)* | CSP, HSTS, cookies, almacenamiento del navegador, aislamiento de origen, clickjacking |
| V4 API and Web Service | HTTP, REST, GraphQL, WebSocket; límites; verbos |
| V5 File Handling | Subida, almacenamiento y servicio de archivos |
| V6 Authentication | Contraseñas, MFA, recuperación, enumeración, IdP |
| V7 Session Management | Creación, vida, terminación y revocación de sesiones |
| V8 Authorization | Diseño y aplicación por operación, objeto y campo |
| V9 Self-contained Tokens *(nuevo)* | Fuente, integridad y contenido de JWT y similares |
| V10 OAuth and OIDC *(nuevo)* | Cliente, servidor de recursos, servidor de autorización, OP, consentimiento |
| V11 Cryptography | Algoritmos, claves, aleatoriedad |
| V12 Secure Communication | TLS entre cliente, servicios y backends |
| V13 Configuration | Configuración segura, secretos, fuga de información |
| V14 Data Protection | Clasificación, privacidad, retención |
| V15 Secure Coding and Architecture | Arquitectura, dependencias, código seguro |
| V16 Security Logging and Error Handling | Eventos de seguridad, protección de logs, manejo de errores |
| V17 WebRTC *(nuevo)* | Solo si hay WebRTC |

Cambios que más afectan a una suite: los capítulos nuevos de **tokens autocontenidos** y **OAuth/OIDC**, que antes estaban repartidos; el capítulo de **frontend web** separado de la API; y la reordenación de la numeración, que invalida los identificadores de requisito de 4.0.3. No reutilices identificadores de 4.0.3 en un informe de 5.0.

## 3. Cómo citar requisitos

- Cita el identificador (`vX.Y.Z`) **solo** si lo cotejaste con el texto normativo de 5.0.0. Si no, cita el capítulo y el tema («V9, fuente e integridad del token») y dilo en el método del informe.
- Nunca inventes un identificador: un id erróneo hace el informe inauditable.
- Un hallazgo puede mapear a varios capítulos; el primero es el del control que falla, los demás son de defensa en profundidad.

## 4. Método

1. **Alcance:** repositorio, commit, entornos, nivel por sistema, ADRs aceptados que fijan la línea base.
2. **Inventario:** endpoints (incluidos los de depuración), flujos de autenticación, almacenes de estado compartido, colas, integraciones salientes, artefactos que se despliegan.
3. **Recorrido por capítulo** con evidencia: archivo:línea, comando reproducible (auditorías de dependencias, `gh api`), consulta. Lo no comprobable queda como **A verificar**, no como «cumple».
4. **Lentes complementarias:** cada hallazgo lleva su categoría de Top 10:2025 y, en APIs, su riesgo de API Top 10 2023; en SaaS, su clase multitenant ([`aislamiento-multitenant.md`](aislamiento-multitenant.md)).
5. **Fortalezas con evidencia:** también se registran; evitan que una corrección rompa un control bueno.
6. **Fixtures:** por cada hallazgo, la prueba adversarial que demostraría la corrección ([`kit-adversarial-saas.md`](kit-adversarial-saas.md)). La falta de fixture en un sumidero de seguridad es un hallazgo.
7. **Registro:** los hallazgos van al registro de gaps del sistema con dimensión, criticidad y complejidad; las decisiones nuevas, a un ADR.

## 5. Veredicto por capítulo

| Veredicto | Cuándo |
|---|---|
| Cumple | Todos los requisitos aplicables del nivel tienen evidencia positiva y ningún hallazgo abierto |
| Parcial | Hay controles con evidencia y al menos un hallazgo Media/Baja, o requisitos sin comprobar |
| No cumple | Al menos un hallazgo Alta/Crítica en el capítulo, o el control central no existe |
| No aplica | El sistema no tiene la superficie (p. ej. V17 sin WebRTC); dilo con el motivo |

Plantilla:

```
| Capítulo | Veredicto | Motivo principal (ids de hallazgo y evidencia) |
|---|---|---|
| V8 Authorization | No cumple | Aislamiento fail-open (X-SEC-02), BFLA en configuración (X-SEC-05) |
```

## 6. Severidad

Califica por impacto **si el código actual llegara a producción**, y añade si es tolerable en el estado actual (prototipo sin datos reales). Criterio orientativo:

| Severidad | Ejemplos |
|---|---|
| Crítica | Acceso entre inquilinos a escala, superadministración sin rol, autenticación evitable, bypass anónimo por configuración por defecto |
| Alta | BOLA/BFLA en objetos sensibles, MFA inexistente en cuentas privilegiadas, secretos expuestos, sin auditoría de administración, revocación que no llega a los sistemas |
| Media | Endurecimiento HTTP ausente, enumeración, dependencias vulnerables con baja explotabilidad, falta de fixtures |
| Baja | Divulgación menor, configuración de desarrollo que podría copiarse, trazabilidad documental |

## Errores frecuentes en revisiones ASVS

- Confundir «hay código para X» con «X se cumple»: verifica la ruta completa (p. ej. MFA que se «verifica» sin código).
- Dar por buena una validación por las pruebas propias del sistema cuando las firma un emisor de pruebas que no representa al real.
- Declarar «no aplica» un capítulo porque la funcionalidad aún no existe, cuando el diseño ya la compromete (anótalo como riesgo de diseño).
- Mezclar identificadores de 4.0.3 y 5.0.
