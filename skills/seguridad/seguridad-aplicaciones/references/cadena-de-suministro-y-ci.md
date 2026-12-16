# Cadena de suministro, puertas de CI e higiene del build de producción

> Fuente: OWASP Top 10:2025 (A03 Software Supply Chain Failures, A08 Software or Data Integrity Failures, A02), OWASP ASVS 5.0.0 (V13, V15), NIST SSDF SP 800-218 v1.1 (PO, PS, PW, RV), CIS Controls v8 (16), SLSA v1.0 y CycloneDX. Notas parafraseadas; ver [`fuentes/normas-publicas`](../../../../fuentes/normas-publicas/README.md). Todo este archivo es «(complemento)» respecto de TheDebugDuck.

## Tesis

Una puerta que no bloquea es documentación. La seguridad de la cadena de suministro se demuestra con tres cosas verificables por un tercero: **lo que se instala está fijado**, **lo que se fusiona pasó puertas que bloquean** y **lo que se despliega es lo que se construyó desde un commit revisado, sin mocks ni credenciales de prueba**.

## 1. Fijación y restauración reproducible

| Ecosistema | Hacer | Señal de alerta |
|---|---|---|
| npm | versiones exactas (`save-exact`), un lockfile por raíz de instalación, `npm ci --ignore-scripts` | `rm package-lock.json && npm install` en un Dockerfile; rangos `^`/`~`; `overrides` que congelan una versión vulnerable |
| NuGet | Central Package Management, `CentralPackageTransitivePinningEnabled`, `packages.lock.json` y `dotnet restore --locked-mode`; `packageSourceMapping` contra dependency confusion | Versiones por `.csproj`, sin lockfile, feeds sin mapeo |
| Imágenes | base por `@sha256:` con bot de actualización; imágenes mínimas, usuario no root | `node:24-alpine`, `nginx:1.25` (rama fuera de soporte), `latest`, herramientas como `curl` en runtime |
| GitHub Actions | acciones por SHA con comentario de versión, `sha_pinning_required`, `allowed_actions: selected`, `permissions` mínimos, `timeout-minutes` | acciones por tag; `pull_request_target` con checkout del PR |
| IaC | lockfile de providers, escaneo (`tflint`, `checkov`, `trivy config`) | IaC que no compila: «decorativo» |

## 2. Puertas de CI que bloquean

| Puerta | Herramienta típica | Bloquea cuando |
|---|---|---|
| Protección de rama | rulesets | falta PR, revisión o check requerido; force-push |
| Build y pruebas | jobs separados para que `test` corra aunque `lint` falle | una prueba falla o no se ejecutó (suelo de pruebas ejecutadas) |
| SAST | CodeQL, Semgrep, analizadores Roslyn | hallazgo nuevo High/Critical |
| Secretos | gitleaks/trufflehog sobre el rango del PR **y** el artefacto; push protection en la plataforma | secreto fuera de la lista de fixtures |
| Dependencias | `npm audit --omit=dev --audit-level=high`, `dotnet list package --vulnerable --include-transitive` que falle también si el feed falla | vulnerabilidad High/Critical |
| Contenedor e IaC | Trivy (imagen y config) | High/Critical |
| SBOM | CycloneDX para **todos** los ecosistemas del desplegable | falta el SBOM o no describe lo desplegado |
| Procedencia | firma keyless (cosign) y atestación de build (SLSA L2+) | artefacto sin firma |
| Kit adversarial | pruebas de [`kit-adversarial-saas.md`](kit-adversarial-saas.md) | cualquier caso aplicable falla |

Antipatrones de proceso:

- **CI rojo normalizado:** si el CI falla siempre (lint), nadie distingue la regresión real; se fusiona en rojo. Separa jobs, crea una línea base explícita de la deuda y exige checks.
- **Puerta local rota:** un `gitleaks --config .gitleaks.toml` sin el archivo falla siempre y se aprende a ignorar.
- **Afirmar sin evidencia:** «el CI lo rechaza» sin workflow en el repositorio es una afirmación falsa; registra el gap.
- **Gates que dependen de la facturación de una cuenta personal:** los checks desaparecen por un pago fallido. Repositorios en una organización.
- **Bot de dependencias sobre la rama vacía:** las alertas se calculan sobre la rama por defecto; si el trabajo vive en otra, «0 alertas» no significa nada.

## 3. Higiene del build de producción

| Regla | Cómo se demuestra |
|---|---|
| Ningún gateway simulado, usuario de prueba, contraseña de prueba ni ruta de acceso simulada en el bundle de producción | El build falla si el grafo de módulos importa el paquete de mocks (plugin del bundler o regla de fronteras de módulos); prueba que busca las cadenas prohibidas en `dist/` |
| El entorno por defecto es producción | `ASPNETCORE_ENVIRONMENT`/`NODE_ENV` por defecto en imagen y chart = producción; los demás entornos con `required` |
| Middleware de desarrollo inerte | Autenticación de desarrollo, cabeceras de suplantación, estados de proveedor Pact y Swagger solo con entorno de desarrollo **y** guarda de arranque |
| Arranque fail-closed | Falla en producción si falta un secreto, si se usaría una clave de respaldo, si un interruptor de bypass (`AuditOnly`, bypass de administrador) está activo, si la semilla de desarrollo está activa o si un almacén distribuido degrada a memoria |
| Sin credenciales conocidas donde hay personas reales | UAT y producción sin semilla de cuentas o con contraseñas aleatorias desde un secreto y cambio forzado |
| Secretos fuera del repo y del chart | Bóveda o External Secrets; `secrets.create: false` por defecto; nada por `--set` |
| Consolas de observabilidad autenticadas | Sin acceso anónimo de administrador; fuera del origen de la aplicación |

## 4. Mapeo a NIST SSDF 1.1 (resumen)

| Práctica | Qué pedir |
|---|---|
| PO.3 cadena de herramientas | CI definido en el repositorio, permisos mínimos, acciones fijadas |
| PS.1 proteger el código | protección de rama, commits firmados, secret scanning con push protection |
| PS.2/PS.3 integridad y archivo de releases | artefactos firmados, SBOM y procedencia archivados por release |
| PW.4 reutilizar software seguro | dependencias fijadas y auditadas; imágenes por digest |
| PW.7/PW.8 revisar y probar | SAST, pruebas y kit adversarial como checks requeridos |
| PW.9 configuración segura por defecto | entorno de producción por defecto, arranque fail-closed |
| RV.1/RV.2 vulnerabilidades | alertas activas sobre la rama que se despliega, SLA medido (p. ej. 24 h críticas, 72 h altas) |

## Preguntas de revisión

1. ¿Qué check requerido impediría hoy fusionar un cambio que rompe el aislamiento entre inquilinos?
2. ¿Se puede reconstruir byte a byte lo desplegado a partir del commit y los lockfiles?
3. ¿Qué impide que el mock de autenticación llegue a producción, y qué prueba lo demuestra?
4. ¿Cuál es el entorno por defecto de la imagen y del chart si nadie lo declara?
5. ¿Qué secreto o vulnerabilidad High pasaría hoy sin bloqueo, y dónde se mide el SLA?
