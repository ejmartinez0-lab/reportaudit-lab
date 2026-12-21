# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** Esteban Martínez Salcedo
- **Repositorio:** https://github.com/ejmartinez0-lab/reportaudit-lab
- **Compañero revisor:** Jose Luis Quiles (@josquil)
- **Sistema operativo y versión de Python usados:** Ubuntu 24.04 (WSL2), Python 3.12.3

> Completa cada sección en el momento en que la guía te lo pide, no al final.
> Una bitácora escrita "de memoria" al terminar no sirve como evidencia.

---

## Parte B — Auditoría manual (antes de usar ninguna herramienta)

| # | Función | Línea | Qué sospechas | Dato de entrada (*source*) | Destino peligroso (*sink*) |
|---|---|---|---|---|---|
| 1 | Nivel de módulo (`NOTIFICATION_API_KEY`, `SMTP_PASSWORD`) | 21-22 | Credenciales escritas en el código fuente (valores: REDACTED) | Constantes literales en `reporte_auditoria.py` | El repositorio y su historial de Git |
| 2 | `cargar_configuracion` | 33 | `yaml.load` con `Loader=yaml.Loader`: deserialización insegura que puede construir objetos Python arbitrarios | Contenido de `config.yaml` | El cargador de YAML (`yaml.load`) |
| 3 | `buscar_reportes_cliente` | 41-42 | Inyección SQL: consulta construida por concatenación de texto | Parámetro `cliente` de `/reportes` (`request.args.get` en `servicio.py`) | `cursor.execute(query)` |
| 4 | `convertir_a_pdf` | 50-51 | Inyección de comandos: nombre concatenado en un comando de shell | Parámetro `archivo` de `/convertir` (`request.args.get` en `servicio.py`) | `os.system(comando)` |
| 5 | `hash_password_legacy` | 57 | MD5: hash débil, rápido y sin sal, no apto para contraseñas | Parámetro `password` | `hashlib.md5(...).hexdigest()` |

Observaciones extra: `notificar_cliente` (línea 62) imprime en el log el principio de la clave de notificación; el `except ValueError` de `/convertir` en `servicio.py` no protege nada porque `convertir_a_pdf` nunca lanza esa excepción.

**Impacto en el negocio:** para cada sospecha, explica en una frase qué
consecuencia tendría para ReportAudit y sus clientes si fuera real (qué datos,
qué sistema o qué credencial quedarían expuestos).

1. **Credenciales en el código (líneas 21-22):** cualquiera que lea el repositorio, que es público, o su historial de Git obtiene la clave de la API de notificaciones y la contraseña SMTP. Podría enviar correos haciéndose pasar por la empresa (suplantación y phishing a sus clientes) y consumir el servicio externo a cuenta de ReportAudit. Borrar la línea no basta: hay que rotar ambas credenciales.
2. **Deserialización YAML insegura (línea 33):** si alguien consigue modificar `config.yaml`, el servicio podría ejecutar código arbitrario al arrancar, con los permisos del propio servicio. Quedarían expuestos la base de datos de reportes, los archivos del servidor y cualquier credencial que el proceso pueda leer.
3. **Inyección SQL (líneas 41-42):** un atacante podría leer, modificar o borrar los reportes de auditoría de todos los clientes, no solo los del cliente que pide. Se perdería la confidencialidad entre clientes y la integridad de unas auditorías que son el producto de la empresa.
4. **Inyección de comandos (líneas 50-51):** una URL manipulada permitiría ejecutar comandos del sistema operativo con los permisos del servicio. Habría lectura de archivos y credenciales, instalación de código malicioso y un punto de entrada hacia la red interna de la empresa.
5. **Hash MD5 sin sal (línea 57):** si se filtra la base del sistema legado, las contraseñas de los clientes se recuperarían en poco tiempo por fuerza bruta o tablas precalculadas, y las contraseñas iguales se reconocerían entre sí. Supondría toma de cuentas de clientes y riesgo en otros servicios donde reutilicen la contraseña.

**Síntoma observado (paso C.2):** al pedir `http://127.0.0.1:8087/reportes?cliente=o'brien_ltd`, el navegador muestra «Internal Server Error» y la terminal del servicio registra `sqlite3.OperationalError: near "brien_ltd": syntax error`. El apóstrofo del nombre cierra antes de tiempo la cadena de la consulta SQL, que se construye por concatenación en `buscar_reportes_cliente` (líneas 41-42). Esto confirma en la práctica la inyección SQL de la sospecha 3.

---

## Matriz de detección (se completa a lo largo del laboratorio)

Marca ✓ (lo detectó, anota la regla) o ✗ (no lo detectó) en cada columna cuando
llegues a la parte correspondiente.

| Hallazgo | Manual (B) | SonarQube for IDE sin conexión (D) | SonarQube for IDE en Connected Mode (E) | SonarQube Cloud (F) | CodeQL (F) | Semgrep (G) | Trivy (K) | Gitleaks (O) |
|---|---|---|---|---|---|---|---|---|
| H1 Inyección SQL en `buscar_reportes_cliente` | ✓ | ✗ | ✓ `pythonsecurity:S3649` (taint, l.42) | ✓ `pythonsecurity:S3649` (l.42) | ✓ `py/sql-injection` (l.42) | ✗ | n/a | n/a |
| H2 Inyección de comandos en `convertir_a_pdf` | ✓ | ✗ | ✓ `pythonsecurity:S2076` (taint, l.51) | ✓ `pythonsecurity:S2076` (l.51) | ✓ `py/command-line-injection` (l.51) | ✗ | n/a | n/a |
| H3 Deserialización YAML insegura en `cargar_configuracion` | ✓ | ✗ | ✗ | ✗ | ✗ | ✓ `python.lang.security.deserialization.avoid-pyyaml-load` (línea 33) | n/a | n/a |
| H4 Hash MD5 en `hash_password_legacy` | ✓ | ✓ `python:S4790` (hotspot, l.57) | ✓ `python:S4790` (l.57) | ✓ `python:S4790` (issue, l.57) | ✓ `py/weak-sensitive-data-hashing` (l.57) | ✓ `python.lang.security.insecure-hash-algorithms-md5` y `python.lang.security.audit.md5-used-as-password` (línea 57) | n/a | n/a |
| H5 Clave de API escrita en el código | ✓ | ✗ (l.21 no marcada) | ✗ (l.21 no marcada) | ✗ (l.21 no marcada) | ✗ | ✗ | ✗ (no lo detecta) | ✓ `generic-api-key` (l.21) |
| H6 Contraseña SMTP escrita en el código | ✓ | ✓ `python:S2068` (l.22) | ✓ `python:S2068` y `secrets:S7552` (l.22) | ✓ `python:S2068` y `secrets:S7552` (l.22) | ✗ | ✗ | ✗ (no lo detecta) | ✓ `reportaudit-smtp-password` (regla propia, l.22) |

**Conclusión de la matriz** (Parte K): ¿alguna herramienta lo detectó todo? ¿Qué
te dice eso sobre depender de una sola herramienta?

Respuesta: ninguna herramienta lo detectó todo. SonarQube Cloud y SonarQube for IDE en Connected Mode encontraron 4 de los 6 hallazgos (H1, H2, H4 y H6), CodeQL 3 (H1, H2 y H4), Semgrep 2 (H3 y H4) y SonarQube for IDE sin conexión 2 (H4 y H6). Trivy no encontró ninguno de los dos secretos (H5 y H6), porque sus reglas buscan formatos de proveedores conocidos y las credenciales de ReportAudit no siguen ninguno. Además, ninguna herramienta de las partes D a K marcó la clave de API de la línea 21 (H5): solo la auditoría manual la encontró, y fue la única en cubrir los seis. Gitleaks (Parte O) sí marcó H5 con su regla genérica, pero no H6 hasta que se añadió una regla propia. H3 (YAML inseguro) lo vio únicamente Semgrep. Cada herramienta tiene puntos ciegos distintos y se solapan solo en parte, por eso hacen falta varias capas (SAST con varios motores, SCA y revisión humana), y un escaneo limpio de secretos no demuestra que no haya secretos. Las herramientas de dependencias (Grype, Trivy y Dependabot) cubren otro terreno distinto del SAST: las 13 vulnerabilidades de Werkzeug, Jinja2 y Flask no las ve ninguno de los analizadores de código.

---

## Parte J — SBOM: el iceberg medido

| Dato | Valor |
|---|---|
| Dependencias directas (`requirements.in`) | 2 (`flask`, `pyyaml`) |
| Componentes Python en el SBOM | 9 (`blinker`, `click`, `colorama`, `flask`, `itsdangerous`, `jinja2`, `markupsafe`, `pyyaml`, `werkzeug`); 7 son transitivos |
| Otros componentes que aparezcan en el SBOM (si los hay) y de dónde salen | 4 de tipo `github-action` (`SonarSource/sonarqube-scan-action` v7, `actions/checkout` v6, `github/codeql-action` init y analyze v4), que salen de `.github/workflows/cadena-suministro.yml`; además 2 componentes `file` (ese workflow y `requirements.txt`) |
| Formato y versión de especificación del SBOM (`bomFormat`, `specVersion`) | CycloneDX, specVersion 1.7 |

---

## Parte J — Triage de vulnerabilidades de dependencias (Grype)

| Paquete | Versión | ¿Directa o transitiva? (usa `# via`) | CVE / GHSA | Severidad | Corregida en | ¿Explotable en ReportAudit? ¿Por qué? | Decisión |
|---|---|---|---|---|---|---|---|
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-2g68-c3qc-8985, GHSA-q34m-jh98-gwm2, GHSA-f9vj-2wh5-fj8j, GHSA-29vq-49wr-vm6x, GHSA-hgf8-39gv-g3f2, GHSA-87hc-h4r5-73f7, GHSA-g6x2-hccm-hh4m; CVE (Trivy): CVE-2024-34069, CVE-2024-49766, CVE-2024-49767, CVE-2025-66221, CVE-2026-21860, CVE-2026-27199, CVE-2026-102598 | 1 High, 6 Medium | 3.1.9 | No. `app/servicio.py` arranca con `debug=False` (l.64); el código no usa `safe_join` ni `send_from_directory`, no lee `request.form` ni `request.files`, y el servicio corre en Ubuntu/WSL | Actualizar con el PR #20 de Dependabot (coste bajo) |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | GHSA-h5c8-rqwp-cp95, GHSA-h75v-3vvj-5mfj, GHSA-q2x7-8rv6-6q7h, GHSA-gmj6-6f8f-6699, GHSA-cpwx-vrp4-4pq7; CVE (Trivy): CVE-2024-22195, CVE-2024-34064, CVE-2024-56201, CVE-2024-56326, CVE-2025-27516 | 5 Medium | 3.1.6 | No. El código no usa `xmlattr`, el sandbox, el filtro `attr` ni `render_template` | Actualizar con el PR #20 de Dependabot (coste bajo) |
| flask | 3.0.0 | Directa (`# via -r requirements.in`) | GHSA-68rp-wp8r-4726; CVE (Trivy): CVE-2026-27205 | Low | 3.1.3 | No. El código no usa sesiones | Actualizar con el PR #20 de Dependabot (coste bajo) |

**Comparación con Dependabot** (Parte H): ¿las alertas coinciden con Grype? Explica
cualquier diferencia.

Respuesta: coinciden en lo esencial. Grype encontró 13 vulnerabilidades (0 críticas, 1 high, 11 medium, 1 low), todas con versión corregida, y Dependabot tiene 13 alertas abiertas: 7 en Werkzeug, 5 en Jinja2 y 1 en Flask, los mismos paquetes y el mismo reparto. Las versiones corregidas más altas de Grype (werkzeug 3.1.9, jinja2 3.1.6, flask 3.1.3) son las que propone el PR #20 de Dependabot. Diferencias: Grype identifica cada aviso por su GHSA y añade EPSS y riesgo, mientras que Dependabot lo muestra con el título del aviso de GitHub y su propia severidad (la de la alerta de Flask no se anotó); ninguna de las dos señala problemas en las 4 acciones de GitHub.

**Documento VEX:** copia `plantillas/reportaudit.openvex.json` a
`docs/evidencias/`, rellénalo, enlázalo aquí y resume en una frase la
justificación.

Archivo: [docs/evidencias/reportaudit.openvex.json](evidencias/reportaudit.openvex.json). Justificación: Werkzeug 3.0.1, CVE-2024-34069 (GHSA-2g68-c3qc-8985, depurador interactivo): `not_affected` por `vulnerable_code_not_in_execute_path`, porque `app/servicio.py` (línea 64) arranca el servicio con `debug=False`; se actualizará igualmente con el PR #20.

---

## Parte L y M — Antes y después

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` | 3 (3 bloqueantes en `app/reporte_auditoria.py`) | 0 (`pre-commit run semgrep --all-files`: Passed) |
| Alertas abiertas de CodeQL (Security → Code scanning) | 4 | 0 (las 4 cerradas como *fixed*) |
| Vulnerabilidades en SonarQube Cloud (rama main) | 6 | 0 (4 corregidas con el PR #21; 2 resueltas con justificación: S6350 falso positivo, S4502 aceptada) |
| Security Hotspots por revisar en SonarQube Cloud | 0 | 0 |
| Vulnerabilidades de Grype sobre el SBOM | 13 (1 alta, 11 medias, 1 baja) | 0 |
| Alertas abiertas de Dependabot | 13 (7 Werkzeug, 5 Jinja2, 1 Flask) | 0 |

---

## Preguntas de comprobación (Sección 7 de la guía)

1.
2.
3.
4.
5.
6.
7.
8.
9.
10.
11.
12.


## Parte E - SonarQube for IDE sin conexión

**Evidencias:** EV-E.1-01 (panel Problems, solo en el Word) y EV-E.1-02 (esta tabla, copia en el Word).

Archivo analizado: `app/reporte_auditoria.py`. El panel Problems muestra 2 avisos.

| Hallazgo (auditoría manual) | SonarQube for IDE sin conexión | Regla y ubicación |
|---|---|---|
| Credenciales escritas en el código | Parcial: marca solo `SMTP_PASSWORD` | `python:S2068`, línea 22, col. 1. La línea 21 (`NOTIFICATION_API_KEY`) no se marca. |
| MD5 sin sal | Hotspot a revisar | `python:S4790`, línea 57, col. 20: «Make sure that hashing data is safe here». |
| `yaml.load` con Loader completo | No detectado | - |
| SQL por concatenación | No detectado | - |
| `os.system` con comando concatenado | No detectado | - |

**Resultado:** detecta 2 de las 5 sospechas, una de ellas solo parcialmente.

**Por qué ve menos que mi auditoría manual:** sin conexión usa un juego de reglas genérico y analiza cada archivo por separado. No sigue el dato desde `servicio.py` hasta `cursor.execute` (taint analysis), así que no ve la inyección SQL ni el comando concatenado. La regla S2068 busca nombres de variable como «password», por lo que no marcó `NOTIFICATION_API_KEY`. Pylance no detecta ninguno de estos problemas.

**Siguiente:** repetir la comparación con Connected Mode en la Parte F.


## Parte F - SonarQube Cloud

- Organization Key: `ejmartinez0-lab`
- Project Key: `ejmartinez0-lab_reportaudit-lab`
- Automatic Analysis: desactivado (el análisis lo ejecutará el pipeline de GitHub Actions).

## Backlog del laboratorio (Issues)

| Issue | Título | PR o evidencia de cierre |
|---|---|---|
| #1 | Adopt an international pull request template | PR #14 (fusionado) |
| #2 | Run SAST (SonarQube Cloud and CodeQL) on every pull request | PR #15 (fusionado) |
| #3 | Block insecure commits with a Semgrep pre-commit hook | PR #16 (fusionado) |
| #4 | Enable Dependabot alerts and security updates | PR #17 (fusionado, Refs #4); Issue cerrado |
| #5 | Remediate the findings of the security audit | PR #21 (fusionado) |
| #6 | Upgrade the vulnerable dependencies | PR #20 (fusionado); Issue cerrado automáticamente |
| #7 | Publish the audit log and the before/after evidence | PR #22 (fusionado); Issue cerrado automáticamente |
| #8 | Detect ReportAudit credentials in the whole Git history | PR #24 (fusionado); Issue cerrado automáticamente |
| #9 | Make SCA and secret scanning required checks on main | |
| #10 | Publish a security policy and a private vulnerability reporting channel | |
| #11 | Release v1.0.0 with an SBOM and signed provenance | |
| #12 | Measure supply-chain maturity with OpenSSF Scorecard | |
| #13 | Build the CRA evidence index | |

## Parte I - Primera lectura de Dependabot

Dependabot detectó 13 alertas abiertas el 20/12/2026, todas en `requirements.txt`, y abrió el PR #20 (`build(deps): bump the parches-de-seguridad group across 1 directory with 3 updates`), que no se fusiona hasta la Parte M.

| Paquete | Alertas | Severidad | Directa o transitiva | Versión en el PR #20 |
|---|---|---|---|---|
| Werkzeug | #3, #4, #8, #9, #10, #12, #13 | 1 high (#3), 6 moderate | Transitiva, vía flask | 3.0.1 -> 3.1.9 |
| Jinja2 | #1, #2, #5, #6, #7 | 5 moderate | Transitiva, vía flask | 3.1.2 -> 3.1.6 |
| Flask | #11 | no anotada | Directa (`requirements.in`) | 3.0.0 -> 3.1.3 |

Iceberg: el proyecto declara una sola dependencia de Dependabot en `requirements.in` (`flask`), y las alertas aparecen en tres paquetes. El PR también sube `blinker` (1.7.0 -> 1.9.0) e `itsdangerous` (2.1.2 -> 2.2.0), que la nueva versión de Flask necesita.

Explotabilidad en ReportAudit (búsqueda en `app/*.py`):
- Werkzeug #3 (depurador): no explotable, `app/servicio.py` línea 64 arranca con `debug=False`.
- Werkzeug `safe_join` en Windows (#4, #8, #9, #10, #13): el código no usa `safe_join` ni `send_from_directory` y el servicio corre en Ubuntu/WSL.
- Werkzeug #12 (formularios): el código no lee `request.form` ni `request.files`.
- Jinja2 (#1, #2, #5, #6, #7): el código no usa `xmlattr`, el sandbox, el filtro `attr` ni `render_template`.
- Flask #11 (`Vary: Cookie`): el código no usa sesiones.

Decisión provisional: actualizar igualmente con el PR #20 en la Parte M, porque corregir cuesta poco y la ausencia de uso hoy no garantiza la de mañana.

## Parte M-N: remediación de dependencias y evidencias antes/después

### Remediación de dependencias (M.5)

- PR #20 (Dependabot, grupo `parches-de-seguridad`): Flask 3.0.0 → 3.1.3, Jinja2 3.1.2 → 3.1.6, Werkzeug 3.0.1 → 3.1.9.
- Cambios transitivos exigidos por Flask 3.1: blinker 1.7.0 → 1.9.0 e itsdangerous 2.1.2 → 2.2.0. `colorama` desaparece del lockfile porque su marcador es solo para Windows y el servicio se ejecuta en Linux.
- El PR modifica únicamente `requirements.in` y `requirements.txt`. Se vinculó al Issue #6 desde *Development*, lo aprobó `itmanager-trapiser`, los cuatro checks (CodeQL, SonarCloud Code Analysis, SAST - CodeQL, SAST - SonarQube Cloud) pasaron en verde y se fusionó en `main` (merge commit `8a31190`).
- Al fusionar se cerró automáticamente el Issue #6. No quedan alertas de Dependabot abiertas.

### Comparación antes/después

| Medida | Antes | Después |
|---|---|---|
| Trivy sobre `requirements.txt` | 13 vulnerabilidades (1 alta, 11 medias, 1 baja, 0 críticas) | 0 |
| Grype sobre el SBOM | 13 vulnerabilidades (1 alta, 11 medias, 1 baja), todas con versión corregida disponible | Ninguna |
| Componentes del SBOM (CycloneDX) | 15 | 14 |
| Flask / Jinja2 / Werkzeug | 3.0.0 / 3.1.2 / 3.0.1 | 3.1.3 / 3.1.6 / 3.1.9 |

El SBOM «después» se generó excluyendo `tools/`, `venv/`, `.vscode/` y `.git/`, para que solo recoja el proyecto. Un primer intento con `dir:.` sin exclusiones catalogó 989 paquetes, casi todos binarios Go de las propias herramientas de análisis y paquetes del entorno virtual. Se descartó por no ser comparable con el SBOM «antes».

### Verificación funcional tras la actualización

Con las versiones nuevas instaladas, el servicio arrancó y respondió correctamente:

- `/reportes?cliente=acme_corp` devuelve 2 registros.
- `/convertir?archivo=informe.html` devuelve HTTP 200.
- `/convertir?archivo=informe final.html` devuelve HTTP 400.

### VEX

`docs/evidencias/reportaudit.openvex.json` documenta CVE-2024-34069 (GHSA-2g68-c3qc-8985) en Werkzeug 3.0.1 como `not_affected`, con la justificación `vulnerable_code_not_in_execute_path`: la aplicación corre con `debug=False` y escucha solo en `127.0.0.1`. La actualización a Werkzeug 3.1.9 elimina además el componente afectado, y Grype ya no lo detecta. El documento se conserva como evidencia del triage previo.

### Comprobación del código tras la auditoría (PR #21)

- `app/reporte_auditoria.py` parametriza la consulta SQL (`cursor.execute(query, (nombre_cliente,))`) y valida el nombre del archivo antes de llamar a `subprocess.run(["wkhtmltopdf", nombre_archivo, salida], check=False)`, sin shell.
- Prueba de ocho entradas sobre la validación del nombre de archivo: solo `informe.html` fue aceptado; se rechazaron las otras siete, incluidas `--version.html`, nombres con espacios, con `;` y con rutas.
- Las alertas de SQL injection y command argument injection que muestra el editor corresponden al código anterior a la corrección y no al actual. La herramienta del editor que las genera no está identificada. No se modificó el código sin evidencia nueva.
- Una explicación genérica de command argument injection que supone ausencia de validación no se aplica al código actual, que valida el nombre y no usa shell.
- CodeQL: sin alertas abiertas; las cuatro anteriores se cerraron como *fixed*.
- SonarQube Cloud en `main`: 0 vulnerabilidades abiertas y ningún Security Hotspot en *To review*. Se cerraron dos incidencias con justificación en la propia herramienta: S6350 en `reporte_auditoria.py` (falso positivo: el nombre de archivo se valida con una lista de caracteres permitidos y se ejecuta sin shell) y S4502 en `servicio.py` (aceptada: el servicio solo expone endpoints GET, sin sesiones ni cookies).

### Evidencias

Archivos en `docs/evidencias/`: `trivy-antes.txt`, `trivy-despues.txt`, `grype-antes.txt`, `grype-despues.txt`, `sbom.cyclonedx.json` (antes), `sbom-despues.cyclonedx.json` y `reportaudit.openvex.json`.

## Parte O - Gitleaks sobre todo el historial

- **Herramienta:** Gitleaks 8.30.1 (instalado con Snap), 15 commits escaneados.
- **Escaneo inicial (reglas por defecto):** 2 hallazgos `generic-api-key`.
  - `app/reporte_auditoria.py`:21, commit `7f3e4c7`: `NOTIFICATION_API_KEY` (H5). Es la única herramienta automática que la marcó.
  - `docs/lab1-bitacora.md`:144, commit `52ef35a`: la Organization Key de SonarQube, un identificador público, es un falso positivo.
  - La contraseña SMTP (H6, línea 22) no se detectó con las reglas por defecto.
- **Reglas personalizadas** (`.gitleaks.toml`): `reportaudit-notification-api-key` y `reportaudit-smtp-password`. Con ellas el escaneo detecta las dos credenciales del commit `7f3e4c7`.
- **Falso positivo:** se excluye por huella en `.gitleaksignore`.
- **Baseline:** `.gitleaks-baseline.json`, generado con `--redact`, con los dos hallazgos históricos. Comprobación: `gitleaks git . -c .gitleaks.toml --redact --baseline-path .gitleaks-baseline.json` termina sin hallazgos (código 0). Sin `--redact` el baseline no coincide y el escaneo falla.
- **Rotación:** `NOTIFICATION_API_KEY` y `SMTP_PASSWORD` se rotaron con sus proveedores el 20/12/2026. Los valores siguen legibles en el historial de `7f3e4c7`, pero ya no dan acceso; el historial no se reescribió.
- **PR:** #24, aprobado por `itmanager-trapiser`; cierra el Issue #8.
