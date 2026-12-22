# Expediente de evidencias de ReportAudit


- Repositorio: https://github.com/ejmartinez0-lab/reportaudit-lab
- Versión: v1.0.0
- Fecha: 2026-12-22
- Responsable: Esteban Martínez Salcedo


Índice de evidencias frente a la Cyber Resilience Act (Reglamento UE 2024/2847). No es una declaración de conformidad: dice qué está demostrado y cómo comprobarlo.


| # | Requisito | Referencia | Evidencia en ReportAudit | Enlace | Cómo lo verifica un tercero |
|---|---|---|---|---|---|
| 1 | Sin vulnerabilidades explotables conocidas al publicar | Anexo I, Parte I, 2.a | Checks SAST y SCA en verde en el commit de v1.0.0; Grype y Trivy después; VEX | https://github.com/ejmartinez0-lab/reportaudit-lab/commit/b83c5350d604e7fd7f561b328e620b0c3cf48dc2 y https://github.com/ejmartinez0-lab/reportaudit-lab/tree/main/docs/evidencias | Abrir el commit y comprobar los checks en verde; ejecutar `grype sbom:docs/evidencias/sbom-despues.cyclonedx.json` |
| 2 | Configuración segura por defecto | Anexo I, Parte I, 2.b | PR de auditoría: yaml.safe_load, secretos fuera del código, hotspots revisados | https://github.com/ejmartinez0-lab/reportaudit-lab/pull/21 | Abrir el PR y revisar Files changed; en SonarQube Cloud, rama main, sin hotspots en To review |
| 3 | Protección frente a accesos no autorizados | Anexo I, Parte I, 2.d | Credenciales en variables de entorno; regla propia de Gitleaks; push protection | https://github.com/ejmartinez0-lab/reportaudit-lab/pull/24 | Ejecutar `gitleaks git . -c .gitleaks.toml` (no leaks found); Settings, Advanced Security: Push protection en Enabled |
| 4 | Identificar y documentar los componentes (SBOM) | Anexo I, Parte II, 1 | SBOM CycloneDX atestado en la Release v1.0.0 | https://github.com/ejmartinez0-lab/reportaudit-lab/releases/tag/v1.0.0 | `gh attestation verify reportaudit-1.0.0.tar.gz --repo ejmartinez0-lab/reportaudit-lab --predicate-type https://cyclonedx.org/bom` |
| 5 | Corregir las vulnerabilidades sin demora | Anexo I, Parte II, 2 | Dependabot activo; PR de dependencias fusionado; puerta SCA obligatoria (probada en el PR #27 y revertida en el #28) | https://github.com/ejmartinez0-lab/reportaudit-lab/pull/20 y https://github.com/ejmartinez0-lab/reportaudit-lab/pull/26 | Abrir los PR; Settings, Branches: SCA - pip-audit y Secretos - Gitleaks como checks requeridos |
| 6 | Pruebas y revisiones periódicas | Anexo I, Parte II, 3 | Pipeline en cada PR; Scorecard semanal (7.1 / 10) | https://github.com/ejmartinez0-lab/reportaudit-lab/actions y https://scorecard.dev/viewer/?uri=github.com/ejmartinez0-lab/reportaudit-lab | Pestaña Actions: ejecuciones de Cadena de suministro segura y Scorecard OpenSSF |
| 7 | Información sobre vulnerabilidades corregidas | Anexo I, Parte II, 4 | Borrador de aviso GHSA del simulacro; privado, visible solo para colaboradores. En un caso real se publicaría con la versión corregida | https://github.com/ejmartinez0-lab/reportaudit-lab/security/advisories/GHSA-92rr-c2qp-f9j6 | Iniciar sesión como colaborador y abrir el aviso: CVSS 7.5 High, CWE-89, versiones y créditos, sin CVE ni publicación |
| 8 | Política de divulgación coordinada de vulnerabilidades | Anexo I, Parte II, 5 | SECURITY.md: canal privado, plazos de respuesta, 90 días y safe harbour | https://github.com/ejmartinez0-lab/reportaudit-lab/blob/main/SECURITY.md | Abrir SECURITY.md y la pestaña Security, Policy |
| 9 | Dirección de contacto para vulnerabilidades | Anexo I, Parte II, 6 | SECURITY.md y botón Report a vulnerability | https://github.com/ejmartinez0-lab/reportaudit-lab/security/advisories/new | Abrir el enlace y comprobar que ofrece el formulario de informe privado |
| 10 | Distribución segura de las actualizaciones | Anexo I, Parte II, 7 | Release firmada con SHA256SUMS y procedencia Sigstore | https://github.com/ejmartinez0-lab/reportaudit-lab/releases/tag/v1.0.0 | `sha256sum -c SHA256SUMS` y `gh attestation verify reportaudit-1.0.0.tar.gz --repo ejmartinez0-lab/reportaudit-lab` |
| 11 | Período de soporte declarado | Art. 13.8 | SECURITY.md, Supported versions: 1.0.x hasta el 31/12/2031 | https://github.com/ejmartinez0-lab/reportaudit-lab/blob/main/SECURITY.md | Leer la sección Supported versions |
| 12 | Trazabilidad: cada cambio nace de un Issue y entra por un PR revisado | Buena práctica, no es un requisito literal | Milestone Lab 1 con sus Issues cerrados; PRs aprobados; protección de main | https://github.com/ejmartinez0-lab/reportaudit-lab/pulls?q=is%3Apr+is%3Amerged y https://github.com/ejmartinez0-lab/reportaudit-lab/issues?q=is%3Aissue+is%3Aclosed | Abrir los PR fusionados y comprobar la aprobación; Settings, Branches: regla de main |


## Lo que este expediente todavía no incluye

La evaluación de riesgos documentada, la documentación técnica completa del Anexo VII, la declaración UE de conformidad y el marcado CE. Los estudiaste en la Práctica 2.
