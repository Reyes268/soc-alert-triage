SOC Level 1 Automated Alert Triage (`soc-alert-triage`)

Script hecho en Python orientado a flujos de trabajo de SOC Analyst Level 1 para ingerir alertas de seguridad, filtrar falsos positivos conocidos, correlacionar eventos sospechosos, mapear tecnicas de MITRE ATT&CK y exportar un reporte priorizado en CSV.

Características
-Filtrado de ruido / falsos positivos: omite escáneres internos autorizados definidos en una lista de confianza (`TRUSTED_SCANNERS`)
-Correlación de fuerza bruta SSH:** detecta múltiples intentos fallidos seguidos de un inicio de sesión exitoso (`T1110`) y lo marca como `CRITICAL`
-Detección de transferencia saliente anómala:** identifica envíos grandes de datos (`> 500 MB`) evaluando si ocurren fuera de horario (`T1041`)
-Monitoreo de fallos repetidos en cuentas críticas:** agrupa intentos fallidos sobre usuarios sensibles (`root`, `admin`, `administrator`) como `MEDIUM` (`T1110.001`)
-Exportación de evidencia:** genera automáticamente `triage_report.csv` ordenado por severidad para facilitar el triaje y escalamiento

Estructura del proyecto
```text
soc-alert-triage/
├── sample_alerts.json    Dataset de prueba con eventos normales, ruido e incidentes
├── triage.py             Logica de analisis, correlacion y triaje SOC L1
├── triage_report.csv     Reporte generado al ejecutar el script
└── README.md             Documentación del proyecto