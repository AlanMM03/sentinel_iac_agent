# Sentinel-IaC Agent

Agente autónomo de **DevSecOps** diseñado para auditar archivos `Dockerfile` contra estándares del **CIS Docker Benchmark**, detectar secretos expuestos (*hardcoded credentials*) y emitir veredictos automatizados de despliegue (`PASS`, `WARN_MANUAL_REVIEW`, `BLOCK_DEPLOY`).

Construido bajo una arquitectura desacoplada basada en **Model Context Protocol (MCP)**, **FastAPI**, **Pydantic Guardrails** y desplegado en **Google Cloud Run**.
---

## Arquitectura del Sistema

```text
Cliente / CI-CD Pipeline
        │  (HTTPS + Header: X-API-Key)
        ▼
┌───────────────────────────────────────────────────────────┐
│ Google Cloud Run (Contenedor Python 3.12-slim + uv)       │
│                                                           │
│  ┌─────────────────┐       ┌───────────────────────────┐  │
│  │   FastAPI REST  │──────▶│   Input/Output Guardrails │  │
│  │  (/health,      │       │  - Anti Prompt-Injection  │  │
│  │   /audit)       │       │  - Redacción de Secretos  │  │
│  └────────┬────────┘       │  - Esquema Pydantic       │  │
│           │                └─────────────┬─────────────┘  │
│           ▼                              │                │
│  ┌─────────────────┐                     ▼                │
│  │ Orquestador IA  │◀───────┐   ┌──────────────────────┐  │
│  │ (Gemini SDK +   │        │   │  Telemetría JSON &   │  │
│  │  Skill SecOps)  │────────┼──▶│  FinOps Tracker      │  │
│  └────────┬────────┘        │   └──────────────────────┘  │
│           │ (Stdio / JSON-RPC)                            │
│           ▼                                               │
│  ┌─────────────────────────────────────────────────────┐  │
│  │ Servidor MCP (mcp_server/server.py)                 │  │
│  │  1. scan_dockerfile_rules   3. audit_base_image     │  │
│  │  2. detect_hardcoded_secrets 4. calculate_risk_score│  │
│  └─────────────────────────────────────────────────────┘  │
└───────────────────────────────────────────────────────────┘
```
## Componentes Clave
* Servidor MCP (mcp_server/server.py): Expone 4 herramientas deterministas de análisis estático y cálculo de puntaje de riesgo mediante transporte estándar (stdio).

* Skill de Auditoría (skills/secops_audit.md): Define el protocolo obligatorio de razonamiento del agente, prohibiendo la reclasificación arbitraria de severidades.

* Guardrails (app/guardrails.py): Bloquea intentos de Prompt Injection, valida la estructura mínima del archivo antes de consumir tokens y enmascara credenciales en los registros de observabilidad.

* Seguridad Cloud (GCP Secret Manager): Gestión cifrada de GEMINI_API_KEY y SENTINEL_API_KEY inyectadas en tiempo de ejecución.

## Uso de la API en producción
**Endpoint Base:**https://sentinel-iac-agent-367760502134.us-central1.run.app/docs
Ejemplo de petición curl
curl -X POST "https://sentinel-iac-agent-367760502134.us-central1.run.app/audit" \
  -H "Content-Type: application/json" \
  -H "X-API-Key: SENTINEL_API_KEY" \
  -d '{
    "dockerfile_content": "FROM ubuntu:latest\nENV DB_PASSWORD=12345\nUSER root\nEXPOSE 22\nCMD [\"bash\"]"
  }'

## Uso y Rol de la IA en el Proyecto

* **Durante el desarrollo (Copiloto de Arquitectura y DevSecOps):** Se utilizó **Gemini** como asistente técnico en sesiones de *pair programming* para validar decisiones de arquitectura, estructurar la suite de pruebas automatizadas (`evals`), optimizar el `Dockerfile` bajo estándares CIS y diagnosticar incidencias de permisos IAM y despliegue en Google Cloud Run.