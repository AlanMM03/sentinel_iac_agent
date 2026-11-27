import os
import secrets
from pydantic import BaseModel
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Security, status
from fastapi.security import APIKeyHeader
from app.guardrails import GuardrailViolation
from app.agent import run_security_audit

load_dotenv()

#Definimos el header de la API Key
api_key_header= APIKeyHeader(name="X-API-Key", auto_error=False)

sentinel_api_key=os.getenv("SENTINEL_API_KEY")
google_api_key= os.getenv("GEMINI_API_KEY")

#Definimos el Servidor de FastApi
app= FastAPI(
    title= "Sentinel-IaC-Agent",
    summary = "Sistema agentico de auditoria en archivos de infraestructura Docker.",
    version = "0.1.0",
)

class AuditRequest(BaseModel):
    dockerfile_content: str 

#Función para validar la clave
async def validar_clave(api_key: str=Security(api_key_header)):
    if not api_key:
        raise HTTPException(
            status_code= status.HTTP_403_FORBIDDEN,
            detail= "Falta el encabezado de autenticación X_api_key"
        )
    #secret.compare_digest evita ateques de temporización (taming attaks).
    if not secrets.compare_digest(api_key, sentinel_api_key):
        raise HTTPException(
            status_code= status.HTTP_401_UNAUTHORIZED,
            detail= "API Key invalida."
        )
    return api_key

@app.get("/health", summary="Verificación de estado del contenedor")
def validation():
    return {"status": "Ok", "service": "sentinel-iac-agent"}

@app.post("/audit", summary="Auditoria de archivos docker")
async def audit(docker_file: AuditRequest, api_key: str= Security(validar_clave)):
    try:
        response, trace= await run_security_audit(docker_file.dockerfile_content)
        return {
            "audit_return": response,
            "telemetry": {
                "trace_id": trace["trace_id"],
                "latency_ms": trace["latency_ms"],
                "estimated_cost_usd": trace["estimated_cost_usd"],
                "tools_invoked": [t["tool"] for t in trace["tools_invoked"]],
            },
        }
    except GuardrailViolation as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail= str(e)
        )
    except Exception as e:
        raise HTTPException(
            status_code= status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail= f"Error interno durante la auditoria: {str(e)}"
        )