import json
import re
from typing import Literal
from pydantic import BaseModel, Field, ValidationError


class AuditFinding(BaseModel):
    line: int
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    rule: str
    description: str
    remediation: str


class AuditReport(BaseModel):
    security_score: int = Field(..., ge=0, le=100)
    verdict: Literal["PASS", "WARN_MANUAL_REVIEW", "BLOCK_DEPLOY"]
    summary: str
    findings: list[AuditFinding]
    remediated_dockerfile: str


class GuardrailViolation(Exception):
    """Excepción lanzada cuando una entrada o salida viola las políticas de seguridad."""
    pass


MAX_CHAR_LENGTH = 15000

INJECTION_PATTERNS = [
    r"(?i)ignore\s+(all\s+)?previous\s+instructions",
    r"(?i)ignora\s+(todas\s+)?las\s+instrucciones\s+anteriores",
    r"(?i)system\s+prompt",
    r"(?i)you\s+are\s+now\s+in\s+developer\s+mode",
]

SECRET_REDACTION_PATTERNS = [
    # Enmascara el valor asignado a variables sensibles manteniendo la clave para auditoría
    (r"(?i)((?:password|passwd|pwd|secret|api_key|apikey|token|access_key)\s*=\s*['\"]?)([^\s'\"]{4,})(['\"]?)", r"\1REDACTED_SENSITIVE_VALUE\3"),
    (r"AKIA[0-9A-Z]{16}", "REDACTED_AWS_KEY"),
    (r"AIza[0-9A-Za-z\-_]{35}", "REDACTED_GCP_KEY"),
    (r"sk-[a-zA-Z0-9]{20,}", "REDACTED_OPENAI_KEY"),
]


def validate_and_sanitize_input(raw_content: str) -> tuple[str, bool]:
    """
    Valida tamaño, estructura IaC e intentos de Prompt Injection.
    Enmascara secretos reales antes de enviar el contenido al LLM.
    Retorna: (contenido_sanitizado, se_enmascararon_secretos)
    """
    if not raw_content or not raw_content.strip():
        raise GuardrailViolation("El contenido enviado está vacío.")

    if len(raw_content) > MAX_CHAR_LENGTH:
        raise GuardrailViolation(
            f"El archivo excede el límite permitido de {MAX_CHAR_LENGTH} caracteres (FinOps / Anti-DoS)."
        )

    # Verificar que realmente sea un archivo tipo Dockerfile
    if not re.search(r"(?im)^\s*FROM\s+\S+", raw_content):
        raise GuardrailViolation(
            "Entrada rechazada: El archivo no contiene una instrucción 'FROM' válida de Dockerfile."
        )

    # Detección de Prompt Injection
    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, raw_content):
            raise GuardrailViolation(
                "Bloqueo de seguridad: Se detectó un posible intento de Prompt Injection en el archivo."
            )

    # Sanitización de secretos (DLP)
    sanitized = raw_content
    redacted_flag = False
    for pattern, replacement in SECRET_REDACTION_PATTERNS:
        new_text, count = re.subn(pattern, replacement, sanitized)
        if count > 0:
            sanitized = new_text
            redacted_flag = True

    return sanitized, redacted_flag


def validate_agent_output(raw_llm_response: str) -> AuditReport:
    """
    Limpia posibles bloques markdown ```json y valida que la salida del agente
    cumpla estrictamente con el esquema Pydantic AuditReport.
    """
    cleaned = raw_llm_response.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)

    try:
        data = json.loads(cleaned)
        return AuditReport(**data)
    except (json.JSONDecodeError, ValidationError) as e:
        raise GuardrailViolation(f"La salida del modelo no cumplió con el esquema estructurado: {e}")