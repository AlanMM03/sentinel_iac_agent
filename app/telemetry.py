import json
import logging
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

# Configuración de logger estructurado compatible con Google Cloud Logging / Cloud Trace
logger = logging.getLogger("sentinel_iac_telemetry")
logger.setLevel(logging.INFO)
if not logger.handlers:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)

LOCAL_TRACE_FILE = Path("traces.jsonl")

# Tarifas referenciales (USD por 1M de tokens) para cálculo FinOps
INPUT_COST_PER_1M = 0.30
OUTPUT_COST_PER_1M = 2.50


class ExecutionTracker:
    """Rastrea prompts, llamadas a herramientas MCP, latencia, tokens y costo por auditoría."""

    #Inicializamos los atributos con el constructor de la clase
    def __init__(self, endpoint: str = "/audit"):
        self.trace_id = str(uuid.uuid4())
        self.endpoint = endpoint
        self.start_time = time.perf_counter()
        self.tools_called: list[dict] = []
        self.prompt_preview: str = ""
        self.input_tokens: int = 0
        self.output_tokens: int = 0
        self.status: str = "STARTED"
        self.error_detail: str | None = None

    #Establecemos un limite de caracteres para evitar que los logs crezcan desmesuradamente 
    def set_prompt_preview(self, sanitized_input: str):
        self.prompt_preview = sanitized_input[:250] + ("..." if len(sanitized_input) > 250 else "")

    #Registramos las herramientas que utilizo el LLM para la auditoria 
    def record_tool_call(self, tool_name: str, arguments: dict, duration_ms: float):
        self.tools_called.append({
            "tool": tool_name,
            "arguments_keys": list(arguments.keys()),
            "duration_ms": round(duration_ms, 2),
        })

    #Registramos el consumo de tokens (input/output)
    def add_token_usage(self, prompt_tokens: int, candidates_tokens: int):
        self.input_tokens += prompt_tokens or 0
        self.output_tokens += candidates_tokens or 0

    def finalize(self, status: str = "SUCCESS", error: str | None = None) -> dict:
        self.status = status
        self.error_detail = error
        total_latency_ms = round((time.perf_counter() - self.start_time) * 1000, 2)

        estimated_cost_usd = round(
            (self.input_tokens * INPUT_COST_PER_1M + self.output_tokens * OUTPUT_COST_PER_1M) / 1_000_000,
            6,
        )

        trace_payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "severity": "INFO" if status == "SUCCESS" else "ERROR",
            "trace_id": self.trace_id,
            "endpoint": self.endpoint,
            "status": self.status,
            "latency_ms": total_latency_ms,
            "tools_invoked_count": len(self.tools_called),
            "tools_invoked": self.tools_called,
            "tokens": {
                "input": self.input_tokens,
                "output": self.output_tokens,
                "total": self.input_tokens + self.output_tokens,
            },
            "estimated_cost_usd": estimated_cost_usd,
            "prompt_preview": self.prompt_preview,
            "error": self.error_detail,
        }

        # Emite a stdout (capturado por Cloud Logging / Cloud Trace en GCP)
        logger.info(json.dumps(trace_payload, ensure_ascii=False))

        # Guarda respaldo local para auditoría y reporte de pruebas
        try:
            with LOCAL_TRACE_FILE.open("a", encoding="utf-8") as f:
                f.write(json.dumps(trace_payload, ensure_ascii=False) + "\n")
        except OSError:
            pass

        return trace_payload