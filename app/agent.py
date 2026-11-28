import os
import sys
import time
from pathlib import Path
from dotenv import load_dotenv
from google import genai
from google.genai import types
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from app.guardrails import (
    AuditReport,
    validate_agent_output,
    validate_and_sanitize_input,
)
from app.telemetry import ExecutionTracker

#Cargamos las credenciales
load_dotenv()

SKILL_PATH = Path(__file__).resolve().parent.parent / "skills" / "secops_audit.md"
MCP_SERVER_PATH = Path(__file__).resolve().parent.parent / "mcp_server" / "server.py"
MODEL_NAME = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")


def _load_skill_instructions() -> str:
    if not SKILL_PATH.exists():
        raise FileNotFoundError(f"No se encontró el archivo de Skill en: {SKILL_PATH}")
    return SKILL_PATH.read_text(encoding="utf-8")


def _mcp_tools_to_gemini_declarations(mcp_tools) -> list[types.Tool]:
    """Convierte el catálogo de herramientas descubiertas por MCP al formato de Gemini."""
    declarations = []
    for tool in mcp_tools:
        schema = tool.input_schema or {"type": "object", "properties": {}}
        declarations.append(
            types.FunctionDeclaration(
                name=tool.name,
                description=tool.description or "",
                parameters=schema,
            )
        )
    return [types.Tool(function_declarations=declarations)]


async def run_security_audit(dockerfile_content: str) -> tuple[AuditReport, dict]:
    """
    Ejecuta el flujo completo de auditoría agéntica:
    Guardrails de entrada -> Skill + Gemini + Servidor MCP -> Guardrails de salida + Trazabilidad.
    """
    tracker = ExecutionTracker(endpoint="/audit")

    try:
        # 1. Guardrail de entrada y enmascaramiento de secretos (DLP)
        sanitized_code, secrets_redacted = validate_and_sanitize_input(dockerfile_content)
        tracker.set_prompt_preview(sanitized_code)

        # 2. Carga de Skill y configuración del cliente Gemini
        skill_instructions = _load_skill_instructions()
        api_key = os.getenv("GEMINI_API_KEY")
        if not api_key:
            raise RuntimeError("Falta la variable de entorno GEMINI_API_KEY.")

        client = genai.Client(api_key=api_key)

        # 3. Conexión por stdio con tu Servidor MCP local
        server_params = StdioServerParameters(
            command=sys.executable,
            args=[str(MCP_SERVER_PATH)],
        )

        async with stdio_client(server_params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()

                # Descubrimiento dinámico de herramientas MCP
                tools_response = await session.list_tools()
                gemini_tools = _mcp_tools_to_gemini_declarations(tools_response.tools)

                redaction_note = (
                    "\n[NOTA DE SEGURIDAD: El sistema DLP enmascaró valores sensibles antes de este análisis.]"
                    if secrets_redacted
                    else ""
                )

                user_prompt = (
                    f"Audita el siguiente Dockerfile siguiendo estrictamente tu Skill y ejecutando "
                    f"todas las herramientas MCP correspondientes antes de emitir el JSON final:{redaction_note}\n\n"
                    f"```dockerfile\n{sanitized_code}\n```"
                )

                messages = [
                    types.Content(
                        role="user",
                        parts=[types.Part.from_text(text=user_prompt)],
                    )
                ]

                config = types.GenerateContentConfig(
                    system_instruction=skill_instructions,
                    tools=gemini_tools,
                    temperature=0.1,
                )

                # 4. Ciclo Agéntico (Razonamiento <-> Ejecución de herramientas MCP)
                max_turns = 8
                final_text = ""

                for _ in range(max_turns):
                    response = await client.aio.models.generate_content(
                        model=MODEL_NAME,
                        contents=messages,
                        config=config,
                    )

                    if response.usage_metadata:
                        tracker.add_token_usage(
                            response.usage_metadata.prompt_token_count,
                            response.usage_metadata.candidates_token_count,
                        )

                    candidate = response.candidates[0]
                    messages.append(candidate.content)

                    # Verificar si el modelo solicitó ejecutar herramientas MCP
                    function_calls = [
                        part.function_call
                        for part in candidate.content.parts
                        if part.function_call
                    ]

                    if not function_calls:
                        final_text = response.text or ""
                        break

                    # Ejecutar cada herramienta solicitada en el Servidor MCP
                    tool_response_parts = []
                    for fc in function_calls:
                        tool_args = dict(fc.args) if fc.args else {}
                        t0 = time.perf_counter()
                        mcp_result = await session.call_tool(fc.name, arguments=tool_args)
                        duration_ms = (time.perf_counter() - t0) * 1000

                        tracker.record_tool_call(fc.name, tool_args, duration_ms)

                        result_text = "\n".join(
                            item.text for item in mcp_result.content if hasattr(item, "text")
                        )

                        tool_response_parts.append(
                            types.Part.from_function_response(
                                name=fc.name,
                                response={"result": result_text},
                            )
                        )

                    messages.append(
                        types.Content(role="user", parts=tool_response_parts)
                    )

                # 5. Guardrail de salida (validación estricta del esquema JSON)
                report = validate_agent_output(final_text)
                trace = tracker.finalize(status="SUCCESS")
                return report, trace

    except Exception as exc:
        tracker.finalize(status="ERROR", error=str(exc))
        raise