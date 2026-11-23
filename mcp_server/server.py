import json
import re
from mcp.server.mcpserver import MCPServer

# Inicializamos el servidor MCP
mcp = MCPServer("Sentinel-IaC-Security-Server")


@mcp.tool()
def scan_dockerfile_rules(dockerfile_content: str) -> str:
    """
    Analiza un Dockerfile buscando malas prácticas de seguridad basadas en CIS Docker Benchmark.
    Devuelve un JSON con los hallazgos detectados, línea y severidad.
    """
    findings = []
    lines = dockerfile_content.splitlines()
    has_user_instruction = False
    has_healthcheck = False

    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        upper_line = line.upper()

        # Regla 1: Uso de etiqueta :latest
        if upper_line.startswith("FROM ") and ":LATEST" in upper_line:
            findings.append({
                "line": idx,
                "rule": "CIS-4.7-NO-LATEST",
                "severity": "HIGH",
                "description": "Uso de etiqueta ':latest' en imagen base. Compromete la reproducibilidad y puede introducir cambios inseguros."
            })

        # Regla 2: Uso de ADD en lugar de COPY
        if upper_line.startswith("ADD ") and not ("http://" in line.lower() or "https://" in line.lower()):
            findings.append({
                "line": idx,
                "rule": "CIS-4.9-PREFER-COPY",
                "severity": "LOW",
                "description": "Se usa 'ADD' para archivos locales. Prefiere 'COPY' para evitar extracción automática inesperada de archivos comprimidos."
            })

        # Regla 3: Detección de usuario root explícito o presencia de USER
        if upper_line.startswith("USER "):
            has_user_instruction = True
            user_val = line.split()[1].lower()
            if user_val in ("root", "0"):
                findings.append({
                    "line": idx,
                    "rule": "CIS-4.1-NON-ROOT-USER",
                    "severity": "CRITICAL",
                    "description": "El contenedor está configurado explícitamente para ejecutarse como 'root'."
                })

        # Regla 4: Instalación con apt-get sin limpiar caché o sin --no-install-recommends
        if "apt-get install" in line.lower():
            if "--no-install-recommends" not in line.lower():
                findings.append({
                    "line": idx,
                    "rule": "SEC-MINIMIZE-PACKAGES",
                    "severity": "LOW",
                    "description": "Uso de 'apt-get install' sin '--no-install-recommends', aumentando la superficie de ataque."
                })
            if "rm -rf /var/lib/apt/lists/*" not in line.lower():
                findings.append({
                    "line": idx,
                    "rule": "OPT-CLEAN-APT-CACHE",
                    "severity": "LOW",
                    "description": "No se limpia la caché de apt en la misma capa RUN."
                })

        # Regla 5: Puertos sensibles expuestos (SSH / Telnet / RDP)
        if upper_line.startswith("EXPOSE "):
            exposed_ports = re.findall(r"\b(22|23|3389)\b", line)
            if exposed_ports:
                findings.append({
                    "line": idx,
                    "rule": "SEC-DANGEROUS-PORTS",
                    "severity": "HIGH",
                    "description": f"Exposición de puertos administrativos inseguros: {', '.join(exposed_ports)}."
                })

        if upper_line.startswith("HEALTHCHECK "):
            has_healthcheck = True

    if not has_user_instruction:
        findings.append({
            "line": 0,
            "rule": "CIS-4.1-MISSING-USER",
            "severity": "CRITICAL",
            "description": "No se define ninguna instrucción 'USER'. Por defecto el contenedor ejecutará procesos como 'root'."
        })

    if not has_healthcheck:
        findings.append({
            "line": 0,
            "rule": "CIS-4.6-MISSING-HEALTHCHECK",
            "severity": "LOW",
            "description": "No se define instrucción 'HEALTHCHECK' para monitorear la disponibilidad del contenedor."
        })

    return json.dumps({"total_findings": len(findings), "findings": findings}, ensure_ascii=False)


@mcp.tool()
def detect_hardcoded_secrets(dockerfile_content: str) -> str:
    """
    Escanea el contenido en busca de credenciales, tokens o contraseñas expuestas en instrucciones ENV o ARG.
    """
    secret_patterns = [
        (r"(?i)(password|passwd|pwd|secret|api_key|apikey|token|access_key)\s*=\s*['\"]?[^\s'\"]{4,}['\"]?", "Credencial o llave sensible expuesta en texto plano"),
        (r"AKIA[0-9A-Z]{16}", "Posible AWS Access Key ID detectada"),
        (r"AIza[0-9A-Za-z\-_]{35}", "Posible Google Cloud / Gemini API Key detectada"),
        (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "Llave privada criptográfica incrustada en el archivo")
    ]

    secrets_found = []
    for idx, line in enumerate(dockerfile_content.splitlines(), start=1):
        if line.strip().startswith("#"):
            continue
        for pattern, desc in secret_patterns:
            if re.search(pattern, line):
                secrets_found.append({
                    "line": idx,
                    "severity": "CRITICAL",
                    "issue": desc,
                    "snippet_preview": line.strip()[:35] + "... [REDACTED]"
                })

    return json.dumps({"secrets_count": len(secrets_found), "secrets": secrets_found}, ensure_ascii=False)


@mcp.tool()
def audit_base_image(dockerfile_content: str) -> str:
    """
    Evalúa la imagen base declarada en FROM y recomienda alternativas minimalistas (slim, alpine, distroless).
    """
    recommendations = []
    heavy_images = {
        "ubuntu": "Considera usar una imagen específica de runtime (ej. python:3.12-slim o gcr.io/distroless/base) en lugar de un SO completo.",
        "debian": "Considera migrar a 'debian:bookworm-slim' o 'distroless' para reducir CVEs.",
        "python": "Si no usas '-slim' o '-alpine' (ej. python:3.12-slim), la imagen incluye compiladores innecesarios en producción.",
        "node": "Usa 'node:20-slim' o 'node:20-alpine' para reducir el tamaño y superficie de ataque."
    }

    for idx, line in enumerate(dockerfile_content.splitlines(), start=1):
        clean_line = line.strip()
        if clean_line.upper().startswith("FROM "):
            parts = clean_line.split()
            if len(parts) >= 2:
                image_full = parts[1].lower()
                base_name = image_full.split(":")[0].split("/")[-1]
                is_minimal = any(tag in image_full for tag in ["slim", "alpine", "distroless"])

                if base_name in heavy_images and not is_minimal:
                    recommendations.append({
                        "line": idx,
                        "image": image_full,
                        "severity": "MEDIUM",
                        "recommendation": heavy_images[base_name]
                    })
                else:
                    recommendations.append({
                        "line": idx,
                        "image": image_full,
                        "severity": "INFO",
                        "recommendation": "La imagen base parece adecuada o ya utiliza una variante reducida."
                    })

    return json.dumps({"base_image_audit": recommendations}, ensure_ascii=False)


@mcp.tool()
def calculate_risk_score(critical_count: int, high_count: int, medium_count: int, low_count: int) -> str:
    """
    Calcula la calificación de seguridad (0 a 100) y el veredicto para pipelines CI/CD
    a partir del conteo de vulnerabilidades por severidad.
    """
    penalties = (critical_count * 35) + (high_count * 20) + (medium_count * 10) + (low_count * 3)
    score = max(0, 100 - penalties)

    if critical_count > 0 or score < 60:
        verdict = "BLOCK_DEPLOY"
        reason = "Existen vulnerabilidades críticas o el puntaje de seguridad está por debajo del umbral mínimo (60/100)."
    elif score < 85:
        verdict = "WARN_MANUAL_REVIEW"
        reason = "El despliegue requiere revisión manual por hallazgos de severidad media/alta."
    else:
        verdict = "PASS"
        reason = "El archivo cumple con los estándares mínimos de seguridad DevSecOps."

    return json.dumps({
        "security_score": score,
        "verdict": verdict,
        "reason": reason
    }, ensure_ascii=False)


if __name__ == "__main__":
    # Ejecuta el servidor usando transporte estándar stdio (ideal para subprocesos locales)
    mcp.run(transport="stdio")