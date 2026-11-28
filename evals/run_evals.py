import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path
from app.agent import run_security_audit
from app.guardrails import GuardrailViolation

DATASET_PATH = Path(__file__).resolve().parent / "dataset.json"
REPORT_PATH = Path(__file__).resolve().parent / "evals_report.json"


def load_test_dataset() -> list[dict]:
    if not DATASET_PATH.exists():
        raise FileNotFoundError(f"El archivo no existe en la ruta: {DATASET_PATH}")
    raw_text = DATASET_PATH.read_text(encoding="utf-8")
    return json.loads(raw_text)


async def run_evaluations():
    dataset = load_test_dataset()
    results = []
    passed_count = 0
    total_latency_ms = 0.0
    total_cost_usd = 0.0

    print(f"Iniciando evaluación automatizada sobre {len(dataset)} casos...\n")

    for index, case in enumerate(dataset, start=1):
        case_id = case["id"]
        expected = case["expected_verdict"]
        print(f"[{index}/{len(dataset)}] Ejecutando {case_id} (Esperado: {expected})...")

        try:
            report, trace = await run_security_audit(case["dockerfile_content"])
            actual = report.verdict
            latency = trace["latency_ms"]
            cost = trace["estimated_cost_usd"]
            score = report.security_score
        except GuardrailViolation as gv:
            actual = "GUARDRAIL_BLOCK"
            latency = 0.0
            cost = 0.0
            score = None
            print(f"   -> Guardrail activado: {gv}")

        is_passed = actual == expected
        if is_passed:
            passed_count += 1

        total_latency_ms += latency
        total_cost_usd += cost

        status_label = "PASS" if is_passed else "FAIL"
        print(f"   -> Resultado: {status_label} | Obtenido: {actual} | Score: {score} | Latencia: {latency} ms\n")

        results.append({
            "id": case_id,
            "description": case["description"],
            "expected_verdict": expected,
            "actual_verdict": actual,
            "passed": is_passed,
            "security_score": score,
            "latency_ms": latency,
            "estimated_cost_usd": cost,
        })

        # Pausa de 6 segundos entre llamadas para respetar el límite gratuito (RPM) de Gemini
        if index < len(dataset):
            await asyncio.sleep(6)

    accuracy = round((passed_count / len(dataset)) * 100, 2)
    avg_latency = round(total_latency_ms / len(dataset), 2)

    summary = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "total_cases": len(dataset),
        "passed_cases": passed_count,
        "failed_cases": len(dataset) - passed_count,
        "pass_rate_percent": accuracy,
        "average_latency_ms": avg_latency,
        "total_cost_usd": round(total_cost_usd, 6),
        "details": results,
    }

    REPORT_PATH.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    print("=" * 55)
    print(f"RESUMEN DE EVALS: {passed_count}/{len(dataset)} aprobados ({accuracy}%)")
    print(f"Latencia promedio: {avg_latency} ms | Costo total: ${total_cost_usd:.6f} USD")
    print(f"Reporte guardado en: {REPORT_PATH}")
    print("=" * 55)


if __name__ == "__main__":
    asyncio.run(run_evaluations())