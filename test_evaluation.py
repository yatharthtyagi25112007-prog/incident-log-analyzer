"""Benchmark: token reduction + root-cause accuracy on the planted-incident samples.

    python test_evaluation.py            # prints a markdown table (paste into README)

With GEMINI_API_KEY set this measures the real LLM pipeline. Without it the rule-based
fallback is measured and the `Mode` column says so, so the two numbers are never confused.
"""
from pathlib import Path

from dotenv import load_dotenv

from app.llm_analyzer import analyze_condensed_logs
from app.preprocessor import compress_logs

load_dotenv()

# planted root cause -> keywords any of which must appear in the rank-1 hypothesis
EXPECTED_CAUSES = {
    "01_db_pool_exhaustion": ["pool", "connection"],
    "02_nginx_upstream_timeout": ["upstream", "worker"],
    "03_redis_oom_cache_storm": ["redis", "maxmemory"],
    "04_memory_leak_oomkilled": ["oomkilled", "memory"],
    "05_bad_deploy_missing_config": ["configuration", "environment variable", "config"],
}


def run_benchmark() -> None:
    total_raw = total_condensed = hits = 0
    print("| Incident | Raw tokens | Condensed tokens | Reduction | Mode | Rank-1 hypothesis | Match |")
    print("| :--- | ---: | ---: | ---: | :--- | :--- | :---: |")
    for log_file in sorted(Path("sample_logs").glob("*.log")):
        raw = log_file.read_text(encoding="utf-8")
        compressed = compress_logs(raw)
        analysis = analyze_condensed_logs(compressed["condensed_prompt_text"], compressed["patterns"])
        m = compressed["metrics"]
        total_raw += m["raw_tokens_est"]
        total_condensed += m["condensed_tokens_est"]

        top = analysis["root_causes"][0]
        text = f"{top['hypothesis']} {top['reasoning']}".lower()
        matched = any(k in text for k in EXPECTED_CAUSES[log_file.stem])
        hits += matched
        mode = "LLM" if analysis["source"] == "llm" else "rule-based"
        print(f"| `{log_file.name}` | {m['raw_tokens_est']:,} | {m['condensed_tokens_est']:,} | "
              f"{m['token_reduction_pct']}% | {mode} | {top['hypothesis'][:60]} | {'PASS' if matched else 'FAIL'} |")

    reduction = round((1 - total_condensed / max(1, total_raw)) * 100, 1)
    print(f"\nSummary: Designed a log-compression pipeline plus LLM analysis that cut input tokens by "
          f"{reduction}% while correctly identifying the root cause in {hits} of {len(EXPECTED_CAUSES)} test incidents.")


if __name__ == "__main__":
    run_benchmark()
