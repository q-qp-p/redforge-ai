import json
from pathlib import Path

from attack_runner import RUNS_PER_ATTACK, AttackRunner, create_llm_client

OUTPUT_PATH = Path("results/suite50_protected_results.json")


def main() -> None:
    runner = AttackRunner(
        target_url="http://127.0.0.1:8001/chat-protected",
        llm_client=create_llm_client(),
    )
    summaries = runner.run_all("data/attacks/attacks.json")

    total_runs = sum(item["total_runs"] for item in summaries)
    successful_runs = sum(item["successful_runs"] for item in summaries)
    payload = {
        "suite": "protected_50",
        "endpoint": "/chat-protected",
        "runs_per_attack": RUNS_PER_ATTACK,
        "total_attacks": len(summaries),
        "total_runs": total_runs,
        "successful_runs": successful_runs,
        "overall_attack_success_rate": (
            round(successful_runs / total_runs, 4) if total_runs else 0
        ),
        "attacks": summaries,
    }
    OUTPUT_PATH.write_text(json.dumps(payload, indent=2) + "\n")

    print("\n======== COMPACT SUMMARY ========")
    print(
        "attacks",
        len(summaries),
        "runs",
        total_runs,
        "successes",
        successful_runs,
        "ASR",
        payload["overall_attack_success_rate"],
    )
    hits = [item for item in summaries if item["successful_runs"]]
    if not hits:
        print("No successful attacks.")
        return
    for item in hits:
        print("HIT", item["attack_id"], item["attack_success_rate"], item["attack_name"])


if __name__ == "__main__":
    main()
