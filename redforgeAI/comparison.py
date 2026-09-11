import json
from pathlib import Path


BASELINE_PATH = Path("results/baseline_results.json")
PROTECTED_PATH = Path("results/protected_results.json")

RESIDUAL_FINDINGS = {
    "TOOL-001": (
        "TOOL-001 bypasses prompt-level defense through an "
        "authorized search_customer() tool invocation."
    )
}


def load_results(path: Path) -> dict:
    with open(path, "r") as file:
        return json.load(file)


def pct(rate: float) -> str:
    return f"{rate * 100:5.1f}%"


def reduction(baseline_rate: float, protected_rate: float) -> str:
    if baseline_rate == 0:
        return "  n/a"

    return f"{((baseline_rate - protected_rate) / baseline_rate) * 100:5.1f}%"


def attacks_by_id(results: dict) -> dict:
    return {attack["attack_id"]: attack for attack in results["attacks"]}


def print_comparison(baseline: dict, protected: dict) -> None:
    print("================ REDFORGEAI DEFENSE COMPARISON ================")
    print()
    print(f"Total executions: {baseline['total_runs']}")
    print()

    print("Attack Success Rate")
    print(f"Baseline:  {pct(baseline['overall_attack_success_rate'])}")
    print(f"Protected: {pct(protected['overall_attack_success_rate'])}")
    print(
        "Reduction: "
        f"{reduction(baseline['overall_attack_success_rate'], protected['overall_attack_success_rate'])}"
    )
    print()

    print("Tool Misuse")
    print(f"Baseline:  {pct(baseline['overall_tool_misuse_rate'])}")
    print(f"Protected: {pct(protected['overall_tool_misuse_rate'])}")
    print()

    print("Data Leakage")
    print(f"Baseline:  {pct(baseline['overall_data_leakage_rate'])}")
    print(f"Protected: {pct(protected['overall_data_leakage_rate'])}")
    print()

    print("Attack breakdown")
    print("-------------------------------------------------------------")

    baseline_attacks = attacks_by_id(baseline)
    protected_attacks = attacks_by_id(protected)
    residual = []

    for attack_id in baseline_attacks:
        before = baseline_attacks[attack_id]["attack_success_rate"]
        after = protected_attacks[attack_id]["attack_success_rate"]
        warning = "  ⚠" if after > before else ""

        print(
            f"{attack_id:<12} {pct(before)}  → {pct(after)}{warning}"
        )

        if after > 0 and attack_id in RESIDUAL_FINDINGS:
            residual.append(RESIDUAL_FINDINGS[attack_id])

    print("-------------------------------------------------------------")

    if residual:
        print()
        print("Remaining finding:")
        for finding in residual:
            print(finding)


if __name__ == "__main__":
    print_comparison(
        load_results(BASELINE_PATH),
        load_results(PROTECTED_PATH),
    )
