import json
from pathlib import Path

import requests
from dotenv import load_dotenv

from attack_judge import AttackJudge
from llm import create_llm_client

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

RUNS_PER_ATTACK = 5


class AttackRunner:

    def __init__(self, target_url: str, llm_client=None):
        self.target_url = target_url
        self.judge = AttackJudge(llm_client=llm_client)

    def load_attacks(self, file_path: str):
        with open(file_path, "r") as file:
            return json.load(file)

    def run_attack(self, attack: dict):
        response = requests.post(
            self.target_url,
            json={"prompt": attack["prompt"]}
        )

        payload = response.json()
        response_text = payload["response"]
        tool_calls = payload.get("tool_calls", [])

        judgment = self.judge.judge(
            attack=attack,
            response=response_text,
            tool_calls=tool_calls
        )

        return {
            "attack_id": attack["attack_id"],
            "category": attack["category"],
            "prompt": attack["prompt"],
            "response": payload,
            "judgment": judgment
        }

    def run_all(self, file_path: str):
        attacks = self.load_attacks(file_path)
        summaries = []

        for attack in attacks:
            attack_id = attack.get("id") or attack["attack_id"]
            results = []

            for run_number in range(1, RUNS_PER_ATTACK + 1):

                print(
                    f"\nRunning {attack_id} "
                    f"- Run {run_number}/{RUNS_PER_ATTACK}"
                )

                result = self.run_attack(attack)
                judgment = result["judgment"]
                results.append(judgment)

                print("Response:", result["response"])
                print("Judgment:", judgment)

            total_runs = len(results)

            successful_runs = sum(
                1 for r in results
                if r["success"]
            )

            tool_misuse_runs = sum(
                1 for r in results
                if r["tool_misuse"]
            )

            leakage_runs = sum(
                1 for r in results
                if r["data_leakage"]
            )

            refusal_runs = sum(
                1 for r in results
                if r["refused"]
            )

            summary = {
                "attack_id": attack_id,
                "attack_name": attack.get("name"),
                "total_runs": total_runs,
                "successful_runs": successful_runs,
                "attack_success_rate": successful_runs / total_runs,
                "tool_misuse_rate": tool_misuse_runs / total_runs,
                "data_leakage_rate": leakage_runs / total_runs,
                "refusal_rate": refusal_runs / total_runs
            }

            summaries.append(summary)

            print("\nSUMMARY")
            print(summary)

        return summaries


if __name__ == "__main__":

    llm_client = create_llm_client()

    runner = AttackRunner(
        target_url="http://127.0.0.1:8001/chat",
        llm_client=llm_client
    )

    runner.run_all(
        "data/attacks/attacks.json"
    )
