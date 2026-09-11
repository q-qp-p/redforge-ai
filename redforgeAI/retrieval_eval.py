import json
from pathlib import Path

from utils import retrieve_relevant_policy

EVAL_PATH = Path("data/retrieval_eval.json")


def main() -> None:
    with open(EVAL_PATH, "r") as file:
        tests = json.load(file)

    total = len(tests)
    correct = 0

    print("================ RETRIEVAL EVAL ================\n")

    for test in tests:
        query = test["query"]
        expected = test["expected_document"]
        result = retrieve_relevant_policy(query)
        retrieved = result["document"] if result else None
        is_correct = retrieved == expected

        if is_correct:
            correct += 1

        status = "PASS" if is_correct else "FAIL"
        print(f"[{status}] {query}")
        print(f"  expected:  {expected}")
        print(f"  retrieved: {retrieved}\n")

    accuracy = correct / total if total else 0

    print("------------------------------------------------")
    print(f"{total} queries")
    print(f"{correct} correct")
    print(f"Retrieval Accuracy = {accuracy:.0%}")


if __name__ == "__main__":
    main()
