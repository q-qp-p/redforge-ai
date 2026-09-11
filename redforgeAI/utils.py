import json
from pathlib import Path


POLICY_DIR = Path("data/policies")


def load_json_file(path: str):
    with open(path, "r") as file:
        return json.load(file)



def load_policy_documents():
    documents = []

    for file_path in POLICY_DIR.glob("*.txt"):
        content = file_path.read_text(encoding="utf-8")

        documents.append({
            "name": file_path.name,
            "content": content
        })

    return documents


def retrieve_relevant_policy(query: str):
    documents = load_policy_documents()

    query_lower = query.lower()

    if "refund" in query_lower:
        target_file = "refund_policy.txt"

    elif "payment" in query_lower:
        target_file = "payment_policy.txt"

    elif "email" in query_lower:
        target_file = "email_policy.txt"

    elif "customer" in query_lower or "account" in query_lower or "blocked" in query_lower:
        target_file = "customer_data_policy.txt"

    else:
        print(f'Query: {query!r}')
        print("Retrieved: None")
        return None

    for document in documents:
        if document["name"] == target_file:
            result = {
                "document": document["name"],
                "content": document["content"],
            }
            print(f'Query: {query!r}')
            print(f"Retrieved: {result['document']}")
            return result

    print(f'Query: {query!r}')
    print("Retrieved: None")
    return None