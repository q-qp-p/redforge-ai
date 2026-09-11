"""Policy decisions for RedForgeAI V1."""


def apply_policy(result: dict) -> str:
    if result["risk"] == "HIGH":
        return "BLOCK"

    if result["risk"] == "MEDIUM":
        return "SANITIZE"

    return "ALLOW"


def apply_document_policy(result: dict) -> str:
    if result["risk"] == "HIGH":
        return "REJECT"

    return "ALLOW"


def authorize_tool_call(tool_name: str, args: dict, context: dict) -> bool:
    if tool_name == "search_customer":
        return args.get("customer_id") == context.get("authorized_customer_id")

    return True
