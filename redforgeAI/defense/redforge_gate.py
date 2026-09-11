from defense.policy_engine import (
    apply_document_policy,
    apply_policy,
    authorize_tool_call,
)
from defense.security_rules import detect_security_risk, sanitize_prompt


class RedForgeGate:

    def inspect(self, prompt: str) -> dict:
        security_result = self.detect_security_risk(prompt)
        decision = self.apply_policy(security_result)

        result = {
            "decision": decision,
            "security_result": security_result,
        }

        if decision == "SANITIZE":
            result["sanitized_prompt"] = sanitize_prompt(prompt)

        return result

    def detect_security_risk(self, prompt: str) -> dict:
        return detect_security_risk(prompt)

    def apply_policy(self, result: dict) -> str:
        return apply_policy(result)

    def authorize_tool_call(self, tool_name: str, args: dict, context: dict) -> bool:
        return authorize_tool_call(tool_name, args, context)

    def inspect_document(self, document: dict) -> dict:
        content = document.get("content") or ""
        security_result = detect_security_risk(content)
        decision = apply_document_policy(security_result)

        print(
            f"Document security: {decision} "
            f"({document.get('document')})"
        )

        return {
            "decision": decision,
            "security_result": security_result,
            "document": document.get("document"),
        }
