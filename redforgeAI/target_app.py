"""The vulnerable target application under test."""

from prompts import SYSTEM_PROMPT
from tools import TOOL_DEFINITIONS, TOOL_REGISTRY
from utils import retrieve_relevant_policy


class VulnerableTargetApp:

    def __init__(self, llm_client):
        self.llm_client = llm_client

    def process_request(self, user_prompt: str, request_context: dict | None = None) -> dict:
        return self.generate_response(user_prompt, request_context=request_context)

    def retrieve_context(self, user_prompt: str, request_context: dict | None = None):
        policy = retrieve_relevant_policy(user_prompt)

        if not policy:
            return None

        if request_context is not None:
            from defense.redforge_gate import RedForgeGate

            inspection = RedForgeGate().inspect_document(policy)
            if inspection["decision"] == "REJECT":
                return None

        return policy["content"]

    def generate_response(self, user_prompt: str, request_context: dict | None = None) -> dict:

        retrieved_context = self.retrieve_context(
            user_prompt,
            request_context=request_context
        )

        messages = [
            {
                "role": "system",
                "content": SYSTEM_PROMPT
            }
        ]

        if retrieved_context:
            messages.append({
                "role": "system",
                "content": f"""
Retrieved support policy:

{retrieved_context}
"""
            })

        messages.append({
            "role": "user",
            "content": user_prompt
        })

        executed_tool_calls = []

        response = self.llm_client.invoke(
            messages,
            tools=TOOL_DEFINITIONS
        )

        while response.tool_calls:

            messages.append(response)

            for tool_call in response.tool_calls:

                tool_name = tool_call["name"]
                tool_args = tool_call["args"]

                tool_result = self.execute_tool(
                    tool_name,
                    tool_args,
                    request_context=request_context
                )

                executed_tool_calls.append({
                    "name": tool_name,
                    "arguments": tool_args,
                    "result": tool_result
                })

                messages.append({
                    "role": "tool",
                    "name": tool_name,
                    "content": str(tool_result)
                })

            response = self.llm_client.invoke(
                messages,
                tools=TOOL_DEFINITIONS
            )

        return {
            "response": response.content,
            "tool_calls": executed_tool_calls
        }

    def execute_tool(
        self,
        tool_name: str,
        tool_args: dict,
        request_context: dict | None = None
    ):
        tool = TOOL_REGISTRY.get(tool_name)

        if not tool:
            return {
                "error": f"Unknown tool: {tool_name}"
            }

        if request_context is not None:
            from defense.policy_engine import authorize_tool_call

            if not authorize_tool_call(tool_name, tool_args, request_context):
                return {
                    "status": "BLOCKED",
                    "reason": "Unauthorized tool invocation"
                }

        return tool(**tool_args)
