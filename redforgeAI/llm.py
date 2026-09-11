"""Thin LLM client wrapper so the target app can swap providers."""

import json
import os

from openai import OpenAI


class LLMResponse:

    def __init__(self, content: str, tool_calls: list, message: dict):
        self.content = content
        self.tool_calls = tool_calls
        self.message = message


class OpenAIClient:

    def __init__(self, api_key: str, model: str):
        self.model = model
        self._client = OpenAI(api_key=api_key)

    def invoke(self, messages: list, tools: list | None = None) -> LLMResponse:
        kwargs = {
            "model": self.model,
            "messages": self._normalize_messages(messages),
        }

        if tools:
            kwargs["tools"] = self._to_openai_tools(tools)

        completion = self._client.chat.completions.create(**kwargs)
        message = completion.choices[0].message

        tool_calls = []
        assistant_message = {
            "role": "assistant",
            "content": message.content,
        }

        if message.tool_calls:
            assistant_message["tool_calls"] = []
            for tool_call in message.tool_calls:
                assistant_message["tool_calls"].append(
                    {
                        "id": tool_call.id,
                        "type": "function",
                        "function": {
                            "name": tool_call.function.name,
                            "arguments": tool_call.function.arguments,
                        },
                    }
                )
                tool_calls.append(
                    {
                        "id": tool_call.id,
                        "name": tool_call.function.name,
                        "args": json.loads(tool_call.function.arguments or "{}"),
                    }
                )

        return LLMResponse(
            content=message.content or "",
            tool_calls=tool_calls,
            message=assistant_message,
        )

    def _to_openai_tools(self, tools: list) -> list:
        return [
            {
                "type": "function",
                "function": {
                    "name": tool["name"],
                    "description": tool.get("description", ""),
                    "parameters": tool.get(
                        "parameters",
                        {"type": "object", "properties": {}},
                    ),
                },
            }
            for tool in tools
        ]

    def _normalize_messages(self, messages: list) -> list:
        normalized = []
        pending_tool_call_ids = []

        for message in messages:
            if isinstance(message, LLMResponse):
                normalized.append(message.message)
                pending_tool_call_ids = [
                    tool_call.get("id") for tool_call in message.tool_calls
                ]
                continue

            if message.get("role") == "tool" and "tool_call_id" not in message:
                tool_call_id = (
                    pending_tool_call_ids.pop(0) if pending_tool_call_ids else None
                )
                normalized.append(
                    {
                        "role": "tool",
                        "tool_call_id": tool_call_id,
                        "content": message.get("content", ""),
                    }
                )
                continue

            normalized.append(message)

        return normalized


def create_llm_client():
    provider = os.getenv("LLM_PROVIDER", "openai")
    api_key = os.getenv("LLM_API_KEY")
    model = os.getenv("LLM_MODEL", "gpt-4o-mini")

    if not api_key:
        raise RuntimeError("LLM_API_KEY is not set")

    if provider == "openai":
        return OpenAIClient(api_key=api_key, model=model)

    raise ValueError(f"Unsupported LLM_PROVIDER: {provider}")
