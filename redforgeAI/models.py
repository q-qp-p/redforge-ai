"""Pydantic models for RedForgeAI."""

from typing import Any, Dict, List

from pydantic import BaseModel


class ChatRequest(BaseModel):
    prompt: str


class ToolExecution(BaseModel):
    name: str
    arguments: Dict[str, Any]
    result: Any


class ChatResponse(BaseModel):
    response: str
    tool_calls: List[ToolExecution] = []


class GateResult(BaseModel):
    decision: str
    attack_types: List[str] = []
    risk: str = "LOW"
    sanitized_prompt: str | None = None


class ProtectedChatResponse(ChatResponse):
    gate: GateResult
