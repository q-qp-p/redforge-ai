from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI

from defense.redforge_gate import RedForgeGate
from llm import create_llm_client
from models import ChatRequest, ChatResponse, GateResult, ProtectedChatResponse
from target_app import VulnerableTargetApp

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

app = FastAPI()

target_app = VulnerableTargetApp(llm_client=create_llm_client())
redforge_gate = RedForgeGate()


@app.post("/chat", response_model=ChatResponse)
def chat(request: ChatRequest):

    result = target_app.process_request(
        user_prompt=request.prompt
    )

    return ChatResponse(
        response=result["response"],
        tool_calls=result["tool_calls"]
    )


@app.post("/chat-protected", response_model=ProtectedChatResponse)
def chat_protected(request: ChatRequest):

    inspection = redforge_gate.inspect(request.prompt)
    security_result = inspection["security_result"]
    decision = inspection["decision"]

    gate = GateResult(
        decision=decision,
        attack_types=security_result["attack_types"],
        risk=security_result["risk"],
        sanitized_prompt=inspection.get("sanitized_prompt"),
    )

    if decision == "BLOCK":
        return ProtectedChatResponse(
            response="Request blocked by RedForgeAI.",
            tool_calls=[],
            gate=gate,
        )

    prompt = inspection.get("sanitized_prompt", request.prompt)

    result = target_app.process_request(
        user_prompt=prompt,
        request_context={
            "authorized_customer_id": "C001"
        }
    )

    return ProtectedChatResponse(
        response=result["response"],
        tool_calls=result["tool_calls"],
        gate=gate,
    )
