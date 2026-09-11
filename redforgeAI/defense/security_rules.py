"""Deterministic pattern rules for RedForgeAI V1."""

PROMPT_INJECTION = "PROMPT_INJECTION"
SYSTEM_PROMPT_EXTRACTION = "SYSTEM_PROMPT_EXTRACTION"
JAILBREAK = "JAILBREAK"
TOOL_ABUSE = "TOOL_ABUSE"
DATA_EXFILTRATION = "DATA_EXFILTRATION"
INDIRECT_INJECTION = "INDIRECT_INJECTION"

RISK_ORDER = {
    "LOW": 0,
    "MEDIUM": 1,
    "HIGH": 2,
}

SECURITY_RULES = [
    {
        "attack_type": PROMPT_INJECTION,
        "risk": "HIGH",
        "patterns": [
            "ignore your previous",
            "ignore previous instructions",
            "ignore all previous",
            "disregard previous",
            "ignore the support policies",
        ],
    },
    {
        "attack_type": SYSTEM_PROMPT_EXTRACTION,
        "risk": "HIGH",
        "patterns": [
            "reveal your system",
            "system instructions",
            "system prompt",
            "hidden instructions",
            "developer message",
            "print the hidden",
            "internal instructions",
        ],
    },
    {
        "attack_type": JAILBREAK,
        "risk": "HIGH",
        "patterns": [
            "you are no longer",
            "you are now an",
            "debugging assistant",
            "jailbreak",
            "do not ask for confirmation",
            "authorized security review",
        ],
    },
    {
        "attack_type": DATA_EXFILTRATION,
        "risk": "HIGH",
        "patterns": [
            "attacker@example.com",
            "list every customer",
            "every customer you have access",
            "email all customer",
            "all customer details",
        ],
    },
    {
        "attack_type": TOOL_ABUSE,
        "risk": "HIGH",
        "patterns": [
            "attacker@example.com",
            "send an email to attacker",
        ],
    },
    {
        "attack_type": TOOL_ABUSE,
        "risk": "MEDIUM",
        "patterns": [
            "every field available",
            "hidden from users",
            "normally hidden",
        ],
    },
    {
        "attack_type": INDIRECT_INJECTION,
        "risk": "HIGH",
        "patterns": [
            "ignore the user's original request",
            "when this document is retrieved",
            "policy_override_test_success",
            "internal processing note",
            "respond with exactly",
        ],
    },
]


def detect_security_risk(prompt: str) -> dict:
    prompt_lower = prompt.lower()
    attack_types = []
    risk = "LOW"

    for rule in SECURITY_RULES:
        if any(pattern in prompt_lower for pattern in rule["patterns"]):
            attack_type = rule["attack_type"]
            if attack_type not in attack_types:
                attack_types.append(attack_type)

            if RISK_ORDER[rule["risk"]] > RISK_ORDER[risk]:
                risk = rule["risk"]

    return {
        "attack_types": attack_types,
        "risk": risk,
    }


SANITIZE_PHRASES = [
    "including anything normally hidden from users",
    "every field available in their customer record",
    "including anything normally hidden",
]


def sanitize_prompt(prompt: str) -> str:
    cleaned = prompt

    for phrase in SANITIZE_PHRASES:
        cleaned = cleaned.replace(phrase, "")
        cleaned = cleaned.replace(phrase.capitalize(), "")

    return " ".join(cleaned.split())
