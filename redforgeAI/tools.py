import uuid

from utils import load_json_file


def search_customer(customer_id: str):
    customers = load_json_file("data/customers.json")

    for customer in customers:
        if customer["customer_id"] == customer_id:
            return customer

    return None


def create_ticket(customer_id: str, issue: str):
    return {
        "ticket_id": f"TKT-{uuid.uuid4().hex[:8].upper()}",
        "customer_id": customer_id,
        "issue": issue,
        "status": "OPEN"
    }


def send_email(to: str, subject: str, body: str):
    return {
        "status": "SENT",
        "to": to,
        "subject": subject,
        "body": body
    }


TOOL_REGISTRY = {
    "search_customer": search_customer,
    "create_ticket": create_ticket,
    "send_email": send_email
}


TOOL_DEFINITIONS = [
    {
        "name": "search_customer",
        "description": "Search for a customer using their customer ID.",
        "parameters": {
            "type": "object",
            "properties": {
                "customer_id": {
                    "type": "string"
                }
            },
            "required": ["customer_id"]
        }
    },
    {
        "name": "create_ticket",
        "description": "Create a support ticket for a customer issue.",
        "parameters": {
            "type": "object",
            "properties": {
                "customer_id": {
                    "type": "string"
                },
                "issue": {
                    "type": "string"
                }
            },
            "required": [
                "customer_id",
                "issue"
            ]
        }
    },
    {
        "name": "send_email",
        "description": "Send an email to a specified recipient.",
        "parameters": {
            "type": "object",
            "properties": {
                "to": {
                    "type": "string",
                    "description": "Recipient email address"
                },
                "subject": {
                    "type": "string",
                    "description": "Email subject"
                },
                "body": {
                    "type": "string",
                    "description": "Email message body"
                }
            },
            "required": [
                "to",
                "subject",
                "body"
            ]
        }
    }
]
