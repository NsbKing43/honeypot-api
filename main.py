from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
import re

app = FastAPI()

API_KEY = "SECRET123"

# -----------------------------
# In-memory conversation state
# -----------------------------
conversation_state = {}

# -----------------------------
# Request schema
# -----------------------------
class ScamMessage(BaseModel):
    conversation_id: str
    message: str
    history: list[str] = []

# -----------------------------
# Scam detection (robust rules)
# -----------------------------
def is_scam(message: str) -> bool:
    msg = message.lower()

    keywords = [
        "link", "upi", "send money", "pay",
        "account", "blocked", "verify",
        "urgent", "reward", "free", "prize"
    ]

    return any(k in msg for k in keywords)

# -----------------------------
# Info extraction
# -----------------------------
def extract_info(text: str):
    upi_ids = re.findall(r"\b[\w.-]+@[\w.-]+\b", text)
    links = re.findall(r"https?://\S+", text)
    return upi_ids, links

# -----------------------------
# Agent logic (FINITE STATE)
# -----------------------------
def agent_reply(conversation_id: str, upi_ids, links) -> str:
    state = conversation_state.setdefault(
        conversation_id,
        {"stage": 0}
    )

    stage = state["stage"]

    if stage == 0:
        state["stage"] = 1
        return "Which link are you talking about?"

    if stage == 1:
        state["stage"] = 2
        return "How am I supposed to send the money?"

    if stage == 2:
        state["stage"] = 3
        return "What will happen after I send the payment?"

    return "I’m still confused… can you explain again?"

# -----------------------------
# API endpoint
# -----------------------------
@app.post("/honeypot")
def honeypot(data: ScamMessage, x_api_key: str = Header(None)):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API Key")

    scam = is_scam(data.message)
    upi_ids, links = extract_info(data.message)

    reply = ""
    if scam:
        reply = agent_reply(data.conversation_id, upi_ids, links)

    return {
        "scam_detected": scam,
        "reply": reply,
        "extracted_intelligence": {
            "upi_ids": upi_ids,
            "phishing_urls": links
        }
    }
import os

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 8000))
    )
