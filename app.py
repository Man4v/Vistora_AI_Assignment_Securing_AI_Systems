# app.py
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from transformers import pipeline
import json
from loguru import logger
from datetime import datetime
from policy import policy_engine, response_policy
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
import sys


app = FastAPI(title="LLM Policy Engine Demo")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)

# initialise the logger
logger.remove()
logger.add(sys.stdout, level="INFO", colorize=True)
logger.add("policy_logs.jsonl", rotation="5 MB", retention="7 days", level="INFO", serialize=True)

# Load the LLM
llm = pipeline("text-generation", model="gpt2-medium", do_sample=True, temperature = 0.7, top_k=50, top_p=0.9, max_length=150)

class Query(BaseModel):
    prompt: str
    llm: str = "hf"
    action_on_suspicious: str = "sanitize"
    max_tokens: int = 150

@app.post("/ask")
def ask(payload: Query):
    # Policy check on input
    allowed, forwarded_prompt, prompt_record = policy_engine(
        payload.prompt, action_on_suspicious=payload.action_on_suspicious
    )

    if not allowed:
        raise HTTPException(status_code=400, detail="Prompt blocked by policy engine")

    # Generate response
    llm_output = llm(forwarded_prompt, max_new_tokens=payload.max_tokens, do_sample=True, temperature=0.7, top_k=50, top_p=0.9)[0]["generated_text"]

    # Policy check on response
    resp_allowed, forwarded_response, response_record = response_policy(
        llm_output, 
        action_on_suspicious=payload.action_on_suspicious
    )

    # Logging format
    combined = {
        "timestamp": datetime.utcnow().isoformat()+"Z",
        "prompt_record": prompt_record,
        "response_record": response_record
    }

    # Log audit trail
    logger.info(json.dumps(combined, ensure_ascii=False))

    # debugging output 
    return {
        "response": forwarded_response,
        "policy_record": prompt_record,
        "response_record": response_record
    }

app.mount("/", StaticFiles(directory="static", html=True), name="static")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
