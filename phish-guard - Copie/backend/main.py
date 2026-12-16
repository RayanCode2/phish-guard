from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from analyzer import analyze_url_full
from typing import Optional
from pydantic import BaseModel

app = FastAPI(title="PhishGuard API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class URLRequest(BaseModel):
    url: str
    dom_signals: Optional[dict] = None

@app.get("/")
def read_root():
    return {"status": "online", "message": "PhishGuard API est prête"}

@app.post("/analyze")
def analyze_url(request: URLRequest):
    return analyze_url_full(request.url, request.dom_signals)