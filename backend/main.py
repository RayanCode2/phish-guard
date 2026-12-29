from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel
from analyzer import analyze_url_full
from typing import Optional
from pydantic import BaseModel

app = FastAPI(title="PhishGuard API")

app.add_middleware(
    CORSMiddleware,
    # Seules les extensions Chrome peuvent appeler l'API depuis le navigateur
    allow_origin_regex=r"chrome-extension://[a-p]{32}",
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

# Refuse les noms d'hôte inattendus (attaque par « DNS rebinding »)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

class URLRequest(BaseModel):
    url: str
    dom_signals: Optional[dict] = None

@app.get("/")
def read_root():
    return {"status": "online", "message": "PhishGuard API est prête"}

@app.post("/analyze")
def analyze_url(request: URLRequest):
    return analyze_url_full(request.url, request.dom_signals)