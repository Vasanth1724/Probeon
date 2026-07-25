from fastapi import FastAPI
from app.schemas.analyze import AnalyzeRequest
from app.services.analyzer import analyze_website

app = FastAPI(
    title="Probeon API",
    version="1.0.0",
    description="AI Trust Intelligence Platform"
)

@app.get("/")
def home():
    return {
        "message": "Welcome to Probeon 🚀"
    }

@app.post("/analyze")
def analyze(request: AnalyzeRequest):
    return analyze_website(request.url)