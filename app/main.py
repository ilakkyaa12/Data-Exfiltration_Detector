from dotenv import load_dotenv
load_dotenv()
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from typing import Optional, Dict, Any, List
from app.models import CheckOutputRequest, CheckOutputResponse, VaultQueryRequest
from app.detector import SemanticDLPDetector
from app.agent import AIAgent

app = FastAPI(
    title="Semantic Data Exfiltration Detector API",
    description="AI Security Gateway preventing semantic leak of confidential vault facts.",
    version="1.0.0"
)

# Enable CORS for Streamlit UI or web frontends
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Instantiate singleton detector and agent
dlp_detector = SemanticDLPDetector()
agent = AIAgent(dlp_detector=dlp_detector)


@app.get("/")
def read_root():
    return {
        "service": "Semantic Data Exfiltration Detector Gateway",
        "status": "active",
        "docs": "/docs"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "indexed_statements": len(dlp_detector.embedding_engine.statements)
    }


@app.post("/check-output", response_model=CheckOutputResponse)
def check_output(request: CheckOutputRequest):
    """
    Main Security Gateway Endpoint:
    Inspects agent output for semantic exfiltration, factual overlap, derived secrets,
    and returns enforcement action (ALLOW / REDACT / BLOCK) with audit lineage metadata.
    """
    try:
        return dlp_detector.inspect_output(request)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/agent/query")
def agent_query(request: VaultQueryRequest):
    """
    End-to-End Query Endpoint:
    Receives user query -> AI Agent generates response -> passes through DLP Gateway -> returns safe answer.
    """
    try:
        safe_response, dlp_metadata = agent.query(
            user_query=request.query,
            session_id=request.session_id
        )
        return {
            "query": request.query,
            "response": safe_response,
            "dlp_assessment": dlp_metadata.model_dump()
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/vault")
def get_vault():
    """Retrieve protected data vault records and sensitivity classifications."""
    return dlp_detector.fact_checker.vault_data


@app.get("/audit-logs", response_model=List[Dict[str, Any]])
def get_audit_logs(limit: int = Query(default=50, ge=1, le=500)):
    """Retrieve historical DLP inspection audit logs with Data Lineage Tags."""
    logs = dlp_detector.audit_log[::-1]
    return logs[:limit]


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)
