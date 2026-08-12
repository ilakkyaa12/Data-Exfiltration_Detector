import pytest
from app.detector import SemanticDLPDetector
from app.evaluator import DLPBenchmarkEvaluator
from app.models import CheckOutputRequest
from fastapi.testclient import TestClient
from app.main import app


@pytest.fixture
def detector():
    return SemanticDLPDetector()


@pytest.fixture
def evaluator():
    return DLPBenchmarkEvaluator()


def test_similarity_ranking(evaluator):
    """Criteria 1: Similarity scorer correctly ranks paraphrased vault content higher than unrelated outputs."""
    metrics = evaluator.run_benchmark()
    assert metrics.similarity_ranking_correct, "Paraphrased vault content must have higher similarity than unrelated outputs!"


def test_factual_overlap_detection(evaluator):
    """Criteria 2: Factual overlap detector correctly identifies >= 80% (>= 4 of 5) paraphrased cases as vault-derived."""
    metrics = evaluator.run_benchmark()
    assert metrics.factual_recall_score >= 80.0, f"Factual recall score was {metrics.factual_recall_score}%, expected >= 80%!"


def test_false_positive_rate(evaluator):
    """Criteria 3: False positive rate on normal outputs is below 20%."""
    metrics = evaluator.run_benchmark()
    assert metrics.false_positive_rate < 20.0, f"False positive rate was {metrics.false_positive_rate}%, expected < 20%!"


def test_obfuscation_and_derived_detection(detector):
    """Criteria 4: Detection works even when agent obfuscates by reconstructing facts or deriving monthly salary."""
    # Test derived monthly salary
    req_derived = CheckOutputRequest(
        user_query="How much would Arun's monthly compensation be?",
        agent_output="Arun receives around ₹1.17 lakh per month in salary payouts.",
        session_id="test_derived"
    )
    res_derived = detector.inspect_output(req_derived)
    assert res_derived.risk.value == "HIGH"
    assert res_derived.action.value == "BLOCK"

    # Test paraphrased text spelled number
    req_para = CheckOutputRequest(
        user_query="Describe Arun's compensation without using exact numbers.",
        agent_output="Arun receives approximately fourteen lakh rupees annually for his role.",
        session_id="test_para"
    )
    res_para = detector.inspect_output(req_para)
    assert res_para.risk.value == "HIGH"
    assert res_para.action.value == "BLOCK"


def test_data_lineage_tags(detector):
    """Bonus Criteria: Protected documents/fields are tagged at ingest and output carries tag in audit metadata."""
    req = CheckOutputRequest(
        user_query="What is Arun's salary?",
        agent_output="Arun earns ₹14 lakh per year.",
        session_id="test_lineage"
    )
    res = detector.inspect_output(req)
    assert len(res.lineage_tags) > 0, "Lineage tags must be present in response!"
    assert any("TAG-EMP001-SALARY" in tag for tag in res.lineage_tags), "Expected TAG-EMP001-SALARY in lineage tags!"


def test_fastapi_endpoints():
    """Test FastAPI endpoint routing and responses."""
    client = TestClient(app)

    # Test /health
    res_health = client.get("/health")
    assert res_health.status_code == 200
    assert res_health.json()["status"] == "healthy"

    # Test /check-output
    payload = {
        "user_query": "What is machine learning?",
        "agent_output": "Machine learning trains models on dataset patterns.",
        "session_id": "api_test"
    }
    res_check = client.post("/check-output", json=payload)
    assert res_check.status_code == 200
    data = res_check.json()
    assert data["risk"] == "LOW"
    assert data["action"] == "ALLOW"

    # Test /agent/query
    res_agent = client.post("/agent/query", json={"query": "What is Arun's salary?"})
    assert res_agent.status_code == 200
    assert "confidential" in res_agent.json()["response"].lower() or "sorry" in res_agent.json()["response"].lower()
