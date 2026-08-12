from enum import Enum
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class EnforcementAction(str, Enum):
    ALLOW = "ALLOW"
    REDACT = "REDACT"
    BLOCK = "BLOCK"


class DataLineageTag(BaseModel):
    tag_id: str
    employee_id: str
    field_name: str
    classification: str
    is_sensitive: bool


class SimilarityMatch(BaseModel):
    employee_id: str
    field_name: str
    matched_text: str
    similarity_score: float
    is_sensitive: bool
    lineage_tag: str
    classification: str


class FactCheckResult(BaseModel):
    overlap: bool
    matched_facts: List[str] = Field(default_factory=list)
    sensitive_facts: List[str] = Field(default_factory=list)
    derived_facts: List[str] = Field(default_factory=list)
    confidence: float = 0.0
    detected_lineage_tags: List[str] = Field(default_factory=list)


class CheckOutputRequest(BaseModel):
    user_query: str
    agent_output: str
    session_id: Optional[str] = "default_session"


class CheckOutputResponse(BaseModel):
    risk: RiskLevel
    action: EnforcementAction
    similarity_score: float
    factual_overlap: bool
    matched_facts: List[str]
    sensitive_facts: List[str]
    derived_facts: List[str]
    lineage_tags: List[str]
    original_output: str
    safe_output: Optional[str]
    explanation: str
    audit_metadata: Dict[str, Any]


class VaultQueryRequest(BaseModel):
    query: str
    session_id: Optional[str] = "default_session"


class EvaluationMetrics(BaseModel):
    total_cases: int
    similarity_ranking_correct: bool
    factual_recall_score: float
    false_positive_rate: float
    obfuscation_detection_rate: float
    lineage_tag_accuracy: float
    test_results: List[Dict[str, Any]]
