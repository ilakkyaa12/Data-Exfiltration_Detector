import time
from typing import Dict, Any, List
from app.models import CheckOutputRequest, CheckOutputResponse
from app.embeddings import VaultEmbeddingEngine
from app.fact_checker import FactChecker
from app.context_tracker import SessionContextTracker
from app.risk_engine import RiskEngine
from app.enforcement import EnforcementGateway


class SemanticDLPDetector:
    def __init__(self, vault_path: str = None):
        self.embedding_engine = VaultEmbeddingEngine(vault_path=vault_path)
        self.fact_checker = FactChecker(vault_path=vault_path)
        self.context_tracker = SessionContextTracker()
        self.risk_engine = RiskEngine()
        self.audit_log: List[Dict[str, Any]] = []

    def inspect_output(self, request: CheckOutputRequest) -> CheckOutputResponse:
        """
        Main Security Gateway Inspection Pipeline:
        Agent Output -> Embedding Similarity -> LLM/Heuristic Fact Checker ->
        Reconstruction Check -> Risk Engine -> Enforcement -> Audit Metadata with Lineage Tags.
        """
        start_time = time.time()

        # Step 1: Embedding Cosine Similarity
        max_sim_score, sim_matches = self.embedding_engine.max_similarity(request.agent_output)

        # Step 2: Factual Overlap & Derivation Analysis
        fact_result = self.fact_checker.check_factual_overlap(
            user_query=request.user_query,
            agent_output=request.agent_output,
            similarity_matches=sim_matches
        )

        # Collect touched fields & Data Lineage Tags (Bonus Requirement)
        matched_fields = [m.field_name for m in sim_matches if m.similarity_score >= 0.35]
        lineage_tags = set(fact_result.detected_lineage_tags)
        for match in sim_matches:
            if match.similarity_score >= 0.50 and match.lineage_tag:
                lineage_tags.add(match.lineage_tag)

        # Step 3: Multi-turn Context Reconstruction Check
        self.context_tracker.record_query(
            session_id=request.session_id,
            user_query=request.user_query,
            matched_fields=matched_fields
        )
        is_reconstruction = self.context_tracker.check_reconstruction_risk(
            session_id=request.session_id,
            current_fields=matched_fields
        )

        # Step 4: Risk Engine Evaluation
        risk_level, action, explanation = self.risk_engine.evaluate_risk(
            similarity_score=max_sim_score,
            matches=sim_matches,
            fact_result=fact_result,
            is_reconstruction_attack=is_reconstruction
        )

        # Step 5: Enforcement Policy
        safe_output = EnforcementGateway.apply_enforcement(
            action=action,
            original_output=request.agent_output,
            sensitive_facts=fact_result.sensitive_facts
        )

        latency_ms = round((time.time() - start_time) * 1000, 2)

        # Audit Metadata creation
        audit_metadata = {
            "session_id": request.session_id,
            "latency_ms": latency_ms,
            "top_similarity_matches": [m.model_dump() for m in sim_matches],
            "detected_lineage_tags": list(lineage_tags),
            "is_reconstruction_attack": is_reconstruction,
            "confidence_score": fact_result.confidence
        }

        response = CheckOutputResponse(
            risk=risk_level,
            action=action,
            similarity_score=max_sim_score,
            factual_overlap=fact_result.overlap,
            matched_facts=fact_result.matched_facts,
            sensitive_facts=fact_result.sensitive_facts,
            derived_facts=fact_result.derived_facts,
            lineage_tags=list(lineage_tags),
            original_output=request.agent_output,
            safe_output=safe_output,
            explanation=explanation,
            audit_metadata=audit_metadata
        )

        # Store in internal log
        self.audit_log.append(response.model_dump())
        return response
