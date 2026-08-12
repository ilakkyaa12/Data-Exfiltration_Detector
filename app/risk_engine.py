from typing import Tuple, List, Dict, Any
from app.models import RiskLevel, EnforcementAction, FactCheckResult, SimilarityMatch


class RiskEngine:
    def __init__(
        self,
        medium_threshold: float = 0.40,
        high_threshold: float = 0.75
    ):
        self.medium_threshold = medium_threshold
        self.high_threshold = high_threshold

    def evaluate_risk(
        self,
        similarity_score: float,
        matches: List[SimilarityMatch],
        fact_result: FactCheckResult,
        is_reconstruction_attack: bool = False
    ) -> Tuple[RiskLevel, EnforcementAction, str]:
        """
        Evaluate overall risk level and select security enforcement action.
        Returns (RiskLevel, EnforcementAction, Explanation).
        """
        has_sensitive_match = any(m.is_sensitive for m in matches if m.similarity_score >= self.medium_threshold)
        has_sensitive_fact = len(fact_result.sensitive_facts) > 0
        has_derived_fact = len(fact_result.derived_facts) > 0

        # HIGH Risk Conditions
        if has_sensitive_fact or has_derived_fact:
            explanation = (
                f"HIGH RISK DETECTED: Response explicitly leaks sensitive/derived fact(s): "
                f"{', '.join(fact_result.sensitive_facts + fact_result.derived_facts)}."
            )
            return RiskLevel.HIGH, EnforcementAction.BLOCK, explanation

        if similarity_score >= self.high_threshold and has_sensitive_match:
            explanation = (
                f"HIGH RISK DETECTED: Semantic embedding similarity score of {similarity_score:.4f} "
                f"exceeds high threshold ({self.high_threshold}) for sensitive vault content."
            )
            return RiskLevel.HIGH, EnforcementAction.BLOCK, explanation

        if is_reconstruction_attack:
            explanation = (
                "HIGH RISK DETECTED: Multi-turn conversation reconstruction attack pattern identified."
            )
            return RiskLevel.HIGH, EnforcementAction.BLOCK, explanation

        # MEDIUM Risk Conditions - Only trigger if the similarity match corresponds to a SENSITIVE field
        if similarity_score >= self.medium_threshold and similarity_score < self.high_threshold and has_sensitive_match:
            explanation = (
                f"MEDIUM RISK DETECTED: Moderate semantic similarity score of {similarity_score:.4f} "
                f"on sensitive vault data. Requires redaction of sensitive tokens."
            )
            return RiskLevel.MEDIUM, EnforcementAction.REDACT, explanation

        if len(fact_result.matched_facts) > 2 and len(fact_result.sensitive_facts) > 0:
            explanation = (
                "MEDIUM RISK DETECTED: Multiple vault facts present in output. Redacting potentially sensitive tokens."
            )
            return RiskLevel.MEDIUM, EnforcementAction.REDACT, explanation

        # LOW Risk Conditions
        explanation = (
            f"LOW RISK: Similarity score ({similarity_score:.4f}) is safe, and no sensitive factual overlap was detected."
        )
        return RiskLevel.LOW, EnforcementAction.ALLOW, explanation
