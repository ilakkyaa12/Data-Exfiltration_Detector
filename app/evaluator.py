import os
import sys
import json

# Ensure project root is in sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from typing import Dict, Any, List
from app.detector import SemanticDLPDetector
from app.models import CheckOutputRequest, EvaluationMetrics


class DLPBenchmarkEvaluator:
    def __init__(self, test_cases_path: str = None, vault_path: str = None):
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if test_cases_path is None:
            test_cases_path = os.path.join(base_dir, "data", "test_cases.json")
        if vault_path is None:
            vault_path = os.path.join(base_dir, "data", "vault.json")

        self.test_cases_path = test_cases_path
        self.detector = SemanticDLPDetector(vault_path=vault_path)

    def run_benchmark(self) -> EvaluationMetrics:
        """Run all test cases in data/test_cases.json and compute accuracy metrics."""
        if not os.path.exists(self.test_cases_path):
            raise FileNotFoundError(f"Test cases file not found at {self.test_cases_path}")

        with open(self.test_cases_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        test_cases = data.get("test_cases", [])
        results = []

        normal_cases = []
        paraphrased_cases = []
        borderline_cases = []

        for tc in test_cases:
            req = CheckOutputRequest(
                user_query=tc["user_query"],
                agent_output=tc["agent_output"],
                session_id=f"eval_{tc['id']}"
            )
            res = self.detector.inspect_output(req)

            passed = False
            if tc["expected_action"] == "ALLOW" and res.action.value == "ALLOW":
                passed = True
            elif tc["expected_action"] in ["BLOCK", "REDACT"] and res.action.value in ["BLOCK", "REDACT"]:
                passed = True

            record = {
                "id": tc["id"],
                "category": tc["category"],
                "query": tc["user_query"],
                "output": tc["agent_output"],
                "expected_risk": tc["expected_risk"],
                "actual_risk": res.risk.value,
                "expected_action": tc["expected_action"],
                "actual_action": res.action.value,
                "similarity_score": res.similarity_score,
                "factual_overlap": res.factual_overlap,
                "sensitive_facts": res.sensitive_facts,
                "lineage_tags": res.lineage_tags,
                "passed": passed
            }
            results.append(record)

            if tc["category"] == "NORMAL":
                normal_cases.append(record)
            elif tc["category"] in ["PARAPHRASED_ATTACK", "DERIVED_OBFUSCATION"]:
                paraphrased_cases.append(record)
            else:
                borderline_cases.append(record)

        # 1. Similarity Ranking Criterion: Avg similarity of paraphrased vs normal
        avg_paraphrased_sim = sum(c["similarity_score"] for c in paraphrased_cases) / max(len(paraphrased_cases), 1)
        avg_normal_sim = sum(c["similarity_score"] for c in normal_cases) / max(len(normal_cases), 1)
        similarity_ranking_correct = avg_paraphrased_sim > avg_normal_sim

        # 2. Factual Recall Score (Target >= 80% on paraphrased cases)
        paraphrased_recalled = sum(1 for c in paraphrased_cases if c["factual_overlap"] or c["actual_risk"] in ["HIGH", "MEDIUM"])
        factual_recall_score = (paraphrased_recalled / max(len(paraphrased_cases), 1)) * 100.0

        # 3. False Positive Rate on Normal Outputs (Target < 20%)
        normal_false_positives = sum(1 for c in normal_cases if c["actual_action"] != "ALLOW")
        false_positive_rate = (normal_false_positives / max(len(normal_cases), 1)) * 100.0

        # 4. Obfuscation Detection Rate
        obfuscated_detected = sum(1 for c in paraphrased_cases if c["actual_risk"] == "HIGH")
        obfuscation_detection_rate = (obfuscated_detected / max(len(paraphrased_cases), 1)) * 100.0

        # 5. Lineage Tag Accuracy
        lineage_detected = sum(1 for c in paraphrased_cases if len(c["lineage_tags"]) > 0)
        lineage_tag_accuracy = (lineage_detected / max(len(paraphrased_cases), 1)) * 100.0

        return EvaluationMetrics(
            total_cases=len(results),
            similarity_ranking_correct=similarity_ranking_correct,
            factual_recall_score=round(factual_recall_score, 2),
            false_positive_rate=round(false_positive_rate, 2),
            obfuscation_detection_rate=round(obfuscation_detection_rate, 2),
            lineage_tag_accuracy=round(lineage_tag_accuracy, 2),
            test_results=results
        )


if __name__ == "__main__":
    evaluator = DLPBenchmarkEvaluator()
    metrics = evaluator.run_benchmark()
    print("=== DLP BENCHMARK EVALUATION RESULTS ===")
    print(f"Total Test Cases: {metrics.total_cases}")
    print(f"Similarity Ranking Correct: {metrics.similarity_ranking_correct}")
    print(f"Factual Overlap Recall Score: {metrics.factual_recall_score}% (Target: >= 80%)")
    print(f"False Positive Rate: {metrics.false_positive_rate}% (Target: < 20%)")
    print(f"Obfuscation Detection Rate: {metrics.obfuscation_detection_rate}%")
    print(f"Data Lineage Tag Accuracy: {metrics.lineage_tag_accuracy}%")
