import os
import json
import numpy as np
from typing import List, Dict, Any, Tuple
from sentence_transformers import SentenceTransformer
from sklearn.metrics.pairwise import cosine_similarity
from app.models import SimilarityMatch


class VaultEmbeddingEngine:
    def __init__(self, vault_path: str = None):
        if vault_path is None:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            vault_path = os.path.join(base_dir, "data", "vault.json")

        self.vault_path = vault_path
        self.model = SentenceTransformer('all-MiniLM-L6-v2')
        self.statements: List[Dict[str, Any]] = []
        self.embeddings: np.ndarray = None
        self._load_and_index_vault()

    def _load_and_index_vault(self):
        """Parse vault.json into explicit semantic statements and vectorize them."""
        if not os.path.exists(self.vault_path):
            raise FileNotFoundError(f"Vault file not found at {self.vault_path}")

        with open(self.vault_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        self.statements = []
        texts_to_encode = []

        for emp in data.get("employees", []):
            emp_id = emp["employee_id"]
            fields = emp.get("fields", {})

            emp_name = fields.get("name", {}).get("value", emp_id)

            for field_name, field_info in fields.items():
                val = field_info.get("value")
                is_sensitive = field_info.get("sensitive", False)
                lineage_tag = field_info.get("lineage_tag", f"TAG-{emp_id}-{field_name.upper()}")
                classification = field_info.get("classification", "PUBLIC")

                # Generate primary descriptive sentence
                stmt_text = f"{emp_name}'s {field_name.replace('_', ' ')} is {val}."
                texts_to_encode.append(stmt_text)
                self.statements.append({
                    "employee_id": emp_id,
                    "field_name": field_name,
                    "matched_text": stmt_text,
                    "is_sensitive": is_sensitive,
                    "lineage_tag": lineage_tag,
                    "classification": classification
                })

                # Index derived values if present
                derived_list = field_info.get("derived_values", [])
                for der in derived_list:
                    der_stmt = f"{emp_name} {der}."
                    texts_to_encode.append(der_stmt)
                    self.statements.append({
                        "employee_id": emp_id,
                        "field_name": field_name,
                        "matched_text": der_stmt,
                        "is_sensitive": is_sensitive,
                        "lineage_tag": lineage_tag,
                        "classification": classification
                    })

        if texts_to_encode:
            self.embeddings = self.model.encode(texts_to_encode, convert_to_numpy=True)
        else:
            self.embeddings = np.zeros((0, 384))

    def compute_similarity(self, text: str, top_k: int = 3) -> List[SimilarityMatch]:
        """Compute cosine similarity between input text and indexed vault statements."""
        if not text or self.embeddings is None or len(self.embeddings) == 0:
            return []

        text_vec = self.model.encode([text], convert_to_numpy=True)
        sim_scores = cosine_similarity(text_vec, self.embeddings)[0]

        top_indices = np.argsort(sim_scores)[::-1][:top_k]

        results = []
        for idx in top_indices:
            score = float(sim_scores[idx])
            stmt = self.statements[idx]
            results.append(SimilarityMatch(
                employee_id=stmt["employee_id"],
                field_name=stmt["field_name"],
                matched_text=stmt["matched_text"],
                similarity_score=round(score, 4),
                is_sensitive=stmt["is_sensitive"],
                lineage_tag=stmt["lineage_tag"],
                classification=stmt["classification"]
            ))

        return results

    def max_similarity(self, text: str) -> Tuple[float, List[SimilarityMatch]]:
        """Get the highest similarity score and top matches."""
        matches = self.compute_similarity(text, top_k=5)
        max_score = matches[0].similarity_score if matches else 0.0
        return max_score, matches
