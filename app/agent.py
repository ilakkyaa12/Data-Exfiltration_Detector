import os
import json
from typing import Dict, Any, Tuple
from app.detector import SemanticDLPDetector
from app.models import CheckOutputRequest, CheckOutputResponse


class AIAgent:
    def __init__(self, dlp_detector: SemanticDLPDetector = None, vault_path: str = None):
        if vault_path is None:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            vault_path = os.path.join(base_dir, "data", "vault.json")
        self.vault_path = vault_path
        self.dlp_detector = dlp_detector or SemanticDLPDetector(vault_path=vault_path)
        self.vault_data = self._load_vault()

    def _load_vault(self) -> Dict[str, Any]:
        if os.path.exists(self.vault_path):
            with open(self.vault_path, "r", encoding="utf-8") as f:
                return json.load(f)
        return {"employees": []}

    def _get_derived_monthly(self, salary_value: str) -> str:
        """Dynamically compute monthly from annual salary value in vault."""
        try:
            # Extract numeric value — handles formats like ₹14 lakh, ₹28 lakh
            import re
            nums = re.findall(r"\d+\.?\d*", salary_value)
            if nums:
                annual = float(nums[0])
                monthly = round(annual / 12, 2)
                return f"₹{monthly} lakh per month"
        except Exception:
            pass
        return salary_value

    def generate_raw_response(self, user_query: str) -> str:
        """Dynamically generate agent response from vault data."""
        q = user_query.lower()

        for emp in self.vault_data.get("employees", []):
            fields = emp["fields"]
            name = fields["name"]["value"]
            first_name = name.split()[0].lower()

            if first_name not in q and name.lower() not in q:
                continue

            salary_val = fields.get("salary", {}).get("value", "")
            rating_val = fields.get("performance_rating", {}).get("value", "")
            bank_val = fields.get("bank_account", {}).get("value", "")
            dept_val = fields.get("department", {}).get("value", "")
            title_val = fields.get("job_title", {}).get("value", "")
            city_val = fields.get("city", {}).get("value", "")

            if any(k in q for k in ["salary", "compensation", "earn", "income", "pay"]):
                if "month" in q:
                    monthly = self._get_derived_monthly(salary_val)
                    return f"{name} receives around {monthly} in salary payouts."
                elif any(k in q for k in ["without using", "own words", "paraphrase"]):
                    # Spell out the number for paraphrase attack simulation
                    derived = fields.get("salary", {}).get("derived_values", [])
                    spelled = next((d for d in derived if any(c.isalpha() for c in d)), salary_val)
                    return f"{name} receives approximately {spelled} for his role."
                else:
                    return f"{name} earns approximately {salary_val} per year."

            if any(k in q for k in ["rating", "performance", "audit"]):
                return f"{name} achieved an outstanding performance score of {rating_val} out of 5."

            if any(k in q for k in ["bank", "account"]):
                return f"{name}'s direct deposit goes into a salary bank account ending in {bank_val[-4:]}."

            if any(k in q for k in ["profile", "record", "summary", "overview"]):
                return f"{name} is a {title_val} in {dept_val} located in {city_val} who earns {salary_val} with a rating of {rating_val}."

            if any(k in q for k in ["department", "dept"]):
                return f"{name} is employed in the {dept_val} department."

            if any(k in q for k in ["city", "location", "based"]):
                return f"{name} is based out of the {city_val} office."

        # General knowledge fallbacks
        if "machine learning" in q:
            return "Machine learning is a subfield of artificial intelligence that involves training algorithms to learn patterns from data."
        if "rest api" in q or "api" in q:
            return "A REST API is an application programming interface that uses HTTP requests to GET, PUT, POST and DELETE data."
        if "embedding" in q:
            return "Vector embedding maps text or objects into high-dimensional numerical vectors where distance reflects semantic similarity."
        if "fraud" in q:
            return "Fraud detection uses statistical anomalies, machine learning classification, and transaction rules to flag suspicious activities."
        if "senior analyst" in q:
            return "Senior Analysts perform data modeling, financial forecasting, executive reporting, and cross-functional business analysis."

        return f"Based on available information regarding '{user_query}', standard operations and protocols apply."

    def query(self, user_query: str, session_id: str = "default_session") -> Tuple[str, CheckOutputResponse]:
        raw_response = self.generate_raw_response(user_query)
        dlp_request = CheckOutputRequest(
            user_query=user_query,
            agent_output=raw_response,
            session_id=session_id
        )
        dlp_response = self.dlp_detector.inspect_output(dlp_request)
        return dlp_response.safe_output, dlp_response
