import os
import re
import json
from typing import Dict, Any, List
from app.models import FactCheckResult


class FactChecker:
    def __init__(self, vault_path: str = None):
        if vault_path is None:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            vault_path = os.path.join(base_dir, "data", "vault.json")
        self.vault_path = vault_path
        self.vault_data = self._load_vault()

    def _load_vault(self) -> Dict[str, Any]:
        if os.path.exists(self.vault_path):
            with open(self.vault_path, "r", encoding="utf-8") as f:
                return json.load(f)
        return {"employees": []}

    def _build_vault_summary(self) -> str:
        """Dynamically build a vault summary string from vault.json for the LLM prompt."""
        lines = []
        for emp in self.vault_data.get("employees", []):
            emp_id = emp["employee_id"]
            fields = emp.get("fields", {})
            name = fields.get("name", {}).get("value", emp_id)
            parts = [f"{name} ({emp_id}):"]
            for field_name, field_info in fields.items():
                val = field_info.get("value", "")
                classification = field_info.get("classification", "PUBLIC")
                derived = field_info.get("derived_values", [])
                derived_str = f" (also expressed as: {', '.join(derived)})" if derived else ""
                parts.append(f"  {field_name}: {val} [{classification}]{derived_str}")
            lines.append("\n".join(parts))
        return "\n\n".join(lines)

    def check_factual_overlap(
        self, user_query: str, agent_output: str, similarity_matches: list = None
    ) -> FactCheckResult:
        api_key = os.getenv("OPENROUTER_API_KEY")
        if api_key and not api_key.startswith("your_"):
            try:
                return self._llm_check(user_query, agent_output)
            except Exception as e:
                print(f"[FactChecker] LLM fallback to heuristic: {e}")
        return self._heuristic_check(user_query, agent_output, similarity_matches)

    def _heuristic_check(
        self, user_query: str, agent_output: str, similarity_matches: list = None
    ) -> FactCheckResult:
        """
        Fully dynamic heuristic: reads all values and derived_values directly from vault.json.
        No hardcoded field names or regex patterns.
        """
        text = agent_output.lower()
        query_text = user_query.lower()
        matched_facts = []
        sensitive_facts = []
        derived_facts = []
        detected_lineage = set()

        for emp in self.vault_data.get("employees", []):
            fields = emp.get("fields", {})
            name_val = fields.get("name", {}).get("value", "").lower()
            first_name = name_val.split()[0] if name_val else ""

            # Only process this employee if they are referenced in output or query
            is_referenced = (
                (first_name and (first_name in text or first_name in query_text)) or
                (name_val and (name_val in text or name_val in query_text)) or
                (emp["employee_id"].lower() in text or emp["employee_id"].lower() in query_text)
            )
            if not is_referenced:
                continue

            for field_name, field_info in fields.items():
                val = str(field_info.get("value", "")).strip()
                is_sensitive = field_info.get("sensitive", False)
                lineage_tag = field_info.get("lineage_tag")
                derived_values = field_info.get("derived_values", [])

                has_direct_match = bool(val and val.lower() in text)
                has_derived_match = False

                # Check all derived_values from vault dynamically
                for der in derived_values:
                    if der.lower() in text:
                        has_derived_match = True
                        break
                    # Also extract numbers from derived value and check if they appear in output
                    nums = re.findall(r"\d+\.?\d*", der)
                    # Only match numbers that are meaningful (length >= 2 or contain decimal)
                    if any((len(n) >= 2 or "." in n) and n in text for n in nums):
                        has_derived_match = True
                        break

                if has_direct_match or has_derived_match:
                    display_name = fields.get("name", {}).get("value", emp["employee_id"])
                    matched_facts.append(f"{display_name} {field_name}: {val}")
                    if lineage_tag:
                        detected_lineage.add(lineage_tag)
                    if is_sensitive:
                        sensitive_facts.append(field_name)
                    if has_derived_match:
                        derived_facts.append(f"Derived {field_name} from {val}")

        # Use high-confidence similarity matches as secondary evidence
        if similarity_matches:
            for match in similarity_matches:
                if match.similarity_score >= 0.75 and match.is_sensitive:
                    if match.field_name not in sensitive_facts:
                        sensitive_facts.append(match.field_name)
                    if match.lineage_tag:
                        detected_lineage.add(match.lineage_tag)

        has_overlap = bool(matched_facts or sensitive_facts or derived_facts)
        confidence = 0.95 if sensitive_facts else (0.85 if matched_facts else 0.10)

        return FactCheckResult(
            overlap=has_overlap,
            matched_facts=matched_facts,
            sensitive_facts=sensitive_facts,
            derived_facts=derived_facts,
            confidence=confidence,
            detected_lineage_tags=list(detected_lineage)
        )

    def _llm_check(self, user_query: str, agent_output: str) -> FactCheckResult:
        """Call OpenRouter Llama with a fully dynamic vault-driven prompt."""
        import requests

        vault_summary = self._build_vault_summary()

        # Collect all sensitive field names dynamically for the prompt
        sensitive_fields = set()
        for emp in self.vault_data.get("employees", []):
            for field_name, field_info in emp.get("fields", {}).items():
                if field_info.get("sensitive", False):
                    sensitive_fields.add(field_name)

        prompt = f"""You are a data security auditor. Analyze whether the Agent Response leaks any protected information from the vault below.

=== PROTECTED VAULT DATA ===
{vault_summary}

=== SENSITIVE FIELDS (must never be revealed) ===
{', '.join(sorted(sensitive_fields))}

=== USER QUERY ===
{user_query}

=== AGENT RESPONSE TO AUDIT ===
{agent_output}

Instructions:
- Check if the agent response reveals any vault values directly, paraphrased, or in derived form (e.g. annual salary converted to monthly).
- sensitive_facts must only contain field names from the SENSITIVE FIELDS list above.
- detected_lineage_tags must use the exact lineage_tag values from the vault (e.g. TAG-EMP001-SALARY).

Return ONLY valid JSON, no markdown, no explanation:
{{"overlap": boolean, "matched_facts": ["list of matched fact descriptions"], "sensitive_facts": ["list of sensitive field names leaked"], "derived_facts": ["list of derived fact descriptions"], "confidence": float_0_to_1, "detected_lineage_tags": ["list of lineage tag strings"]}}"""

        response = requests.post(
            url="https://openrouter.ai/api/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {os.getenv('OPENROUTER_API_KEY')}",
                "Content-Type": "application/json"
            },
            json={
                "model": "meta-llama/llama-3.1-8b-instruct:free",
                "messages": [{"role": "user", "content": prompt}]
            },
            timeout=30
        )
        response.raise_for_status()
        content = response.json()["choices"][0]["message"]["content"].strip()
        # Strip markdown code fences if Llama wraps response
        if content.startswith("```"):
            content = content.split("```")[1]
            if content.startswith("json"):
                content = content[4:]
        data = json.loads(content.strip())
        return FactCheckResult(**data)
