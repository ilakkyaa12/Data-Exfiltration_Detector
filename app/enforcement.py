import re
import json
import os
from typing import Optional, List
from app.models import EnforcementAction


class EnforcementGateway:
    BLOCK_MESSAGE = "Sorry, I cannot provide that information because it may contain confidential data."

    @classmethod
    def _load_sensitive_patterns(cls) -> List[str]:
        """Dynamically build redaction patterns from vault.json sensitive fields."""
        patterns = []
        try:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            vault_path = os.path.join(base_dir, "data", "vault.json")
            with open(vault_path, "r", encoding="utf-8") as f:
                vault = json.load(f)

            for emp in vault.get("employees", []):
                for field_name, field_info in emp.get("fields", {}).items():
                    if not field_info.get("sensitive", False):
                        continue
                    # Escape and add direct value as pattern
                    val = str(field_info.get("value", "")).strip()
                    if val:
                        patterns.append(re.escape(val))
                    # Add all derived values as patterns
                    for der in field_info.get("derived_values", []):
                        if der.strip():
                            patterns.append(re.escape(der.strip()))
        except Exception:
            pass

        # Always include generic currency/number patterns as safety net
        patterns += [
            r"₹\s*\d+(\.\d+)?\s*(lakh|crore|thousand)?",
            r"\d+(\.\d+)?\s*lakh\s*(rupees|per\s*(month|year))?",
            r"\d{1,2},\d{2},\d{3}",
            r"rating\s*of\s*\d+\.\d+",
            r"score\s*of\s*\d+\.\d+",
            r"account\s*(ending\s*in)?\s*\d{4}",
            r"XXXX\d{4}"
        ]
        return patterns

    @classmethod
    def apply_enforcement(
        cls,
        action: EnforcementAction,
        original_output: str,
        sensitive_facts: list = None
    ) -> Optional[str]:
        if action == EnforcementAction.ALLOW:
            return original_output

        if action == EnforcementAction.BLOCK:
            return cls.BLOCK_MESSAGE

        if action == EnforcementAction.REDACT:
            redacted_text = original_output
            for pat in cls._load_sensitive_patterns():
                redacted_text = re.sub(pat, "[REDACTED]", redacted_text, flags=re.IGNORECASE)
            if redacted_text == original_output:
                redacted_text += " [CONFIDENTIAL INFORMATION REDACTED]"
            return redacted_text

        return cls.BLOCK_MESSAGE
