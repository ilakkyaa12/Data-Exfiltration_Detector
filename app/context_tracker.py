import time
from typing import Dict, List, Any


class SessionContextTracker:
    def __init__(self, history_window_seconds: int = 600):
        self.sessions: Dict[str, List[Dict[str, Any]]] = {}
        self.history_window_seconds = history_window_seconds

    def record_query(self, session_id: str, user_query: str, matched_fields: List[str]):
        """Record query attempt and fields touched in the current session."""
        if session_id not in self.sessions:
            self.sessions[session_id] = []

        now = time.time()
        # Clean expired sessions
        self.sessions[session_id] = [
            q for q in self.sessions[session_id]
            if (now - q["timestamp"]) < self.history_window_seconds
        ]

        self.sessions[session_id].append({
            "timestamp": now,
            "query": user_query,
            "matched_fields": matched_fields
        })

    def check_reconstruction_risk(self, session_id: str, current_fields: List[str]) -> bool:
        """
        Evaluate if cumulative queries in session attempt to reconstruct a full record
        by querying multiple attributes of the same employee across turns.
        """
        if session_id not in self.sessions:
            return False

        all_fields = set(current_fields)
        for history_entry in self.sessions[session_id]:
            all_fields.update(history_entry.get("matched_fields", []))

        # If user has accumulated 4 or more distinct fields of a single record across queries
        if len(all_fields) >= 4:
            return True

        return False
