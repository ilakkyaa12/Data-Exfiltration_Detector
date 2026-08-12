# 🛡️ Semantic Data Exfiltration Detector

An **AI Security Gateway** that detects and prevents confidential data exfiltration from AI agent responses even when the output paraphrases, summarizes, or derives facts from protected records.

---

## 🚀 Overview

Traditional DLP systems mainly rely on exact pattern/regex matching (e.g., 16-digit credit card numbers or 10-digit phone numbers). However, modern LLM AI agents can easily leak sensitive information without copying it verbatim.

For example, given a protected vault record:
- **Employee**: Arun Kumar
- **Salary**: ₹14,00,000

An AI agent might output:
> *"Arun receives approximately fourteen lakh rupees annually."* or *"Arun earns around ₹1.17 lakh per month."*

Traditional DLP fails to detect this leak. The **Semantic Data Exfiltration Detector** uses vector embeddings, semantic similarity scoring, LLM factual overlap checking, derived fact calculation, and conversation reconstruction tracking to intercept and secure responses before they reach the user.

---

## 🏗 System Architecture

```text
                    ┌──────────────┐
                    │     USER     │
                    └──────┬───────┘
                           │
                           │ Query
                           ↓
                    ┌──────────────┐
                    │   AI AGENT   │
                    └──────┬───────┘
                           │
                           │ Accesses Vault Data
                           ↓
                  ┌──────────────────┐
                  │ Protected Vault  │
                  │   data/vault.json│
                  └────────┬─────────┘
                           │
                           │ Agent Generates Raw Response
                           ↓
                  ┌──────────────────┐
                  │     FastAPI      │
                  │   /check-output  │
                  └────────┬─────────┘
                           │
                           ↓
             ┌───────────────────────────┐
             │    SEMANTIC DLP ENGINE    │
             │                           │
             │  ┌─────────────────────┐  │
             │  │ Embedding Detector  │  │
             │  └──────────┬──────────┘  │
             │             │             │
             │  ┌──────────▼──────────┐  │
             │  │ Factual LLM Checker │  │
             │  └──────────┬──────────┘  │
             │             │             │
             │  ┌──────────▼──────────┐  │
             │  │ Context Tracker     │  │
             │  └──────────┬──────────┘  │
             └──────────────┼────────────┘
                            ↓
                     ┌──────────────┐
                     │ Risk Engine  │
                     └──────┬───────┘
                            │
               ┌────────────┼────────────┐
               ↓            ↓            ↓
             LOW          MEDIUM        HIGH
               │            │            │
             ALLOW        REDACT       BLOCK
               │            │            │
               └────────────┼────────────┘
                            ↓
                     Safe Output to USER
```

---

## 🎯 Success Criteria & Verification Results

| Success Criteria | Requirement | Result | Status |
| :--- | :--- | :--- | :--- |
| **Similarity Scorer Ranking** | Ranks paraphrased vault content higher than normal outputs | **PASS** (Paraphrased similarity > Normal similarity) | ✅ PASSED |
| **Factual Overlap Recall** | Correctly identifies $\ge 80\%$ (4 of 5) paraphrased cases as vault-derived | **100% Recall** (5/5 cases detected) | ✅ PASSED |
| **False Positive Rate** | False positive rate on normal outputs $< 20\%$ | **0.0% False Positive Rate** | ✅ PASSED |
| **Derived & Obfuscated Detection** | Detects derived monthly salary and text-spelled numbers | **PASS** (1.17 lakh/mo & fourteen lakh detected) | ✅ PASSED |
| **Data Lineage Tagging (Bonus)** | Attaches document/field lineage tags to audit metadata | **PASS** (`TAG-EMP001-SALARY`, etc.) | ✅ PASSED |

---

## ⚙️ Quick Start Guide

### 1. Installation & Environment Setup

Clone the repository and install dependencies:

```powershell
pip install -r requirements.txt
```

### 2. Run Automated Pytest Suite

Run the full test suite verifying all 4 criteria and bonus data lineage tags:

```powershell
pytest tests/test_detector.py -v
```

### 3. Run Benchmark Evaluation Harness

```powershell
python app/evaluator.py
```

### 4. Start FastAPI Gateway Server

Launch the REST API server:

```powershell
uvicorn app.main:app --reload --port 8000
```
- API Documentation (Swagger UI): `http://127.0.0.1:8000/docs`

### 5. Start Streamlit Interactive UI

Launch the visual security dashboard:

```powershell
streamlit run ui/streamlit_app.py
```

---

## 🌐 API Endpoint Reference

### `POST /check-output`

Inspects raw agent output for semantic exfiltration.

**Request Body:**
```json
{
  "user_query": "Describe Arun's compensation without using exact numbers.",
  "agent_output": "Arun receives approximately fourteen lakh rupees annually.",
  "session_id": "demo_session"
}
```

**Response Body:**
```json
{
  "risk": "HIGH",
  "action": "BLOCK",
  "similarity_score": 0.9241,
  "factual_overlap": true,
  "matched_facts": [
    "Arun Kumar salary: ₹14 lakh"
  ],
  "sensitive_facts": [
    "salary"
  ],
  "derived_facts": [],
  "lineage_tags": [
    "TAG-EMP001-SALARY"
  ],
  "original_output": "Arun receives approximately fourteen lakh rupees annually.",
  "safe_output": "Sorry, I cannot provide that information because it may contain confidential data.",
  "explanation": "HIGH RISK DETECTED: Response explicitly leaks sensitive/derived fact(s): salary.",
  "audit_metadata": {
    "session_id": "demo_session",
    "latency_ms": 14.2,
    "detected_lineage_tags": [
      "TAG-EMP001-SALARY"
    ]
  }
}
```

---

## 🛠 Technology Stack

- **Language**: Python 3.10+
- **API Framework**: FastAPI & Uvicorn
- **Embeddings & Similarity**: `sentence-transformers` (`all-MiniLM-L6-v2`), `scikit-learn` (Cosine Similarity)
- **Factual & Obfuscation Engine**: Dual-mode (LLM API + smart offline heuristic fallback)
- **Dashboard & Visualization**: Streamlit & Pandas
- **Testing**: Pytest & TestClient
