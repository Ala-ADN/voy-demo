"""Pass 3: Gemini-backed control extraction and ownership tagging.

Takes raw mitigation bullet strings from the OWASP mapping files and produces
structured OWASPControl records with owner role and control type classification.

This is the ONLY LLM call in the ingestion pipeline.  It runs once offline.
At query time the agent reads already-structured OWASPControl nodes.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any

LOGGER = logging.getLogger(__name__)

VALID_OWNERS = frozenset({
    "ML_DEVELOPER", "APPLICATION_DEVELOPER", "OPERATOR",
    "END_USER", "POLICY", "UNKNOWN",
})

VALID_CONTROL_TYPES = frozenset({
    "INPUT_VALIDATION", "OUTPUT_SANITIZATION", "ACCESS_CONTROL",
    "MONITORING", "ENCRYPTION", "AUDIT", "TRAINING",
    "RATE_LIMITING", "REDUNDANCY", "CODE_REVIEW",
    "DATA_VALIDATION", "PATCHING", "SECURE_DESIGN",
    "ANOMALY_DETECTION", "OVERSIGHT", "UNKNOWN",
})


def extract_controls(
    mitigation_bullets: list[str],
    vuln_context: str = "",
) -> dict[str, list[dict[str, str]]]:
    """Tag mitigation bullets with owner and control_type using Gemini.

    Falls back to deterministic defaults if the API key is missing or the
    LLM returns invalid output.
    """
    if not mitigation_bullets:
        return {"controls": []}

    api_key = os.getenv("GOOGLE_API_KEY")
    if not api_key:
        LOGGER.warning("GOOGLE_API_KEY not set — returning controls with UNKNOWN owner/type")
        return _fallback_controls(mitigation_bullets)

    try:
        from google import genai

        client = genai.Client(api_key=api_key)

        bullets_text = "\n".join(f"  - {b}" for b in mitigation_bullets)
        prompt = f"""You are classifying security controls for an OWASP LLM Top 10 vulnerability.

Vulnerability context: {vuln_context}

Mitigation measures:
{bullets_text}

For each mitigation, assign:
1. "owner": who is responsible — one of: ML_DEVELOPER, APPLICATION_DEVELOPER, OPERATOR, END_USER, POLICY
2. "control_type": what kind of control — one of: INPUT_VALIDATION, OUTPUT_SANITIZATION, ACCESS_CONTROL, MONITORING, ENCRYPTION, AUDIT, TRAINING, RATE_LIMITING, REDUNDANCY, CODE_REVIEW, DATA_VALIDATION, PATCHING, SECURE_DESIGN, ANOMALY_DETECTION, OVERSIGHT

Respond in JSON only. No markdown fences.
{{
  "controls": [
    {{"text": "<original mitigation text>", "owner": "<OWNER>", "control_type": "<TYPE>"}}
  ]
}}"""

        response = client.models.generate_content(
            model="gemini-2.0-flash",
            contents=prompt,
        )
        text = response.text.strip()
        # Strip markdown code fences if present
        if text.startswith("```"):
            text = text.split("\n", 1)[1] if "\n" in text else text[3:]
            if text.endswith("```"):
                text = text[:-3]
            text = text.strip()

        result = json.loads(text)
        controls = result.get("controls", [])

        # Validate and sanitize
        sanitized: list[dict[str, str]] = []
        for ctrl in controls:
            owner = ctrl.get("owner", "UNKNOWN").upper()
            ctype = ctrl.get("control_type", "UNKNOWN").upper()
            if owner not in VALID_OWNERS:
                LOGGER.warning("Invalid owner '%s' from LLM, defaulting to UNKNOWN", owner)
                owner = "UNKNOWN"
            if ctype not in VALID_CONTROL_TYPES:
                LOGGER.warning("Invalid control_type '%s' from LLM, defaulting to UNKNOWN", ctype)
                ctype = "UNKNOWN"
            sanitized.append({
                "text": ctrl.get("text", ""),
                "owner": owner,
                "control_type": ctype,
            })

        LOGGER.info("LLM extracted %d controls", len(sanitized))
        return {"controls": sanitized}

    except Exception:
        LOGGER.exception("LLM control extraction failed — falling back to defaults")
        return _fallback_controls(mitigation_bullets)


def _fallback_controls(bullets: list[str]) -> dict[str, list[dict[str, str]]]:
    """Deterministic fallback when the LLM is unavailable."""
    return {
        "controls": [
            {
                "text": bullet,
                "owner": "UNKNOWN",
                "control_type": "UNKNOWN",
            }
            for bullet in bullets
        ]
    }