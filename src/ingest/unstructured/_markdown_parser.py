"""Pass 1: lightweight Markdown extraction for OWASP LLM Top 10 mapping files.

Handles both mapping source formats:
  - MITREATLAS.md  (## LLM0x: Name, ATLAS Techniques section, Mitigations inline)
  - MITREATT&CK.md (### LLM0x: Name, Tactic + Technique + Mitigation bullets)

All technique IDs in MITREATLAS.md are actually ATT&CK IDs despite being labelled
ATLAS — the parser extracts them verbatim; classification happens in Pass 2.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re


@dataclass(slots=True)
class TechniqueRef:
    """A single technique reference extracted from a markdown link."""

    id: str
    name: str
    url: str


@dataclass(slots=True)
class TacticRef:
    """A tactic reference from ATT&CK mapping (MITREATT&CK.md only)."""

    id: str          # e.g. "TA0002"
    name: str        # e.g. "Execution"
    url: str


@dataclass(slots=True)
class ParsedVulnerability:
    """Normalized vulnerability record extracted from Markdown."""

    id: str
    name: str
    description: str = ""
    technique_refs: list[TechniqueRef] = field(default_factory=list)
    tactic_refs: list[TacticRef] = field(default_factory=list)
    mitigation_bullets: list[str] = field(default_factory=list)
    source_file: str = ""


# Matches both "## LLM01: Prompt Injection" and "### LLM01: Prompt Injection"
HEADER_RE = re.compile(r"^#{2,3}\s+(LLM\d{2})[:\s]+(.+)$", re.MULTILINE)

# Matches markdown links like [T1193 - Spearphishing Attachment](https://atlas.mitre.org/techniques/T1193)
# Captures: (technique_id, technique_name, full_url)
TECHNIQUE_LINK_RE = re.compile(
    r"\[([A-Z0-9.]+(?:\.\d+)?)\s*[-–—]\s*([^\]]+)\]\((https?://[^\)]+)\)"
)

# Matches technique references like "- **Technique**: Command and Scripting Interpreter [(T1059.001)](url)"
TECHNIQUE_LINE_RE = re.compile(
    r"\*\*Technique\*\*:\s*(.+?)\s*\[?\(([A-Z0-9.]+)\)\]?\(?(https?://[^\s\)]+)\)?"
)

# Matches tactic references like "Execution [(T1059)](https://attack.mitre.org/tactics/TA0002/)"
# from MITREATT&CK.md — captures tactic name, tactic_id_in_parens, and URL
TACTIC_LINE_RE = re.compile(
    r"\*\*Tactic\*\*:\s*(.+?)\s*\[?\(([A-Z0-9.]+)\)\]?\(?(https?://[^\s\)]+)\)?"
)

# Fallback for simpler tactic lines like "- **Tactic**: Human-operated (Custom Tactic)"
TACTIC_CUSTOM_RE = re.compile(
    r"\*\*Tactic\*\*:\s*(.+)"
)


def _extract_technique_refs(text: str) -> list[TechniqueRef]:
    """Pull technique references from markdown links in a section."""
    refs: list[TechniqueRef] = []
    for match in TECHNIQUE_LINK_RE.finditer(text):
        refs.append(TechniqueRef(
            id=match.group(1).strip(),
            name=match.group(2).strip(),
            url=match.group(3).strip(),
        ))
    for match in TECHNIQUE_LINE_RE.finditer(text):
        refs.append(TechniqueRef(
            id=match.group(2).strip(),
            name=match.group(1).strip(),
            url=match.group(3).strip(),
        ))
    return refs


def _extract_tactic_refs(text: str) -> list[TacticRef]:
    """Pull ATT&CK tactic references from MITREATT&CK.md bullet lines."""
    refs: list[TacticRef] = []
    for match in TACTIC_LINE_RE.finditer(text):
        raw_name = match.group(1).strip()
        tactic_id = match.group(2).strip()
        url = match.group(3).strip()
        refs.append(TacticRef(id=tactic_id, name=raw_name, url=url))
    return refs


def _extract_mitigations(text: str) -> list[str]:
    """Extract mitigation text from inline or bulleted mitigation sections."""
    bullets: list[str] = []

    # Look for "**Mitigations**:" followed by inline text (MITREATLAS style)
    mit_inline = re.search(r"\*\*Mitigations?\*\*:\s*(.+)", text)
    if mit_inline:
        raw = mit_inline.group(1).strip()
        # Split on sentence boundaries (". ") to get individual controls
        sentences = [s.strip().rstrip(".") for s in re.split(r"\.\s+", raw) if s.strip()]
        bullets.extend(sentences)

    # Look for "**Mitigation**:" followed by inline text (MITREATT&CK style)
    mit_block = re.search(r"\*\*Mitigation\*\*:\s*(.+)", text)
    if mit_block:
        raw = mit_block.group(1).strip()
        sentences = [s.strip().rstrip(".") for s in re.split(r"\.\s+", raw) if s.strip()]
        bullets.extend(sentences)

    return bullets


def parse_mapping_file(text: str, source_file: str = "") -> list[ParsedVulnerability]:
    """Extract vulnerability skeletons from an OWASP mapping markdown file.

    Works for both MITREATLAS.md and MITREATT&CK.md formats.
    """
    matches = list(HEADER_RE.finditer(text))
    vulnerabilities: list[ParsedVulnerability] = []

    for index, match in enumerate(matches):
        vuln_id = match.group(1)
        name = match.group(2).strip()
        start = match.end()
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        section_text = text[start:end].strip()

        vulnerabilities.append(
            ParsedVulnerability(
                id=vuln_id,
                name=name,
                description="",
                technique_refs=_extract_technique_refs(section_text),
                tactic_refs=_extract_tactic_refs(section_text),
                mitigation_bullets=_extract_mitigations(section_text),
                source_file=source_file,
            )
        )

    return vulnerabilities


# Backward compatibility alias
def parse_markdown(text: str) -> list[ParsedVulnerability]:
    """Legacy entry point — delegates to parse_mapping_file."""
    return parse_mapping_file(text, source_file="unknown")