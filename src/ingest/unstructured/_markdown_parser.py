"""Extract version-independent source claims. Keep contradictory IDs for review."""

import re
from dataclasses import dataclass, field


@dataclass
class Reference:
    id: str
    name: str
    url: str
    kind: str
    original_id: str
    warning: str = ""


@dataclass
class ParsedVulnerability:
    id: str
    name: str
    description: str = ""
    refs: list[Reference] = field(default_factory=list)
    mitigation_bullets: list[str] = field(default_factory=list)
    caveat: str = ""


HEADER = re.compile(r"^#{2,3}\s+(LLM\d{2})[:\s]+(.+)$", re.M)
LINK = re.compile(r"\[([A-Z0-9.]+)\s*[-–—]\s*([^\]]+)\]\((https?://[^)]+)\)")
BULLET = re.compile(r"\*\*(Tactic|Technique)\*\*:\s*(.*)")
INLINE = re.compile(r"(.+?)\s*\[\(([A-Z0-9.]+)\)\]\((https?://[^)]+)\)")


def parse_mapping_file(text, source_file=""):
    matches = list(HEADER.finditer(text))
    note = re.search(r"^Note:\s*(.+)$", text, re.M)
    results = []
    for index, header in enumerate(matches):
        section = text[
            header.end() : matches[index + 1].start()
            if index + 1 < len(matches)
            else len(text)
        ]
        item = ParsedVulnerability(
            header[1], header[2].strip(), caveat=note[1] if note else ""
        )
        for raw, name, url in LINK.findall(section):
            item.refs.append(
                Reference(
                    raw,
                    name.strip(),
                    url,
                    "Technique",
                    raw,
                    "ATT&CK ID under ATLAS heading" if raw.startswith("T") else "",
                )
            )
        for kind, value in BULLET.findall(section):
            ref = INLINE.fullmatch(value.strip())
            if not ref:
                item.refs.append(
                    Reference(
                        "", value.strip(), "", kind, "", "Custom or unparsed reference"
                    )
                )
                continue
            name, raw, url = ref.groups()
            found = re.search(r"/(?:tactics|techniques)/(TA?\d+)(?:/(\d+))?/?$", url)
            canonical = ".".join(filter(None, found.groups())) if found else raw
            warning = "ID disagrees with URL" if raw != canonical else ""
            if kind == "Tactic" and not canonical.startswith("TA"):
                warning = "Unrecognized tactic ID"
            item.refs.append(
                Reference(canonical, name.strip(), url, kind, raw, warning)
            )
        for line in re.findall(r"\*\*Mitigations?\*\*:[ \t]*(.+)", section):
            item.mitigation_bullets.extend(
                s.strip().rstrip(".") for s in re.split(r"\.\s+", line) if s.strip()
            )
        item.mitigation_bullets = list(dict.fromkeys(item.mitigation_bullets))
        item.description = " ".join(
            s.strip()
            for s in section.splitlines()
            if s.strip() and not s.lstrip().startswith(("-", "#", "Note:", "*"))
        )
        if not item.refs and not item.mitigation_bullets:
            raise ValueError(f"Unrecognized section {item.id} in {source_file}")
        results.append(item)
    if not results or len(results) != len({r.id for r in results}):
        raise ValueError(f"Missing or repeated risk headings in {source_file}")
    return results
