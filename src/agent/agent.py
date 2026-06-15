"""ADK agent definition."""

from __future__ import annotations

from google.adk.agents import Agent

from . import prompts, tools

agent = root_agent = Agent(
    name="atlas_analyst",
    model="gemini-3.1-flash-lite",
    instruction=prompts.SYSTEM_INSTRUCTION,
    tools=[
        tools.get_technique_detail,
        tools.get_mitigations_for_technique,
        tools.get_techniques_by_tactic,
        tools.get_case_studies_for_technique,
        tools.search_techniques,
        tools.get_owasp_vuln,
        tools.get_subgraph,
        tools.get_schema,
    ],
)
