"""ADK adapter for the same evidence-constrained answers as the CLI."""

import asyncio

from google.adk.agents import BaseAgent
from google.adk.events import Event
from google.genai import types

from src.agent.prompts import answer


class Analyst(BaseAgent):
    async def _run_async_impl(self, ctx):
        question = " ".join(p.text or "" for p in ctx.user_content.parts)
        text = await asyncio.to_thread(answer, question)
        yield Event(
            author=self.name,
            content=types.Content(role="model", parts=[types.Part(text=text)]),
        )


agent = root_agent = Analyst(name="atlas_analyst")
