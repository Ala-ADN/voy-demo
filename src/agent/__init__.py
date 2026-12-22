"""Voy read tools and ADK entry point."""


def __getattr__(name):
    if name in ("root_agent", "agent"):
        from .agent import root_agent

        return root_agent
    raise AttributeError(name)
