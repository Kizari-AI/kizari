"""Drop-in recording for agent frameworks.

Each module records a framework's own tool calls, tool results and approval
decisions as signed Kizari events in the current run. None of them imports
its framework at package import time, and none of them changes what the
agent does: a recording failure is logged and the agent carries on, the
same fail-open rule as the rest of the recorder.

* ``kizari.integrations.mcp_client``: ``record_mcp(session)`` for any MCP
  client session (``pip install 'kizari[mcp]'``).
* ``kizari.integrations.openai_agents``: a trace processor and approval
  helpers for the OpenAI Agents SDK (``pip install 'kizari[openai-agents]'``).
* ``kizari.integrations.claude_agent_sdk``: hooks and a permission wrapper
  for the Claude Agent SDK (``pip install 'kizari[claude-agent-sdk]'``).
* ``kizari.integrations.langgraph``: a LangChain callback handler and
  interrupt approval helpers for LangGraph (``pip install 'kizari[langgraph]'``).
* ``kizari.integrations.otel``: a span processor that records OpenTelemetry
  GenAI spans as they end (``pip install 'kizari[otel]'``).

What these record is the agent runtime's own account of what it did. It is
evidence of what the agent attempted and what its tools reported, never an
independent observation of the outcome.
"""
