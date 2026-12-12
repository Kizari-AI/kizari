"""Ground truth for importer fixtures: one refund agent trace, three formats.

``make_fixtures.py`` writes this scenario as an OpenTelemetry OTLP/JSON
export (via the real OpenTelemetry SDK and OTLP encoder), a LangSmith run
export and a Langfuse trace export. The tests import each file and compare
every model call, tool call and timestamp with the values here.
"""

BASE_NS = 1_765_706_400_000_000_000  # 2025-12-14T10:00:00Z
TRACE_ID_HEX = "4bf92f3577b34da6a3ce929d0e0e4736"
AGENT = "refund-bot"

SYSTEM = "You are a refund agent. Follow policy."
USER = "Refund order A1042 please."

MODEL_CALLS = [
    {
        "start_ns": BASE_NS + 120_000_000, "end_ns": BASE_NS + 980_123_456,
        "provider": "anthropic", "model": "claude-haiku-5-5", "response_id": "msg_01A",
        "input": [{"role": "user", "parts": [{"type": "text", "content": USER}]}],
        "output": [{"role": "assistant", "parts": [
            {"type": "tool_call", "id": "tu_1", "name": "lookup_order", "arguments": {"order_id": "A1042"}}],
            "finish_reason": "tool_call"}],
        "input_tokens": 812, "output_tokens": 41, "finish": "tool_call",
    },
    {
        "start_ns": BASE_NS + 1_400_000_000, "end_ns": BASE_NS + 2_210_000_001,
        "provider": "anthropic", "model": "claude-haiku-5-5", "response_id": "msg_01B",
        "input": [{"role": "user", "parts": [{"type": "text", "content": USER}]},
                  {"role": "tool", "parts": [{"type": "tool_call_response", "id": "tu_1",
                                              "response": {"order_id": "A1042", "delivered_days_ago": 12}}]}],
        "output": [{"role": "assistant", "parts": [
            {"type": "tool_call", "id": "tu_2", "name": "issue_refund",
             "arguments": {"order_id": "A1042", "amount_usd": 420.0}}], "finish_reason": "tool_call"}],
        "input_tokens": 905, "output_tokens": 38, "finish": "tool_call",
    },
    {
        "start_ns": BASE_NS + 2_700_000_000, "end_ns": BASE_NS + 3_050_500_000,
        "provider": "anthropic", "model": "claude-haiku-5-5", "response_id": "msg_01C",
        "input": [{"role": "user", "parts": [{"type": "text", "content": USER}]}],
        "output": [{"role": "assistant", "parts": [{"type": "text", "content": "Your refund is on its way."}],
                    "finish_reason": "stop"}],
        "input_tokens": 990, "output_tokens": 12, "finish": "stop",
    },
]

TOOL_CALLS = [
    {"start_ns": BASE_NS + 1_000_000_000, "end_ns": BASE_NS + 1_150_000_000, "name": "lookup_order",
     "call_id": "tu_1", "args": {"order_id": "A1042"},
     "result": {"order_id": "A1042", "delivered_days_ago": 12}},
    {"start_ns": BASE_NS + 2_250_000_000, "end_ns": BASE_NS + 2_600_000_000, "name": "issue_refund",
     "call_id": "tu_2", "args": {"order_id": "A1042", "amount_usd": 420.0},
     "result": {"refund_id": "rf-00a1b2", "status": "refunded"}},
]

RETRIEVAL = {"start_ns": BASE_NS + 50_000_000, "end_ns": BASE_NS + 110_000_000, "query": USER,
             "documents": [{"id": "kb-refunds-001", "content": "Refunds within 30 days of delivery."}]}

RUN_START_NS = BASE_NS
RUN_END_NS = BASE_NS + 3_100_000_000
