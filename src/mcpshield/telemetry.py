import json
from datetime import UTC, datetime

from opentelemetry import trace


class Audit:
    def __init__(self, stream=None):
        self.stream = stream
        self.tracer = trace.get_tracer("mcpshield")

    def record(self, outcome, **fields):
        with self.tracer.start_as_current_span("mcpshield.request") as span:
            span.set_attribute("mcpshield.outcome", outcome)
            for key, value in fields.items():
                span.set_attribute(f"mcpshield.{key}", value)
            if self.stream is not None:
                print(json.dumps({
                    "timestamp": datetime.now(UTC).isoformat(),
                    "outcome": outcome,
                    **fields,
                }), file=self.stream, flush=True)
