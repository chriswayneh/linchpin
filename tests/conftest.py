"""Hypothesis profiles: default for CI, "stress" for local shake-out runs.

Run with: pytest --hypothesis-profile=stress
"""

from datetime import datetime, timezone

from hypothesis import settings

from linchpin.runinfo import RunInfo

settings.register_profile("stress", max_examples=2000, deadline=None)

# A complete run with no sources, for tests that call the renderers directly.
RUN = RunInfo(
    run_time=datetime(2026, 10, 1, 15, 0, tzinfo=timezone.utc), sources=(), missing_sources=()
)


def findings_csv(text: str) -> str:
    """CSV output without the leading run-details comment lines."""
    return "".join(ln + "\n" for ln in text.splitlines() if not ln.startswith("#"))
