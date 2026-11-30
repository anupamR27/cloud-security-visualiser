from itertools import count
from unittest.mock import patch

from main import app
from rate_limiting import RateLimiter


def isolate_rate_limits(test_case) -> None:
    # Unrelated regression cases get independent, fully refilled production quotas.
    clock = count(start=0, step=61).__next__
    replacement = patch.object(app.state, "rate_limiter", RateLimiter(clock=clock))
    replacement.start()
    test_case.addCleanup(replacement.stop)
