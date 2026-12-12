"""Regression tests for issue #13: tokens rejected when the server is not on UTC.

verify_token compared datetime.utcnow() (naive UTC) with datetime.fromtimestamp()
(naive *local* time). Ahead of UTC the token looked "not yet valid"; behind UTC
it expired early. Every request after login then failed with "session expired".
"""
import os
import time
from datetime import timedelta

import pytest

from app.auth import AuthManager

TIMEZONES = ["UTC", "Europe/Berlin", "Asia/Dubai", "America/New_York", "Pacific/Kiritimati"]


@pytest.fixture
def server_tz(request):
    """Run the test as if the server's local timezone were request.param."""
    if not hasattr(time, "tzset"):
        pytest.skip("time.tzset is not available on this platform")
    old = os.environ.get("TZ")
    os.environ["TZ"] = request.param
    time.tzset()
    yield request.param
    if old is None:
        os.environ.pop("TZ", None)
    else:
        os.environ["TZ"] = old
    time.tzset()


@pytest.mark.parametrize("server_tz", TIMEZONES, indirect=True)
def test_fresh_token_is_accepted_in_any_timezone(server_tz):
    auth = AuthManager()
    token = auth.create_access_token({"username": "admin"})

    payload = auth.verify_token(token)

    assert payload is not None, f"fresh token rejected with TZ={server_tz}"
    assert payload["username"] == "admin"


@pytest.mark.parametrize("server_tz", TIMEZONES, indirect=True)
def test_expired_token_is_rejected_in_any_timezone(server_tz):
    auth = AuthManager()
    token = auth.create_access_token({"username": "admin"}, expires_delta=timedelta(seconds=-5))

    assert auth.verify_token(token) is None
