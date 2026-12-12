"""Issue #13 follow-up: API 404/500 handlers returned a plain dict, which Starlette
tried to call as a response and crashed with "'dict' object is not callable"."""
from fastapi.testclient import TestClient

from app.main import app


def test_unknown_api_route_returns_json_404():
    client = TestClient(app, raise_server_exceptions=False)

    response = client.get("/api/does-not-exist")

    assert response.status_code == 404
    assert response.json() == {"detail": "Not found"}
