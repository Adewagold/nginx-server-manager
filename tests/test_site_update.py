"""Issue #8: editing a site must reach the nginx file, and a config nginx rejects
must not be left half-applied in the database."""
import uuid

import pytest
from fastapi.testclient import TestClient

from app.api import sites as sites_api
from app.auth import get_current_user
from app.main import app


@pytest.fixture
def client():
    app.dependency_overrides[get_current_user] = lambda: {
        "username": "admin", "permissions": ["read", "write", "admin"]}
    yield TestClient(app, raise_server_exceptions=False)
    app.dependency_overrides.clear()


@pytest.fixture
def site():
    name = f"t-{uuid.uuid4().hex[:8]}"
    site_id = sites_api.site_model.create(
        name=name, domain=f"{name}.test", site_type="proxy",
        config_data={"upstream_url": "http://127.0.0.1:3000"})
    yield site_id
    sites_api.site_model.delete(site_id)


@pytest.fixture
def saved(monkeypatch):
    """Record save_config calls instead of writing to /etc/nginx."""
    calls = []
    result = {"value": (True, "saved")}

    def fake_save(site_id, content):
        calls.append(content)
        return result["value"]

    monkeypatch.setattr(sites_api.nginx_service, "save_config", fake_save)
    return calls, result


def put_custom(client, site_id, custom):
    return client.put(f"/api/sites/{site_id}", json={
        "type": "proxy",
        "config": {"upstream_url": "http://127.0.0.1:3000", "custom_config": custom},
    })


def test_editing_a_disabled_site_rewrites_its_config(client, site, saved):
    calls, _ = saved

    response = put_custom(client, site, "client_max_body_size 50M;")

    assert response.status_code == 200
    assert response.json()["config"]["custom_config"] == "client_max_body_size 50M;"
    assert len(calls) == 1 and "client_max_body_size 50M;" in calls[0]


def test_rejected_config_rolls_the_database_back(client, site, saved):
    _, result = saved
    result["value"] = (False, "nginx: [emerg] unknown directive")

    response = put_custom(client, site, "not_a_directive on;")

    assert response.status_code == 400
    assert "unknown directive" in response.json()["detail"]
    stored = sites_api.site_model.get_by_id(site)["config"]
    assert "custom_config" not in stored or not stored["custom_config"]
