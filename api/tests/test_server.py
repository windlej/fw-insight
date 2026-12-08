"""Tests for server-level behavior: auth, SPA routing, upload limits, XML safety."""

import base64

import pytest
from fastapi.testclient import TestClient

import api.main as main
from api.storage import init_db


@pytest.fixture
def client():
    init_db()
    return TestClient(main.app)


def _basic(user, pw):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()}


class TestBasicAuth:
    @pytest.fixture(autouse=True)
    def enable_auth(self, monkeypatch):
        monkeypatch.setattr(main, "_AUTH_USER", "admin")
        monkeypatch.setattr(main, "_AUTH_PASSWORD", "s3cret")

    def test_rejects_missing_credentials(self, client):
        resp = client.get("/api/v1/sessions")
        assert resp.status_code == 401
        assert resp.headers["www-authenticate"].startswith("Basic")

    def test_rejects_wrong_password(self, client):
        assert client.get("/api/v1/sessions", headers=_basic("admin", "nope")).status_code == 401

    def test_accepts_valid_credentials(self, client):
        assert client.get("/api/v1/sessions", headers=_basic("admin", "s3cret")).status_code == 200

    def test_health_is_public(self, client):
        assert client.get("/health").status_code == 200


class TestSpaRouting:
    @pytest.fixture
    def built_ui(self, tmp_path, monkeypatch):
        (tmp_path / "index.html").write_text("<html>app</html>")
        (tmp_path / "assets").mkdir()
        (tmp_path / "assets" / "app.js").write_text("console.log(1)")
        monkeypatch.setattr(main, "static_dir", tmp_path.resolve())
        return tmp_path

    def test_client_route_serves_index(self, client, built_ui):
        # regression: refreshing /policies/<id> returned 404 in production
        resp = client.get("/policies/some-id")
        assert resp.status_code == 200 and "app" in resp.text

    def test_asset_served(self, client, built_ui):
        assert client.get("/assets/app.js").text == "console.log(1)"

    def test_unknown_api_path_is_json_404(self, client, built_ui):
        resp = client.get("/api/v1/nope")
        assert resp.status_code == 404 and resp.json()["detail"] == "Not found"

    def test_path_traversal_blocked(self, client, built_ui):
        resp = client.get("/..%2F..%2Fetc%2Fpasswd")
        assert "root:" not in resp.text


def test_upload_size_limit(client, monkeypatch):
    from api.routes import upload

    monkeypatch.setattr(upload, "MAX_UPLOAD_BYTES", 10)
    resp = client.post("/api/v1/sessions", files={"file": ("big.conf", b"x" * 100)})
    assert resp.status_code == 413


def test_paloalto_parser_ignores_external_entities(tmp_path):
    from parsers.paloalto.parser import PaloAltoParser

    secret = tmp_path / "secret.txt"
    secret.write_text("TOP-SECRET")
    xml = f"""<?xml version="1.0"?>
<!DOCTYPE config [<!ENTITY x SYSTEM "file://{secret}">]>
<config><devices><entry name="d"><deviceconfig><system><hostname>&x;</hostname></system>
</deviceconfig><vsys><entry name="vsys1"><rulebase><security><rules/></security></rulebase>
</entry></vsys></entry></devices></config>"""
    try:
        ast = PaloAltoParser().parse(xml)
    except Exception:
        return  # refusing the document is also safe
    assert "TOP-SECRET" not in str(ast)
