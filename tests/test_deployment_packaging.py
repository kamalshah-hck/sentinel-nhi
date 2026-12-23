"""Deployment packaging: Dockerfile/compose static checks + /health.

These tests parse the packaging files; they do not build the image.
The image was built and /health-smoke-tested 2026-12-23 via buildah
on the development VM (Docker is not installed there); Docker/compose
on a deployment host remain untested — see the README.
"""

from pathlib import Path

import yaml

from sentinel_nhi import paths

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = (ROOT / "Dockerfile").read_text(encoding="utf-8")
DOCKERIGNORE = (ROOT / ".dockerignore").read_text(encoding="utf-8")
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))


def test_dockerfile_non_root_healthcheck_and_port():
    assert "FROM python:3.12-slim" in DOCKERFILE
    assert "pip install --no-cache-dir -r requirements.txt" in DOCKERFILE
    # --chown: COPY preserves source modes; a 660 checkout must
    # not leave /app unreadable to the non-root runtime user.
    assert "COPY --chown=sentinel:sentinel sentinel_nhi ./sentinel_nhi" in DOCKERFILE
    # Non-root runtime user, created before USER switches to it.
    assert "useradd" in DOCKERFILE and "10001" in DOCKERFILE
    assert "\nUSER sentinel\n" in DOCKERFILE
    assert "USER root" not in DOCKERFILE
    assert "EXPOSE 8791" in DOCKERFILE
    assert "HEALTHCHECK" in DOCKERFILE
    assert "127.0.0.1:8791/health" in DOCKERFILE
    assert '"--host", "0.0.0.0", "--port", "8791"' in DOCKERFILE
    assert "SENTINEL_NHI_DATA=/data" in DOCKERFILE
    # No test/dev dependencies or secrets baked into the image.
    assert "requirements-dev" not in DOCKERFILE
    assert "COPY tests" not in DOCKERFILE


def test_dockerignore_keeps_image_lean_and_clean():
    entries = {line.strip() for line in DOCKERIGNORE.splitlines()
               if line.strip() and not line.startswith("#")}
    for required in ("data/", ".venv/", "__pycache__/", ".git",
                     "tests/", ".env", "*.pem", "*.key"):
        assert required in entries, required


def test_compose_services_share_data_volume():
    services = COMPOSE["services"]
    assert set(services) == {"app", "scheduler"}
    assert "sentinel-data" in COMPOSE["volumes"]
    for service in services.values():
        assert service["build"]["dockerfile"] == "Dockerfile"
        assert service["restart"] == "unless-stopped"
        assert service["read_only"] is True
        assert "/tmp" in service["tmpfs"]
        assert "sentinel-data:/data" in service["volumes"]
        env = service["environment"]
        assert env["SENTINEL_NHI_DATA"] == "/data"
        assert env["SENTINEL_NHI_PROFILE"] == "${SENTINEL_NHI_PROFILE:-none}"
        assert env["SENTINEL_NHI_REGION"] == \
            "${SENTINEL_NHI_REGION:-ap-southeast-2}"


def test_compose_app_loopback_port_and_healthcheck():
    app = COMPOSE["services"]["app"]
    # Host loopback only by default; TLS proxy in front for remote use.
    assert app["ports"] == ["127.0.0.1:${SENTINEL_NHI_HOST_PORT:-8791}:8791"]
    health = app["healthcheck"]
    assert "127.0.0.1:8791/health" in " ".join(health["test"])
    # Dashboard never calls AWS: account ID optional for demo/local use.
    assert app["environment"]["SENTINEL_NHI_PROJECT_ID"] == \
        "${SENTINEL_NHI_PROJECT_ID:-}"


def test_compose_scheduler_requires_project_id_and_ambient_profile():
    scheduler = COMPOSE["services"]["scheduler"]
    assert scheduler["profiles"] == ["live"]
    # Passed through with an empty default so app-only compose runs
    # stay zero-config (podman-compose interpolates profiled-out
    # services); the scheduler itself fails fast at startup when the
    # expected account is missing/invalid (test_scheduler.py).
    assert scheduler["environment"]["SENTINEL_NHI_PROJECT_ID"] == \
        "${SENTINEL_NHI_PROJECT_ID:-}"
    command = scheduler["command"]
    assert command[:3] == ["python", "-m", "sentinel_nhi.scheduler"]
    assert command[command.index("--profile") + 1] == "none"
    assert command[command.index("--interval-minutes") + 1] == \
        "${SENTINEL_NHI_INTERVAL_MINUTES:-15}"
    # No HTTP server in the scheduler container.
    assert scheduler["healthcheck"] == {"disable": True}
    assert "ports" not in scheduler


def test_allowed_hosts_defaults_loopback_only(monkeypatch):
    monkeypatch.delenv("SENTINEL_NHI_ALLOWED_HOSTS", raising=False)
    assert paths.allowed_hosts() == ["127.0.0.1", "localhost"]
    assert paths.allowed_hosts("") == ["127.0.0.1", "localhost"]


def test_allowed_hosts_env_adds_proxy_hostname(monkeypatch):
    monkeypatch.setenv("SENTINEL_NHI_ALLOWED_HOSTS",
                       "sentinel.example.com, localhost")
    # Loopback retained (container healthcheck), no duplicates.
    assert paths.allowed_hosts() == \
        ["127.0.0.1", "localhost", "sentinel.example.com"]


def test_health_endpoint_unauthenticated(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "sentinel-nhi"}
