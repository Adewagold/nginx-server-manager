"""certbot command construction and startup without certbot installed."""
import subprocess

from app.services.ssl_service import SSLService


def test_staging_flag_never_splits_a_domain_pair(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(SSLService, "_find_certbot", lambda self: "/usr/bin/certbot")
    service = SSLService()
    service.use_staging = True
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 1, "", "stop here")

    monkeypatch.setattr(subprocess, "run", fake_run)
    service.generate_certificate("example.test www.example.test", "admin@example.test",
                                 webroot_path=str(tmp_path / "webroot"))

    cmd = captured["cmd"]
    assert "--staging" in cmd
    pairs = [(cmd[i], cmd[i + 1]) for i, arg in enumerate(cmd) if arg == "-d"]
    assert pairs == [("-d", "example.test"), ("-d", "www.example.test")]


def test_service_starts_without_certbot(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(SSLService, "_find_certbot",
                        lambda self: (_ for _ in ()).throw(RuntimeError("missing")))

    service = SSLService()

    assert service.certbot_path is None
    assert service.is_certbot_available() is False
