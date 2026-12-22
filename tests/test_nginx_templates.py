"""Issue #8: the Advanced box's custom_config was stored but never rendered."""
import re
import shutil
import subprocess
import textwrap

import pytest

from app.services.nginx_service import get_nginx_service

CUSTOM = "client_max_body_size 100M;\nlocation /auth {\n    return 204;\n}"

SITES = {
    "static": {},
    "proxy": {"upstream_url": "http://127.0.0.1:3000"},
    "load_balancer": {"upstream_servers": ["127.0.0.1:3001", "127.0.0.1:3002"]},
}


def render(site_type, ssl=False, custom=CUSTOM):
    config = dict(SITES[site_type])
    if custom is not None:
        config["custom_config"] = custom
    return get_nginx_service().generate_config({
        "name": f"t-{site_type}",
        "domain": "example.test",
        "type": site_type,
        "ssl_enabled": ssl,
        "ssl_certificate_path": "/etc/ssl/t.crt",
        "ssl_certificate_key_path": "/etc/ssl/t.key",
        "config": config,
    })


def server_blocks(conf):
    """Split a rendered config into its top-level server { } blocks."""
    blocks, depth, current = [], 0, None
    for line in conf.splitlines():
        if depth == 0 and line.startswith("server {"):
            current = []
        if current is not None:
            current.append(line)
        depth += line.count("{") - line.count("}")
        if current is not None and depth == 0:
            blocks.append("\n".join(current))
            current = None
    return blocks


@pytest.mark.parametrize("site_type", SITES)
@pytest.mark.parametrize("ssl", [False, True])
def test_custom_config_is_rendered_once_in_the_serving_block(site_type, ssl):
    conf = render(site_type, ssl=ssl)

    assert conf.count("client_max_body_size 100M;") == 1
    serving = [b for b in server_blocks(conf) if "client_max_body_size" in b]
    assert len(serving) == 1
    if ssl:
        # Belongs to the HTTPS block, not the HTTP -> HTTPS redirect.
        assert "listen 443 ssl;" in serving[0]


@pytest.mark.parametrize("site_type", SITES)
@pytest.mark.parametrize("custom", [None, ""])
def test_no_custom_section_when_empty(site_type, custom):
    assert "Custom configuration" not in render(site_type, custom=custom)


@pytest.mark.skipif(shutil.which("nginx") is None, reason="nginx not installed")
@pytest.mark.parametrize("site_type", SITES)
def test_rendered_config_passes_nginx_t(site_type, tmp_path):
    # nginx -t opens log files and creates temp dirs, so keep everything in
    # tmp_path; CI runs as a normal user that can't write to /var/log or /var/lib.
    site_conf = tmp_path / "site.conf"
    # nginx -t also binds the listen ports; a normal user can't bind port 80.
    conf = render(site_type).replace("/var/log/nginx/", f"{tmp_path}/")
    conf = re.sub(r"listen (\[::\]:)?80;", r"listen \g<1>18080;", conf)
    site_conf.write_text(conf)
    temp_dirs = "\n".join(
        f"    {kind}_temp_path {tmp_path}/{kind};"
        for kind in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    main_conf = tmp_path / "nginx.conf"
    main_conf.write_text(textwrap.dedent(f"""
        error_log stderr;
        pid {tmp_path}/nginx.pid;
        events {{}}
        http {{
            access_log off;
        {temp_dirs}
            include {site_conf};
        }}
    """))

    result = subprocess.run(["nginx", "-t", "-c", str(main_conf)], capture_output=True, text=True)

    assert result.returncode == 0, result.stderr
