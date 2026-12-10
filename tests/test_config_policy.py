import json
import stat
import sys

import pytest
from typer.testing import CliRunner

from vahan import config, policy
from vahan.cli import app
from vahan.client import check_server_url
from vahan.pairing import verify_pilot_key


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_the_config_file_is_readable_only_by_the_owner(tmp_path):
    config.update(tmp_path, server_url="https://v.example", token="vhn_secret")
    mode = stat.S_IMODE((tmp_path / "config.json").stat().st_mode)
    assert mode == 0o600
    assert [p.name for p in tmp_path.iterdir()] == ["config.json"]  # no temporary left


def test_the_defaults_are_the_careful_ones(tmp_path):
    rules = config.load(tmp_path).policy
    assert rules.execution and rules.refuse_private_network and rules.allowed_domains == ()


def test_a_change_elsewhere_keeps_the_policy(tmp_path):
    config.set_policy(tmp_path, allowed_domains=["Example.COM."], execution=False)
    config.update(tmp_path, paused=True)
    loaded = config.load(tmp_path)
    assert loaded.policy.allowed_domains == ("example.com",) and not loaded.policy.execution


@pytest.mark.parametrize(
    "policy_value",
    [
        {"refuse_private_netwrok": False},
        {"refuse_private_network": "no"},
        {"execution": 0},
        {"allowed_domains": "example.com"},
        {"max_pids": -1},
        [],
    ],
)
def test_a_mistake_in_the_policy_stops_the_vahan(tmp_path, policy_value):
    (tmp_path / "config.json").write_text(json.dumps({"policy": policy_value}))
    with pytest.raises(config.ConfigError):
        config.load(tmp_path)


def test_status_never_prints_the_token(tmp_path, monkeypatch):
    monkeypatch.setenv("VAHAN_HOME", str(tmp_path))
    config.update(tmp_path, server_url="https://v.example", token="vhn_topsecret")
    result = CliRunner().invoke(app, ["status"])
    assert result.exit_code == 0, result.output
    assert "https://v.example" in result.output and "vhn_topsecret" not in result.output


def test_policy_commands(tmp_path, monkeypatch):
    monkeypatch.setenv("VAHAN_HOME", str(tmp_path))
    result = CliRunner().invoke(
        app, ["policy", "set", "--execution", "off", "--allow-domain", "example.com"]
    )
    assert result.exit_code == 0, result.output
    rules = config.load(tmp_path).policy
    assert not rules.execution and rules.allowed_domains == ("example.com",)
    assert CliRunner().invoke(app, ["policy", "set", "--execution", "maybe"]).exit_code == 1


def test_policy_tags_normalization_and_cli(tmp_path, monkeypatch):
    monkeypatch.setenv("VAHAN_HOME", str(tmp_path))
    result = CliRunner().invoke(
        app, ["policy", "set", "--tag", " US-East ", "--tag", "residential", "--tag", "us-east"]
    )
    assert result.exit_code == 0, result.output
    assert config.load(tmp_path).policy.tags == ("us-east", "residential")

    clear = CliRunner().invoke(app, ["policy", "set", "--clear-tags"])
    assert clear.exit_code == 0, clear.output
    assert config.load(tmp_path).policy.tags == ()

    with pytest.raises(config.ConfigError):
        config.set_policy(tmp_path, tags=["invalid tag!"])


@pytest.mark.parametrize(
    "address,public",
    [
        ("93.184.215.14", True),
        ("2606:4700::1111", True),
        ("127.0.0.1", False),
        ("10.1.2.3", False),
        ("172.16.0.1", False),
        ("192.168.1.1", False),
        ("169.254.169.254", False),
        ("100.64.0.1", False),
        ("0.0.0.0", False),
        ("224.0.0.1", False),
        ("::1", False),
        ("fe80::1%eth0", False),
        ("fd00::1", False),
        ("::ffff:127.0.0.1", False),
        ("2002:7f00:0001::", False),
        ("64:ff9b::a00:1", False),
        ("not-an-address", False),
    ],
)
def test_only_ordinary_public_addresses_count_as_public(address, public):
    assert policy.is_public(address) is public


def test_refusals_by_the_owners_rules():
    rules = config.Policy(allowed_domains=("example.com",))
    assert policy.refusal(rules, "https://example.com/a") is None
    assert policy.refusal(rules, "https://shop.example.com./a") is None
    for url in (
        "https://notexample.com/",
        "https://example.com.evil.test/",
        "ftp://example.com/",
        "file:///etc/passwd",
        "https://user@example.com/",
    ):
        assert policy.refusal(rules, url), url
    assert policy.refusal(config.Policy(execution=False), "https://example.com/")


def test_server_addresses():
    assert check_server_url("vahak.example.org/") == ("https://vahak.example.org", None)
    url, warning = check_server_url("http://192.168.1.20:8000")
    assert url == "http://192.168.1.20:8000" and warning
    assert check_server_url("http://localhost:8000")[1]
    for bad in ("http://vahak.example.org", "http://8.8.8.8", "ftp://x", "https://a:b@x.test"):
        with pytest.raises(ValueError):
            check_server_url(bad)


def test_the_pilot_fingerprint_is_computed_here():
    import base64

    from vahak_protocol.sandbox import PilotKey, key_fingerprint

    key = base64.b64encode(bytes(32)).decode()
    claimed = PilotKey(public_key=key, fingerprint="SHA256:what-the-server-says")
    assert verify_pilot_key(claimed).fingerprint == key_fingerprint(key)
    assert verify_pilot_key(PilotKey(public_key="not a key", fingerprint="x")) is None
    assert verify_pilot_key(None) is None
