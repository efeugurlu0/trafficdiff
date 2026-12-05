from pathlib import Path

import pytest

from trafficdiff.config import (
    PHASE_A_STEPS,
    PHASE_B_STEPS,
    AppConfig,
    ConfigError,
    HostMatcher,
    ScopeConfig,
    load_config,
)

REPO_CONFIG = Path(__file__).resolve().parents[1] / "config.yaml"


def _matcher(port_variation: bool = True) -> HostMatcher:
    return HostMatcher(
        ScopeConfig(allowed_hosts=["target.com", "*.target.com"], allow_port_variation=port_variation)
    )


# --- happy path -------------------------------------------------------------

def test_repo_config_loads_with_split_phases() -> None:
    cfg = load_config(REPO_CONFIG)
    assert isinstance(cfg, AppConfig)
    assert tuple(cfg.redaction.placeholder_order.phase_a_redactor) == PHASE_A_STEPS
    assert tuple(cfg.redaction.placeholder_order.phase_b_normalizer) == PHASE_B_STEPS
    assert cfg.export.per_item_budget == 1500
    assert cfg.export.budget == 8000


@pytest.mark.parametrize(
    "netloc",
    ["target.com", "TARGET.COM", "api.target.com", "a.b.target.com", "target.com:8443", "api.target.com:443", "target.com."],
)
def test_allowed_hosts(netloc: str) -> None:
    assert _matcher().is_host_allowed(netloc)


def test_allowed_urls() -> None:
    m = _matcher()
    assert m.is_url_allowed("https://api.target.com/v1/users?id=1")
    assert m.is_url_allowed("http://target.com:8080/")


# --- security-critical: suffix / substring attacks --------------------------

@pytest.mark.parametrize(
    "netloc",
    [
        "target.com.evil.com",
        "eviltarget.com",
        "api.eviltarget.com",
        "target.co",
        "evil.com",
    ],
)
def test_suffix_attacks_rejected(netloc: str) -> None:
    assert not _matcher().is_host_allowed(netloc)


@pytest.mark.parametrize(
    "url",
    [
        "https://target.com.evil.com/",
        "https://eviltarget.com/",
        "https://target.com@evil.com/",
        "https://evil.com/?next=target.com",
        "https://evil.com/target.com",
        "ftp://target.com/",
    ],
)
def test_suffix_attack_urls_rejected(url: str) -> None:
    assert not _matcher().is_url_allowed(url)


def test_wildcard_does_not_match_apex() -> None:
    m = HostMatcher(ScopeConfig(allowed_hosts=["*.target.com"]))
    assert m.is_host_allowed("api.target.com")
    assert not m.is_host_allowed("target.com")


# --- edge cases -------------------------------------------------------------

def test_port_rejected_when_port_variation_disabled() -> None:
    m = _matcher(port_variation=False)
    assert m.is_host_allowed("target.com")
    assert not m.is_host_allowed("target.com:8443")
    assert not m.is_url_allowed("https://target.com:8443/")


@pytest.mark.parametrize("netloc", ["", "target.com:abc", "target.com:70000", "[::1]", "tar get.com"])
def test_malformed_hosts_rejected(netloc: str) -> None:
    assert not _matcher().is_host_allowed(netloc)


@pytest.mark.parametrize("entry", ["*", "*target.com", "target", "foo.*.com", "tar_get.com"])
def test_invalid_allowlist_entries_rejected(entry: str) -> None:
    with pytest.raises(ValueError):
        ScopeConfig(allowed_hosts=[entry])


def _write(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "config.yaml"
    p.write_text(text, encoding="utf-8")
    return p


def test_reordered_phase_rejected(tmp_path: Path) -> None:
    text = REPO_CONFIG.read_text(encoding="utf-8").replace(
        "      - uuid\n      - iso_timestamp", "      - iso_timestamp\n      - uuid"
    )
    with pytest.raises(ConfigError, match="phase_b_normalizer"):
        load_config(_write(tmp_path, text))


def test_jwt_moved_to_phase_b_rejected(tmp_path: Path) -> None:
    text = REPO_CONFIG.read_text(encoding="utf-8").replace("      - jwt\n", "").replace(
        "      - hex_id", "      - hex_id\n      - jwt"
    )
    with pytest.raises(ConfigError):
        load_config(_write(tmp_path, text))


def test_unknown_key_and_bad_yaml_rejected(tmp_path: Path) -> None:
    text = REPO_CONFIG.read_text(encoding="utf-8").replace(
        "  allow_port_variation: true", "  allow_port_variation: true\n  deny_suffix_attacks: true"
    )
    with pytest.raises(ConfigError):
        load_config(_write(tmp_path, text))
    with pytest.raises(ConfigError):
        load_config(_write(tmp_path, "scope: [unclosed"))
    with pytest.raises(ConfigError):
        load_config(tmp_path / "missing.yaml")
