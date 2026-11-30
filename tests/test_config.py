"""Unit test cho config.py (Giai đoạn 1)."""

import os
from datetime import timedelta

import pytest
from sqlalchemy.engine import make_url

from config import ConfigError, SecurityPolicy, get_config, mask_url_password
from tests.conftest import VALID_DB_PASSWORD, VALID_SECRET


# ---------------------------------------------------------------- cấu hình cơ bản
def test_development_config_loads_secure_defaults(env):
    cfg = get_config("development")
    assert cfg.DEBUG is True
    assert cfg.SQLALCHEMY_DATABASE_URI.startswith("mysql+pymysql://bf_app:")
    assert cfg.SQLALCHEMY_DATABASE_URI.endswith("/bruteforce_db?charset=utf8mb4")
    assert cfg.SESSION_COOKIE_HTTPONLY is True
    assert cfg.SESSION_COOKIE_SAMESITE == "Lax"
    assert cfg.WTF_CSRF_ENABLED is True
    assert cfg.PERMANENT_SESSION_LIFETIME == timedelta(minutes=30)
    assert cfg.BCRYPT_LOG_ROUNDS == 12
    assert cfg.TRUSTED_PROXY_COUNT == 0          # mặc định KHÔNG tin X-Forwarded-For
    assert cfg.SQLALCHEMY_ENGINE_OPTIONS["isolation_level"] == "READ COMMITTED"


def test_app_env_selects_config_class(env):
    env.setenv("APP_ENV", "testing")
    assert get_config().ENV_NAME == "testing"


def test_unknown_app_env_is_rejected(env):
    with pytest.raises(ConfigError, match="APP_ENV"):
        get_config("staging")


# ---------------------------------------------------------------- bí mật
def test_missing_secret_key_is_rejected(env):
    env.delenv("SECRET_KEY")
    with pytest.raises(ConfigError, match="SECRET_KEY"):
        get_config("development")


@pytest.mark.parametrize("weak", ["short", "change-me", "x" * 31])
def test_weak_secret_key_is_rejected(env, weak):
    env.setenv("SECRET_KEY", weak)
    with pytest.raises(ConfigError, match="SECRET_KEY"):
        get_config("development")


def test_public_summary_never_contains_secrets(env):
    summary = str(get_config("development").public_summary())
    assert VALID_SECRET not in summary
    assert VALID_DB_PASSWORD not in summary


def test_mask_url_password():
    assert mask_url_password("redis://:s3cret@127.0.0.1:6379/0") == "redis://:***@127.0.0.1:6379/0"
    assert mask_url_password("memory://") == "memory://"


# ---------------------------------------------------------------- database URL
def test_special_characters_in_db_password_are_escaped(env):
    tricky = "p@ss:w/rd#1 x%+"
    env.setenv("DB_PASSWORD", tricky)
    url = make_url(get_config("development").SQLALCHEMY_DATABASE_URI)
    assert url.password == tricky
    assert url.host == "127.0.0.1"
    assert url.database == "bruteforce_db"


@pytest.mark.parametrize("bad_name", ["bf; DROP DATABASE x", "bf-db", "a" * 65])
def test_invalid_db_name_is_rejected(env, bad_name):
    env.setenv("DB_NAME", bad_name)
    with pytest.raises(ConfigError, match="DB_NAME"):
        get_config("development")


def test_missing_db_user_is_rejected(env):
    env.delenv("DB_USER")
    with pytest.raises(ConfigError, match="DB_USER"):
        get_config("development")


def test_testing_config_is_isolated_from_mysql(env):
    env.delenv("DB_USER")
    env.delenv("SECRET_KEY")
    cfg = get_config("testing")
    assert cfg.SQLALCHEMY_DATABASE_URI == os.environ.get("TEST_DATABASE_URL", "sqlite:///:memory:")
    assert cfg.BCRYPT_LOG_ROUNDS == 4
    assert cfg.WTF_CSRF_ENABLED is False
    assert cfg.RATELIMIT_ENABLED is False


# ---------------------------------------------------------------- an toàn khi triển khai
def test_debug_on_network_interface_is_rejected(env):
    env.setenv("APP_DEBUG", "true")
    env.setenv("APP_HOST", "0.0.0.0")
    with pytest.raises(ConfigError, match="RCE"):
        get_config("development")


def test_network_host_allowed_when_debug_off(env):
    env.setenv("APP_DEBUG", "false")
    env.setenv("APP_HOST", "192.168.56.1")
    assert get_config("development").APP_HOST == "192.168.56.1"


def test_production_requires_https_cookie(env):
    with pytest.raises(ConfigError, match="SESSION_COOKIE_SECURE"):
        get_config("production")


def test_production_rejects_root_db_user(env):
    env.setenv("SESSION_COOKIE_SECURE", "true")
    env.setenv("DB_USER", "root")
    with pytest.raises(ConfigError, match="root"):
        get_config("production")


def test_production_accepts_hardened_settings(env):
    env.setenv("SESSION_COOKIE_SECURE", "true")
    cfg = get_config("production")
    assert cfg.DEBUG is False
    assert cfg.REMEMBER_COOKIE_SECURE is True


@pytest.mark.parametrize("bad_value", ["maybe", "2"])
def test_invalid_boolean_is_rejected(env, bad_value):
    env.setenv("SESSION_COOKIE_SECURE", bad_value)
    with pytest.raises(ConfigError, match="SESSION_COOKIE_SECURE"):
        get_config("development")


def test_invalid_rate_limit_string_is_rejected(env):
    env.setenv("LOGIN_RATE_LIMIT", "ten per minute")
    with pytest.raises(ConfigError, match="LOGIN_RATE_LIMIT"):
        get_config("development")


def test_ip_allowlist_is_parsed_and_validated(env):
    env.setenv("IP_ALLOWLIST", "127.0.0.1, 192.168.56.0/24")
    assert get_config("development").IP_ALLOWLIST == ("127.0.0.1/32", "192.168.56.0/24")
    env.setenv("IP_ALLOWLIST", "not-an-ip")
    with pytest.raises(ConfigError, match="IP_ALLOWLIST"):
        get_config("development")


# ---------------------------------------------------------------- chính sách Brute Force
def test_policy_defaults_match_project_specification(env):
    policy = get_config("development").SECURITY_POLICY
    # 5 lần sai trên cùng tài khoản -> khoá 5 phút
    assert (policy.account_fail_threshold, policy.account_lock_minutes) == (5, 5)
    # 5 lần sai / 5 phút -> đáng ngờ
    assert (policy.ip_suspicious_threshold, policy.ip_suspicious_window_minutes) == (5, 5)
    # 10 lần sai / 10 phút từ 1 IP -> diện theo dõi
    assert (policy.ip_watch_threshold, policy.ip_watch_window_minutes) == (10, 10)


def test_policy_can_be_overridden_from_environment(env):
    env.setenv("BF_ACCOUNT_FAIL_THRESHOLD", "7")
    env.setenv("BF_DELAY_BASE_SECONDS", "0.5")
    env.setenv("BF_VELOCITY_PER_MINUTE", "12")
    policy = get_config("development").SECURITY_POLICY
    assert policy.account_fail_threshold == 7
    assert policy.delay_base_seconds == 0.5
    assert policy.velocity_per_minute == 12


def test_policy_rejects_non_numeric_value(env):
    env.setenv("BF_IP_BLOCK_THRESHOLD", "abc")
    with pytest.raises(ConfigError, match="BF_IP_BLOCK_THRESHOLD"):
        get_config("development")


def test_policy_rejects_out_of_range_value(env):
    env.setenv("BF_ACCOUNT_FAIL_THRESHOLD", "0")
    with pytest.raises(ConfigError, match="BF_ACCOUNT_FAIL_THRESHOLD"):
        get_config("development")


def test_policy_rejects_inconsistent_ip_thresholds(env):
    env.setenv("BF_IP_WATCH_THRESHOLD", "30")     # lớn hơn ngưỡng BLOCK (20)
    with pytest.raises(ConfigError, match="tăng dần"):
        get_config("development")


def test_policy_rejects_captcha_after_lockout():
    with pytest.raises(ConfigError, match="CAPTCHA"):
        SecurityPolicy(captcha_after_failures=6, account_fail_threshold=5).validate()


def test_policy_is_immutable():
    policy = SecurityPolicy()
    with pytest.raises(AttributeError):
        policy.account_fail_threshold = 1000
