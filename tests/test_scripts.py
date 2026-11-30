"""Unit test cho scripts/ (phần không cần MySQL đang chạy)."""

import pytest

from config import ConfigError
from scripts.check_env import read_pins
from scripts.setup_database import load_settings


def test_setup_database_reads_settings_from_env(env):
    settings = load_settings()
    assert settings["user"] == "bf_app"
    assert settings["name"] == "bruteforce_db"
    assert settings["host"] == "127.0.0.1"


def test_setup_database_refuses_root_account(env):
    env.setenv("DB_USER", "root")
    with pytest.raises(ConfigError, match="root"):
        load_settings()


def test_setup_database_requires_strong_app_password(env):
    env.setenv("DB_PASSWORD", "123456")
    with pytest.raises(ConfigError, match="DB_PASSWORD"):
        load_settings()


@pytest.mark.parametrize("bad_user", ["bf'app", "bf app", "x" * 33])
def test_setup_database_rejects_unsafe_user_name(env, bad_user):
    env.setenv("DB_USER", bad_user)
    with pytest.raises(ConfigError, match="DB_USER"):
        load_settings()


def test_setup_database_refuses_remote_host(env):
    env.setenv("DB_HOST", "10.0.0.5")
    with pytest.raises(ConfigError, match="DB_HOST"):
        load_settings()


def test_read_pins_parses_requirement_lines(tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("# comment\n-r base.txt\nFlask==3.1.3\nPyMySQL == 1.2.4  # driver\n\n", encoding="utf-8")
    assert read_pins(req) == [("Flask", "3.1.3"), ("PyMySQL", "1.2.4")]
