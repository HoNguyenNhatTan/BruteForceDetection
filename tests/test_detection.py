"""Unit test Detection Engine - hàm evaluate() thuần, không cần database."""

from config import SecurityPolicy
from app.models import Severity
from app.security.detection import AttackType, AttemptStats, evaluate

POLICY = SecurityPolicy()


def test_no_activity_means_no_risk():
    result = evaluate(AttemptStats(), POLICY)
    assert result.risk_score == 0
    assert result.level == Severity.LOW
    assert not (result.is_suspicious or result.should_watch_ip or result.should_block_ip or result.should_lock_account)


def test_single_account_brute_force():
    stats = AttemptStats(ip_failures_short=5, ip_failures_watch=5, ip_failures_block=5,
                         ip_distinct_usernames=1, username_failures=5, username_distinct_ips=1)
    result = evaluate(stats, POLICY)
    assert AttackType.BRUTE_FORCE in result.attack_types
    assert result.should_lock_account
    assert result.is_suspicious
    assert result.level in (Severity.MEDIUM, Severity.HIGH)


def test_password_spraying_from_one_ip():
    stats = AttemptStats(ip_failures_short=6, ip_failures_watch=6, ip_failures_block=6,
                         ip_distinct_usernames=6, username_failures=1, username_distinct_ips=1)
    result = evaluate(stats, POLICY)
    assert result.primary_attack == AttackType.PASSWORD_SPRAYING
    assert not result.should_lock_account          # mỗi tài khoản chỉ sai 1 lần
    assert result.risk_score >= 30 + 18


def test_high_velocity_is_flagged_as_automated():
    stats = AttemptStats(ip_failures_short=8, ip_failures_watch=8, ip_failures_block=8, ip_failures_last_minute=8)
    result = evaluate(stats, POLICY)
    assert AttackType.AUTOMATED in result.attack_types


def test_distributed_attack_on_one_account():
    stats = AttemptStats(ip_failures_short=2, ip_failures_watch=2, ip_failures_block=2,
                         username_failures=6, username_distinct_ips=4)
    result = evaluate(stats, POLICY)
    assert result.primary_attack == AttackType.DISTRIBUTED_BRUTE_FORCE
    assert result.should_lock_account


def test_watch_and_block_thresholds():
    watch = evaluate(AttemptStats(ip_failures_short=10, ip_failures_watch=10, ip_failures_block=10), POLICY)
    assert watch.should_watch_ip and not watch.should_block_ip
    block = evaluate(AttemptStats(ip_failures_short=20, ip_failures_watch=20, ip_failures_block=20), POLICY)
    assert block.should_block_ip


def test_score_is_capped_at_100():
    stats = AttemptStats(ip_failures_short=500, ip_failures_watch=500, ip_failures_block=500,
                         ip_failures_last_minute=500, ip_distinct_usernames=50,
                         username_failures=500, username_distinct_ips=50)
    result = evaluate(stats, POLICY)
    assert result.risk_score == 100
    assert result.level == Severity.CRITICAL
    assert result.should_block_ip


def test_custom_policy_changes_outcome():
    strict = SecurityPolicy(account_fail_threshold=3, captcha_after_failures=2)
    stats = AttemptStats(ip_failures_short=3, ip_failures_watch=3, ip_failures_block=3, username_failures=3)
    assert evaluate(stats, strict).should_lock_account
    assert not evaluate(stats, POLICY).should_lock_account
