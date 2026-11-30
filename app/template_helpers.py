"""Filter và biến dùng chung trong template Jinja2."""

from flask import current_app

from app import timeutil
from app.models import AttemptStatus, EventType, Severity

SEVERITY_CLASS = {
    Severity.INFO: "info", Severity.LOW: "low", Severity.MEDIUM: "warning",
    Severity.HIGH: "danger", Severity.CRITICAL: "critical",
}
STATUS_CLASS = {AttemptStatus.SUCCESS: "success", AttemptStatus.FAILED: "danger", AttemptStatus.BLOCKED: "warning"}
SEVERITY_LABEL = {
    Severity.INFO: "Thông tin", Severity.LOW: "Thấp", Severity.MEDIUM: "Trung bình",
    Severity.HIGH: "Cao", Severity.CRITICAL: "Nghiêm trọng",
}


def register_template_helpers(app):
    @app.template_filter("localtime")
    def localtime(value, fmt="%d/%m/%Y %H:%M:%S"):
        if value is None:
            return "—"
        return timeutil.to_local(value, current_app.config["DISPLAY_UTC_OFFSET_HOURS"]).strftime(fmt)

    @app.template_filter("severity_class")
    def severity_class(value):
        return SEVERITY_CLASS.get(value, "info")

    @app.template_filter("severity_label")
    def severity_label(value):
        return SEVERITY_LABEL.get(value, value)

    @app.template_filter("status_class")
    def status_class(value):
        return STATUS_CLASS.get(value, "info")

    @app.template_filter("risk_class")
    def risk_class(score):
        policy = current_app.config["SECURITY_POLICY"]
        score = score or 0
        if score >= policy.risk_critical:
            return "critical"
        if score >= policy.risk_high:
            return "danger"
        if score >= policy.risk_suspicious:
            return "warning"
        return "success"

    @app.context_processor
    def inject_globals():
        return {
            "APP_NAME": current_app.config["APP_NAME"],
            "ATTACK_EVENTS": EventType.ATTACKS,
            "utcnow": timeutil.utcnow,
        }
