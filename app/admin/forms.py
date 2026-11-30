"""Form cho các thao tác quản trị."""

from flask_wtf import FlaskForm
from wtforms import SelectField, StringField
from wtforms.fields.choices import SelectChoice
from wtforms.validators import DataRequired, Length, ValidationError

from app.security.network import normalize_ip

# Giá trị = số phút chặn ("0" = vĩnh viễn)
BLOCK_DURATIONS = [
    SelectChoice("30", "30 phút"), SelectChoice("60", "1 giờ"), SelectChoice("360", "6 giờ"),
    SelectChoice("1440", "24 giờ"), SelectChoice("10080", "7 ngày"), SelectChoice("0", "Vĩnh viễn"),
]


class BlockIPForm(FlaskForm):
    ip_address = StringField("Địa chỉ IP", validators=[DataRequired("Nhập địa chỉ IP."), Length(max=45)])
    duration = SelectField("Thời gian chặn", choices=BLOCK_DURATIONS, default="60")
    reason = StringField("Lý do", validators=[DataRequired("Nhập lý do chặn."), Length(max=200)])

    def validate_ip_address(self, field):
        normalized = normalize_ip(field.data or "")
        if normalized is None:
            raise ValidationError("Địa chỉ IP không hợp lệ.")
        field.data = normalized
