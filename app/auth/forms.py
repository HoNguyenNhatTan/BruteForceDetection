"""Form (Flask-WTF): mỗi form tự có CSRF token và kiểm tra dữ liệu đầu vào phía server."""

from flask_login import current_user
from flask_wtf import FlaskForm
from wtforms import BooleanField, PasswordField, StringField
from wtforms.validators import DataRequired, Email, EqualTo, Length, Optional, Regexp, ValidationError

from app.security.passwords import password_problems

USERNAME_PATTERN = r"^[A-Za-z0-9_.]{3,32}$"
USERNAME_HINT = "3-32 ký tự: chữ không dấu, số, dấu gạch dưới (_) hoặc dấu chấm (.)"


class LoginForm(FlaskForm):
    username = StringField("Tên đăng nhập", validators=[DataRequired("Vui lòng nhập tên đăng nhập."), Length(max=64)])
    password = PasswordField("Mật khẩu", validators=[DataRequired("Vui lòng nhập mật khẩu."), Length(max=128)])
    captcha = StringField("Mã xác minh", validators=[Optional(), Length(max=10)])
    remember = BooleanField("Ghi nhớ đăng nhập (7 ngày)")


class RegisterForm(FlaskForm):
    username = StringField("Tên đăng nhập", validators=[
        DataRequired("Vui lòng nhập tên đăng nhập."),
        Length(3, 32, "Tên đăng nhập dài 3-32 ký tự."),
        Regexp(USERNAME_PATTERN, message=USERNAME_HINT),
    ])
    email = StringField("Email", validators=[
        DataRequired("Vui lòng nhập email."), Email("Email không hợp lệ."), Length(max=120),
    ])
    password = PasswordField("Mật khẩu", validators=[DataRequired("Vui lòng nhập mật khẩu."), Length(max=128)])
    confirm = PasswordField("Nhập lại mật khẩu", validators=[
        DataRequired("Vui lòng nhập lại mật khẩu."), EqualTo("password", "Mật khẩu nhập lại không khớp."),
    ])

    def validate_password(self, field):
        problems = password_problems(field.data or "", self.username.data)
        if problems:
            raise ValidationError(" ".join(problems))


class ChangePasswordForm(FlaskForm):
    current_password = PasswordField("Mật khẩu hiện tại", validators=[DataRequired("Nhập mật khẩu hiện tại."), Length(max=128)])
    new_password = PasswordField("Mật khẩu mới", validators=[DataRequired("Nhập mật khẩu mới."), Length(max=128)])
    confirm = PasswordField("Nhập lại mật khẩu mới", validators=[
        DataRequired("Nhập lại mật khẩu mới."), EqualTo("new_password", "Mật khẩu nhập lại không khớp."),
    ])

    def validate_new_password(self, field):
        problems = password_problems(field.data or "", current_user.username)
        if field.data and field.data == self.current_password.data:
            problems.append("Mật khẩu mới phải khác mật khẩu hiện tại.")
        if problems:
            raise ValidationError(" ".join(problems))
