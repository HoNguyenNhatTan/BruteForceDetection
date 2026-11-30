"""Điểm khởi chạy ứng dụng.

    python run.py                    Chạy web server theo APP_HOST / APP_PORT / APP_DEBUG trong .env
    flask --app run init-db          Tạo bảng trong MySQL
    flask --app run create-admin     Tạo tài khoản quản trị
    flask --app run --help           Xem tất cả lệnh quản trị
"""

from app import create_app

app = create_app()

if __name__ == "__main__":
    app.run(host=app.config["APP_HOST"], port=app.config["APP_PORT"], debug=app.config["DEBUG"])
