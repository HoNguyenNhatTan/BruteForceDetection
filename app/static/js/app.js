/* BruteForce Shield - hành vi giao diện chung (không dùng inline script để tuân thủ CSP). */
(function () {
  "use strict";

  // Thanh menu bên trái trên điện thoại
  var toggle = document.querySelector("[data-toggle-sidebar]");
  var sidebar = document.querySelector(".sidebar");
  if (toggle && sidebar) {
    toggle.addEventListener("click", function () { sidebar.classList.toggle("open"); });
    document.addEventListener("click", function (event) {
      if (sidebar.classList.contains("open") && !sidebar.contains(event.target) && !toggle.contains(event.target)) {
        sidebar.classList.remove("open");
      }
    });
  }

  // Đóng thông báo flash
  document.querySelectorAll(".alert .close").forEach(function (button) {
    button.addEventListener("click", function () { button.closest(".alert").remove(); });
  });

  // Hỏi xác nhận trước các thao tác quan trọng (chặn IP, mở khoá, vô hiệu hoá...)
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (!window.confirm(form.getAttribute("data-confirm"))) { event.preventDefault(); }
    });
  });

  // Thanh điểm rủi ro: đặt độ rộng bằng JS (CSP không cho phép thuộc tính style inline)
  document.querySelectorAll("[data-width]").forEach(function (el) {
    var value = Math.max(0, Math.min(100, parseInt(el.getAttribute("data-width"), 10) || 0));
    el.style.width = value + "%";
  });

  // Hiện / ẩn mật khẩu
  document.querySelectorAll("[data-toggle-password]").forEach(function (button) {
    button.addEventListener("click", function () {
      var input = document.getElementById(button.getAttribute("data-toggle-password"));
      if (input) { input.type = input.type === "password" ? "text" : "password"; }
    });
  });

  // Làm mới ảnh CAPTCHA
  document.querySelectorAll("[data-refresh-captcha]").forEach(function (button) {
    button.addEventListener("click", function () {
      var img = document.getElementById(button.getAttribute("data-refresh-captcha"));
      if (img) { img.src = img.getAttribute("data-src") + "?t=" + Date.now(); }
    });
  });

  // Cảnh báo thời gian thực cho Admin: hỏi server mỗi 15 giây xem có sự kiện HIGH/CRITICAL mới
  var alertsUrl = document.body.getAttribute("data-alerts-url");
  var stack = document.querySelector(".toast-stack");
  if (alertsUrl && stack) {
    var lastId = null;
    var showToast = function (alert) {
      var toast = document.createElement("div");
      toast.className = "toast";
      var title = document.createElement("strong");
      title.textContent = "⚠ " + alert.event_type + " (" + alert.severity + ")";
      var body = document.createElement("div");
      body.textContent = (alert.ip ? "IP " + alert.ip + " — " : "") + alert.description;
      var meta = document.createElement("div");
      meta.className = "small";
      var link = document.createElement("a");
      link.href = alert.url;
      link.textContent = "Xem chi tiết";
      meta.textContent = alert.time + " · ";
      meta.appendChild(link);
      toast.appendChild(title);
      toast.appendChild(body);
      toast.appendChild(meta);
      stack.appendChild(toast);
      setTimeout(function () { toast.remove(); }, 12000);
    };
    var poll = function () {
      var url = alertsUrl + (lastId === null ? "" : "?after=" + lastId);
      fetch(url, { headers: { "Accept": "application/json" }, credentials: "same-origin" })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (data) {
          if (!data) { return; }
          if (lastId !== null) { data.alerts.slice().reverse().forEach(showToast); }
          lastId = data.latest_id;
        })
        .catch(function () { /* mất kết nối tạm thời - thử lại lần sau */ });
    };
    poll();
    setInterval(poll, 15000);
  }
})();
