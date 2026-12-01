# SpoofHTTPSProxy v1.0.0 (Rootless iOS 15 - 16.x | arm64 & arm64e)

Giải pháp Proxy HTTPS Rewrite độc lập ngoài tiến trình app (không tiêm dylib vào ứng dụng ngân hàng nên không kích hoạt chống hook):
- **Daemon nền (`spoofhttpsproxyd`)** nghe trên `127.0.0.1:8899`, tự động cấu hình HTTP/HTTPS Proxy của Wi-Fi (và phục vụ file `.mobileconfig` / `.pem` để cài Root CA trực tiếp qua Safari).
- **Rewrite Header & Body HTTPS** cho các domain mục tiêu (`techcombank.com.vn`, `googleapis.com`, `firebaseio.com`...), đổi chuỗi `16.3.1` → `18.3` (hoặc phiên bản chọn trong Cài đặt), `20D67` → `22D63`, `Darwin/22.3.0` → `Darwin/24.3.0`.
- **Không xung đột `vnodebypass`:** Tắt hẳn `SpoofOS18` cho Techcombank, bật sẵn `vnodebypass` rồi bật công tắc **Proxy HTTPS Rewrite** trong Cài đặt.
