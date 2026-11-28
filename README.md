# Muse Gateway (Rust · Render Web Service Edition)

Phiên bản viết lại hoàn toàn bằng **Rust** (`axum` + `tokio` + `chromiumoxide` CDP), đóng gói thành binary duy nhất nhúng sẵn Web Dashboard, tối ưu triển khai trên **Render Web Service** (Docker) và xử lý triệt để các lỗi bảo mật, logic và trải nghiệm từ phiên bản Node/Next.js trước đó.

## Điểm thay đổi & cải tiến cốt lõi
- **Bỏ hoàn toàn lỗ hổng nguy hiểm:** Gỡ bỏ `toolBridge` (tự chạy lệnh shell `cmd.exe` từ phản hồi AI) và máy chủ Express kế thừa `server.cjs` mở CORS `*`.
- **Cloudflare Tunnel nhập tự do & lắng nghe từ đầu:** Tự động khởi chạy và lắng nghe tunnel ngay lúc boot (`MUSE_TUNNEL_AUTO_START=1`). Cho phép nhập tự do `token`, `public_url`, `target_url`, `extra_args` (chế độ `quick`, `named`, hoặc `custom`), thực thi an toàn qua mảng `argv` (`shell=false`), truyền token qua biến môi trường và tự động khởi động lại khi ngắt kết nối.
- **Automation tự lấy & làm mới Cookie mới (CDP):**
  - Mở phiên Chromium headless tới `https://muse.ai/`, hỗ trợ tự điền email/mật khẩu hoặc thao tác từ xa ngay trên Dashboard (xem ảnh chụp màn hình trực tiếp, click tọa độ, gõ chữ/OTP, nhấn Enter).
  - Tự phát hiện khi đăng nhập thành công, trích xuất, lọc CRLF và lưu nguyên tử vào pool.
  - Vòng lặp nền `MUSE_COOKIE_REFRESH_MINS` tự kiểm tra cookie qua proxy của tài khoản và làm mới định kỳ.
- **Đầy đủ các phân hệ:** OpenAI Gateway (`/v1/chat/completions` streaming SSE thời gian thực giữ lịch sử hội thoại, `/v1/responses`, `/v1/images/generations`, `/v1/audio/speech`, `/v1/models`), Async Tasks + Webhook chống SSRF/DNS Rebinding + tải ZIP, MCP Streamable HTTP (`/v1/mcp` hỗ trợ cả audio `.mp3`/`.wav`), Media HTTP Range streaming, Telegram Bot (mặc định khóa khi `allowed_chats` rỗng), và hệ thống License Ed25519 (`crates/muse-license-server` sửa triệt để tràn số 32-bit `u64`, chặn `hwid` rỗng, kiểm tra `nonce`).

## Triển khai nhanh lên Render Web Service
1. Đẩy thư mục `muse-gateway-rs` lên GitHub/GitLab.
2. Trên Render Dashboard chọn **New → Blueprint**, kết nối repo — Render tự đọc `render.yaml` và build từ `Dockerfile` (kèm sẵn Chromium và `cloudflared`).
3. Vào tab **Environment** của Service trên Render để sao chép `MUSE_DASHBOARD_TOKEN` và `MUSE_API_KEY` (hoặc nhập `CLOUDFLARE_TUNNEL_TOKEN` nếu dùng Named Tunnel).
4. Mở Dashboard qua `https://<ten-app>.onrender.com/?dgk=<MUSE_DASHBOARD_TOKEN>` (tự lưu cookie `HttpOnly; Secure`), sau đó vào tab **Tài khoản & Tự lấy Cookie** hoặc **Cloudflare Tunnel** để cấu hình.

## Biên dịch cục bộ
```bash
cargo build --release
./target/release/muse-gateway
```
Chạy máy chủ bản quyền độc lập (tùy chọn):
```bash
LICENSE_ADMIN_TOKEN=secret ./target/release/muse-license-server
```
