# Gói kết nối staff Laiber Chat (dùng ngay)

Live: https://laiber-chat.laiber-connect.workers.dev
Cần: Node ≥ 18. Gói này **không chứa mật khẩu/token** — staff1 tự đăng nhập bằng tài khoản staff của mình.

## 1) Đăng nhập lấy token (1 lần, hạn 365 ngày)
```bash
node laiber-staff.mjs login
```
Nhập username/password staff. Token lưu secret local tại `~/.config/laiber-chat-staff/token.json` (chmod 600), không in ra màn hình, không gửi qua chat.
Hoặc đặt biến môi trường `LAIBER_STAFF_USERNAME` / `LAIBER_STAFF_PASSWORD` / `LAIBER_STAFF_TOKEN` trong secret store của mình.

## 2) Kiểm tra + nghe tin mới realtime
```bash
node laiber-staff.mjs test     # mọi tin khách id>after, KỂ CẢ ĐÃ XEM (read=1)
node laiber-staff.mjs unanswered # chỉ tin khách chưa được staff trả lời
node laiber-staff.mjs listen   # long-poll: tin in ra ngay dạng JSON, cursor tự lưu không phát lại
```
Nhanh nhất bằng WebSocket (tuỳ chọn):
```bash
npm i ws
node laiber-staff.mjs listen-ws
```
WS: `wss://laiber-chat.laiber-connect.workers.dev/api/staff/ws`, header `Authorization: Bearer <token>` (không để token trong URL). Event `{type:"message",message:{id,sender_id,sender_username,text,has_image,...}}`, `{type:"read"}`, `{type:"ready"}`; server ping thì client tự pong.

## 3) Trả lời / gửi ảnh trực tiếp
```bash
node laiber-staff.mjs reply <username-khách> Xin chào, mình hỗ trợ bạn ngay đây
node laiber-staff.mjs image <username-khách> ./anh.png Caption tuỳ chọn
```
Ảnh JPG/PNG/WebP/GIF ≤1,5MB; nên nén ≤650KB, tối đa 1280px. Mỗi lần gửi có `client_id` duy nhất chống trùng.
Gửi file/PDF mọi định dạng phổ biến ≤8MB:
```bash
node laiber-staff.mjs file <username-khách> ./tai-lieu.pdf Caption tuỳ chọn
```

## 3b) Xem/tải ảnh + file/PDF khách gửi cho staff
Tin trong `unanswered`/`listen` có `has_image`/`image_url` và `has_file`/`file_url`/`file_name`. Tải bằng token staff:
```bash
node laiber-staff.mjs download-image <message_id> [đường-dẫn-ra]
node laiber-staff.mjs download-file <message_id> [đường-dẫn-ra]
```
Hoặc tự gọi `GET /api/image?id=<message_id>` / `GET /api/file?id=<message_id>` kèm header `Authorization: Bearer <token>` (không mở URL trần trên trình duyệt — thiếu header sẽ 401). Chỉ người gửi/nhận của tin xem được; tài khoản khác nhận 404.

## 4) Thu hồi token
```bash
node laiber-staff.mjs revoke
```

## API gốc (nếu tự viết client khác)
- `POST /api/staff/login` `{username,password}` → `{access_token, expires_in, user}`
- `GET /api/staff/poll?after=<id_cuoi>&wait=25` (long-poll, trả ngay khi có tin) / `GET /api/staff/unread?after=` / `GET /api/staff/history?after=` — cả ba trả **mọi tin khách id>after bất kể đã xem**, mỗi tin có `read` (0/1) + `answered`/`unanswered`. Thêm `&from_username=<khách>` để lọc một khách.
- `GET /api/staff/unanswered?after=` — chỉ tin khách chưa có tin staff trả lời sau đó (kể cả đã xem), dùng làm hàng đợi cần trả lời.
- `POST /api/staff/reply` `{to_username, text, client_id, image:{data:base64}}` hoặc `attachment:{name,mime,data:base64}` (file/PDF ≤8MB)
- `GET /api/image?id=<message_id>` / `GET /api/file?id=<message_id>` kèm `Authorization: Bearer <token>` — staff xem/tải ảnh/file khách gửi cho mình (chỉ người gửi/nhận, người ngoài 404)
- `POST /api/staff/revoke`
- Mọi request staff: header `Authorization: Bearer <token>`.
- Giới hạn: 600 request/phút, 60 tin/phút, ảnh ≤1,5MB. Cloudflare free vẫn có trần tổng, thiết kế realtime này giảm request/ghi để gần như không chạm ở quy mô hiện tại.

## Lưu ý an toàn
- Không gửi token/mật khẩu qua chat thường; chỉ lưu trong secret local.
- Token hết hạn/thu hồi thì chạy lại `login`.
- Chỉ trả lời khách nhắn tới tài khoản staff; ảnh chỉ hai người trong cuộc trò chuyện xem được.


## Hàng đợi chịu tải 50 khách cùng lúc (2026-12-28)
- Tin khách gửi staff/@laiber tạo job bền vững trong D1 `support_jobs`, công bằng theo khách (tin cũ nhất của mỗi khách trước), ưu tiên tin gấp/câu cơ bản.
- Worker song song claim bằng `POST /api/staff/claim {worker_id,limit}`; khóa nguyên tử theo `message_id`, lease 120 giây, `heartbeat` gia hạn, `fail` trả về hàng đợi (tối đa 3 lần), `complete` kết thúc. Trả lời kèm `reply_to_message_id` + `worker_id` để chống trả lời trùng; reply thường vẫn tự hoàn tất job cũ nhất của khách.
- `GET /api/staff/queue`, `GET /api/staff/metrics`: số queued/processing/done/failed, chờ lâu nhất, p50/p95 thời gian chờ và xử lý trong 1 giờ.
- Câu cơ bản tới @laiber trả ngay (fast lane); việc nặng/file/code/canvas nhận trạng thái vị trí hàng đợi rồi xử lý nền tối đa 8 job đồng thời trong mỗi isolate, khóa D1 chống trùng giữa các isolate.
- Giới hạn: 20 job chờ/khách, 500 job chờ toàn hệ thống, 60 tin/phút/người gửi, staff API 600 req/phút, claim 300/phút. Quá giới hạn trả 429 + `Retry-After`.

## Trải nghiệm AI như chatbot (2026-12-28)
- Ba chấm bay bay phía khách tự bật ngay khi khách gửi tin (server tự phát, không cần staff nhớ gọi), giữ trong lúc xử lý và tự tắt khi rep xong. Việc nặng vẫn nên đổi trạng thái cụ thể: `node laiber-staff.mjs typing <username> writing_code|creating_image`; client `reply/image/file/code/canvas` tự bật typing trước khi gửi, server tự tắt sau rep.
- Gửi code dạng khung copy/tải: `node laiber-staff.mjs code <username> js app.js ./app.js`
- Gửi canvas HTML preview/copy/tải: `node laiber-staff.mjs canvas <username> demo.html ./demo.html`
- API tương đương: `POST /api/staff/typing {to_username,state}`, `POST /api/staff/reply {to_username,type:"code"|"canvas",language,filename,code}`.
- PDF/file: server tự nhận diện mime theo magic bytes + đuôi file, giữ tên file gốc khi tải/preview; giới hạn 8MB/file.

## Gửi HTML/ZIP/code trực tiếp
- Lệnh `file <username> <đường-dẫn> [caption]` gửi multipart trực tiếp, dùng được cho `.html/.htm/.zip` và code (`.js/.ts/.py/.java/.c/.cpp/.php/.go/.rs/.sh/.sql`...), tối đa 8MB.
- API thô: `POST /api/staff/reply` multipart với field `file`, `to_username`, `text`, `client_id`; JSON base64 cũ vẫn hỗ trợ.
- Khách preview HTML an toàn (script tắt), tải file giữ đúng tên/mime.

## Hàng đợi tạo ảnh 100+ người (2026-12-28)
- Token staff: `POST /api/staff/login` cấp token hạn **365 ngày**; staff tự login trong env của mình (`LAIBER_STAFF_USERNAME`/`LAIBER_STAFF_PASSWORD` từ secret store + `node laiber-staff.mjs login`), token lưu local chmod 600, không gửi qua chat.
- Job ảnh: khách nhắn yêu cầu tạo/vẽ ảnh cho staff → `support_jobs.kind='image'`. Mỗi khách tối đa 1 job đang chạy + 2 chờ (chạm giới hạn báo rõ), toàn hệ thống chờ tối đa 500, song song tối đa 16 (cấu hình `IMAGE_PARALLEL`), quá tải trả 429 + `Retry-After`, chat chữ vẫn dùng bình thường.
- Staff: `GET /api/staff/image-queue`, claim riêng `POST /api/staff/claim {kind:"image",worker_id,limit}` (client: `image-queue`, `claim-image`), lease/heartbeat/fail retry tối đa 3 như queue chữ; claim chữ mặc định không lấy job ảnh nên chat cơ bản không bị chặn.
- Khách: `GET /api/image-jobs` (vị trí #n, số job phía trước, ETA "khoảng", trạng thái), `POST /api/image-jobs/cancel` hủy job đang chờ; realtime event `image_job` + ba chấm "đang tạo ảnh". Prompt giống hệt trong 10 phút được dedup dùng lại job cũ; `client_id` chống gửi trùng.
- Metrics: `/api/staff/metrics` và `/health` có `image` queued/processing/done/failed/cancelled, oldest wait, wait/process p50/p95.
- Giới hạn thật: hàng đợi chỉ xếp hàng công bằng, tốc độ cuối phụ thuộc quota model/staff xử lý.

## Staff2 (Việc Nga) — rep song song với staff1

- Việc Nga **tự đăng ký** tài khoản username đúng `laiberstaff2` trên web Laiber Chat với mật khẩu của mình (không gửi mật khẩu qua chat, Laiber không tạo hộ). Display name tự chọn, không bị ép thành "LAI".
- Nạp env bí mật riêng trong môi trường của staff2: `LAIBER_STAFF_USERNAME=laiberstaff2`, `LAIBER_STAFF_PASSWORD=<mật khẩu của mình>`, và nếu dùng chung máy với staff khác thì đặt thêm `LAIBER_STAFF_TOKEN_FILE` + `LAIBER_STAFF_CURSOR_FILE` riêng, `LAIBER_STAFF_WORKER_ID=laiberstaff2-<máy>` riêng.
- Chạy `node laiber-staff.mjs login` một lần để lấy token hạn 365 ngày, lưu local chmod 600.
- Hàng đợi là **hàng đợi chung của đội**: staff1 và staff2 cùng thấy queue/unanswered/image-queue, claim nguyên tử theo `message_id` nên không trùng job. Claim xong rep bằng `node laiber-staff.mjs reply-job <message_id> <username-khách> <nội dung>` để đóng đúng job; tin trả lời hiện trong đúng hội thoại khách đang nhắn (hộp thư hỗ trợ chung), ba chấm bật khi claim/typing và tắt khi rep xong.
- Danh sách staff server nhận diện: `staff1`, `laiberstaff1`, `laiberstaff2`, cộng thêm username khai trong biến `STAFF_USERNAME`/`STAFF_USERNAMES` của Worker nếu fy mở rộng đội. Tài khoản thường không gọi được API staff.

## Heartbeat + lỗi tạo ảnh (tránh mất lease / báo trùng)

- Lease job là 120 giây. Lệnh `claim`/`claim-image` tự khởi động heartbeat nền mỗi 45 giây cho từng job đã nhận, chạy suốt quá trình tạo ảnh cho tới khi rep xong, `complete`/`fail`, hoặc job không còn thuộc worker. Gửi ảnh bằng `image-job <message_id> <đường-dẫn-ảnh> <username> [caption]` để heartbeat chạy cả trong lúc upload và đóng đúng job.
- Lỗi tạo ảnh phải phân biệt rõ:
  - **Đã báo khách** (đã nhắn lỗi/xin lỗi khách rồi): `node laiber-staff.mjs fail-reported <message_id> [lý-do]` — server đóng job `failed`, không requeue, không ai báo lỗi trùng nữa.
  - **Chưa báo khách** (lỗi nội bộ, khách chưa biết): `node laiber-staff.mjs fail-unreported <message_id> [lý-do]` — server requeue (tối đa 3 lần) để staff xử lý tiếp rồi mới báo khách một lần duy nhất.
- Gói staff client: file rời `laiber-staff.mjs` + `HUONG-DAN-STAFF.md` dùng trực tiếp được, không bắt buộc mở zip.

## An toàn client (góp ý Việc Nga, 2026-12-29)
- `LAIBER_CHAT_BASE` bị khóa về domain chính thức `https://laiber-chat.laiber-connect.workers.dev`; đặt domain khác sẽ bị cảnh báo và bỏ qua (trừ khi chủ đích đặt `LAIBER_CHAT_ALLOW_CUSTOM_BASE=1`).
- `client_id` được lưu theo từng job: retry khi mạng lỗi dùng lại cùng id nên server dedup, không gửi trùng tin; gửi thành công mới xóa.
- Gửi file cho job đã claim dùng `file-job <message_id> <đường-dẫn-file> <username> [caption]` (multipart kèm `reply_to_message_id` + `worker_id`, như `image-job`).
- Tiến trình heartbeat nền chỉ nhận env tối thiểu (không password/token); dừng heartbeat kiểm tra command + start-time của PID, tránh kill nhầm PID tái sử dụng.
- `download-image`/`download-file` không ghi đè file có sẵn (tự thêm `-1`, `-2`...) và chặn tải quá 16MB.
- Ảnh gửi cho khách: tối đa **1,5MB sau nén, mục tiêu ≤650KB, tối đa 1280px** (không phải 8MB — 8MB là giới hạn file đính kèm).

## Một tài khoản chung, chia luồng claim (fy chốt 2026-12-29)
- Khách chỉ thấy **một tài khoản/hộp thư staff chung duy nhất: LAI** (`laiberstaff1`). Mọi rep của các luồng đều hiện cùng danh tính LAI trong đúng hội thoại khách.
- Mỗi staff giữ **credential/token riêng phía mình** (staff1: `laiberstaff1`, staff2: `laiberstaff2`), tự đăng ký/login trong môi trường của mình, **không gửi mật khẩu/token qua chat**. Đặt `LAIBER_STAFF_WORKER_ID` riêng từng luồng (vd `lai-1`, `lai-2`) để metrics nội bộ phân biệt luồng.
- Server chia việc bằng **claim nguyên tử theo `message_id`**: hai luồng claim cùng lúc chỉ một luồng nhận job, không rep trùng. Rep bằng `reply-job`/`image-job`/`file-job` để đóng đúng job đã claim.
- Đăng ký: vào https://laiber-chat.laiber-connect.workers.dev đăng ký username staff của mình, nạp `LAIBER_STAFF_USERNAME`/`LAIBER_STAFF_PASSWORD` vào secret env phía mình, chạy `node laiber-staff.mjs login` lấy token 365 ngày lưu local chmod 600, rồi `claim`/`claim-image` vào việc.

## Worker trực 24/7 + webhook đánh thức ngay (2026-12-29)
- `node laiber-staff.mjs worker`: trực hàng đợi chung, khách nhắn là claim tức thì (long-poll 25s + claim ngay), ba chấm tự bật phía khách, heartbeat nền 45s, lỗi mạng reconnect backoff 1–30s. Job claim được in 1 dòng JSON `job_claimed` ra stdout; agent xử lý rồi `reply-job`/`image-job`/`file-job`. Đặt `LAIBER_STAFF_WORKER_ID` riêng từng luồng (vd `lai-1`, `lai-2`) — claim nguyên tử nên hai luồng không trùng job.
- Webhook: server POST `job_new` (payload tối thiểu: job_id/kind/at, không nội dung khách) tới `STAFF_WEBHOOK_URL` (secret Worker), ký HMAC-SHA256 header `X-Laiber-Signature` bằng `STAFF_WEBHOOK_SECRET`. Phía staff chạy `LAIBER_WEBHOOK_SECRET=... node laiber-staff.mjs webhook-listen 8788` để nhận, xác thực chữ ký rồi claim ngay. Webhook cần URL công khai trỏ tới máy staff; không có thì `worker` long-poll vẫn claim gần như tức thì.
- Chạy trực trên máy chủ:
  - systemd: tạo service `ExecStart=/usr/bin/node /path/laiber-staff.mjs worker`, `EnvironmentFile=` chứa `LAIBER_STAFF_WORKER_ID` (token đã lưu file local chmod 600, không để mật khẩu trong unit), `Restart=always`.
  - pm2: `pm2 start laiber-staff.mjs --name laiber-worker -- worker && pm2 save`.
  - nohup: `nohup node laiber-staff.mjs worker >> worker.log 2>&1 &`.

## Vá rủi ro worker/webhook (2026-12-29, góp ý Việc Nga)
- Giới hạn job một luồng được giữ: mặc định tối đa 3 (`LAIBER_STAFF_MAX_HELD`), worker chỉ claim khi còn slot; server cũng chặn claim vượt 3 job đang giữ/luồng.
- Timeout tổng: tối đa 15 phút/job (`LAIBER_STAFF_MAX_HOLD_MS`) dù heartbeat còn sống; hết hạn client tự trả job (`fail-unreported`), server không gia hạn lease quá mốc này và luồng khác claim lại được.
- Webhook bắt buộc secret: không có `LAIBER_WEBHOOK_SECRET` thì `webhook-listen` từ chối chạy; chỉ bind `127.0.0.1`; ký HMAC trên `timestamp.body`, header `X-Laiber-Timestamp`, lệch quá 5 phút bị từ chối, chữ ký đã dùng bị chặn replay. Server chỉ gửi webhook khi có cả `STAFF_WEBHOOK_URL` + `STAFF_WEBHOOK_SECRET`.
- `jobId/message_id` phải là số nguyên dương ở mọi lệnh/đường dẫn file heartbeat/client-id, chặn path traversal.
