#!/usr/bin/env node
// Laiber Chat staff client — không chứa mật khẩu/token.
// Node >= 18. Long-poll chạy ngay không cần cài thêm.
// WebSocket (tuỳ chọn, nhanh nhất): npm i ws  rồi chạy lệnh listen-ws.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import crypto from "node:crypto";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const BASE = process.env.LAIBER_CHAT_BASE || "https://laiber-chat.laiber-connect.workers.dev";
const TOKEN_FILE = process.env.LAIBER_STAFF_TOKEN_FILE ||
  path.join(os.homedir(), ".config", "laiber-chat-staff", "token.json");

function saveToken(data) {
  fs.mkdirSync(path.dirname(TOKEN_FILE), { recursive: true, mode: 0o700 });
  fs.writeFileSync(TOKEN_FILE, JSON.stringify(data), { mode: 0o600 });
  try { fs.chmodSync(TOKEN_FILE, 0o600); } catch {}
}
function loadToken() {
  if (process.env.LAIBER_STAFF_TOKEN) return process.env.LAIBER_STAFF_TOKEN;
  try { return JSON.parse(fs.readFileSync(TOKEN_FILE, "utf8")).access_token || null; }
  catch { return null; }
}
function ask(question, hidden = false) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
    if (hidden) {
      const onData = () => { process.stderr.write("\r\x1b[K" + question); };
      process.stdin.on("data", onData);
      rl.question(question, (a) => { process.stdin.off("data", onData); rl.close(); process.stderr.write("\n"); resolve(a); });
    } else rl.question(question, (a) => { rl.close(); resolve(a); });
  });
}
async function api(pathname, { method = "GET", body, token, timeoutMs = 70000 } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  const res = await fetch(BASE + pathname, {
    method, headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const text = await res.text();
  let data; try { data = JSON.parse(text); } catch { data = { raw: text }; }
  if (!res.ok) throw new Error(`HTTP ${res.status}: ${data.error || text.slice(0, 200)}`);
  return data;
}
function needToken() {
  const t = loadToken();
  if (!t) { console.error("Chưa có token. Chạy: node laiber-staff.mjs login"); process.exit(2); }
  return t;
}
const clientId = () => "staff-" + crypto.randomUUID().replaceAll("-", "").slice(0, 24);

async function login() {
  const username = process.env.LAIBER_STAFF_USERNAME || (await ask("Username staff: ")).trim();
  const password = process.env.LAIBER_STAFF_PASSWORD || await ask("Password (không hiện rõ): ", true);
  const data = await api("/api/staff/login", { method: "POST", body: { username, password } });
  saveToken({ access_token: data.access_token, user: data.user, saved_at: new Date().toISOString() });
  console.log(JSON.stringify({ ok: true, user: data.user, token_file: TOKEN_FILE, note: "Token đã lưu secret local chmod 600, không in ra màn hình." }));
}
async function unread(after = 0) {
  // poll/unread/history trả MỌI tin khách id>after, kể cả đã xem (read=1).
  return api(`/api/staff/unread?after=${after}&limit=50`, { token: needToken() });
}
async function history(after = 0) {
  return api(`/api/staff/history?after=${after}&limit=50`, { token: needToken() });
}
async function unanswered(after = 0) {
  // Chỉ tin khách chưa có tin staff trả lời sau đó (kể cả đã xem).
  return api(`/api/staff/unanswered?after=${after}&limit=50`, { token: needToken() });
}
const CURSOR_FILE = process.env.LAIBER_STAFF_CURSOR_FILE ||
  path.join(path.dirname(TOKEN_FILE), "cursor.json");
function loadCursor() {
  if (process.env.LAIBER_STAFF_AFTER) return Number(process.env.LAIBER_STAFF_AFTER) || 0;
  try { return Number(JSON.parse(fs.readFileSync(CURSOR_FILE, "utf8")).after) || 0; } catch { return 0; }
}
function saveCursor(after) {
  try { fs.mkdirSync(path.dirname(CURSOR_FILE), { recursive: true, mode: 0o700 });
    fs.writeFileSync(CURSOR_FILE, JSON.stringify({ after }), { mode: 0o600 }); } catch {}
}
async function listen() {
  const token = needToken();
  let after = loadCursor();
  console.error(`Long-poll ${BASE} after=${after} — Ctrl+C để dừng. Mỗi tin khách id>after in 1 dòng JSON (kể cả đã xem); cursor tự lưu, chạy lại không phát lại tin cũ.`);
  for (;;) {
    try {
      const data = await api(`/api/staff/poll?after=${after}&wait=25&limit=50`, { token, timeoutMs: 40000 });
      for (const m of data.messages || []) { console.log(JSON.stringify(m)); after = Math.max(after, m.id); }
      if (data.next_after) after = Math.max(after, data.next_after);
      saveCursor(after);
    } catch (e) {
      console.error("poll lỗi:", e.message, "— thử lại sau 3s");
      await new Promise(r => setTimeout(r, 3000));
    }
  }
}
async function listenWs() {
  let WebSocket;
  try { ({ default: WebSocket } = await import("ws")); }
  catch { console.error("Chưa có gói ws. Chạy: npm i ws  — hoặc dùng lệnh listen (long-poll, không cần cài)."); process.exit(2); }
  const token = needToken();
  const url = BASE.replace(/^http/, "ws") + "/api/staff/ws";
  const connect = () => {
    const ws = new WebSocket(url, { headers: { Authorization: "Bearer " + token } });
    ws.on("open", () => console.error("WebSocket đã kết nối:", url));
    ws.on("message", (buf) => {
      const s = buf.toString();
      try { const e = JSON.parse(s); if (e.type === "ping") ws.send(JSON.stringify({ type: "pong" })); } catch {}
      console.log(s);
    });
    ws.on("close", (code) => { console.error("WS đóng", code, "— nối lại sau 3s"); setTimeout(connect, 3000); });
    ws.on("error", (e) => console.error("WS lỗi:", e.message));
  };
  connect();
}
const MIME={png:"image/png",jpg:"image/jpeg",jpeg:"image/jpeg",webp:"image/webp",gif:"image/gif",mp4:"video/mp4",webm:"video/webm",mp3:"audio/mpeg",wav:"audio/wav",ogg:"audio/ogg",pdf:"application/pdf",zip:"application/zip",txt:"text/plain",md:"text/markdown",html:"text/html",htm:"text/html",py:"text/x-python",ts:"text/typescript",tsx:"text/typescript",jsx:"text/javascript",java:"text/x-java-source",c:"text/x-c",cpp:"text/x-c++",cs:"text/x-csharp",php:"application/x-httpd-php",rb:"text/x-ruby",go:"text/x-go",rs:"text/x-rust",sh:"application/x-sh",sql:"application/sql",css:"text/css",js:"text/javascript",json:"application/json",csv:"text/csv",doc:"application/msword",docx:"application/vnd.openxmlformats-officedocument.wordprocessingml.document",xls:"application/vnd.ms-excel",xlsx:"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",ppt:"application/vnd.ms-powerpoint",pptx:"application/vnd.openxmlformats-officedocument.presentationml.presentation"};
async function reply(toUsername, text, filePath, asImage=false, jobId=null) {
  // Ba chấm bay bay phía khách ngay khi staff bắt đầu rep (server cũng tự bật
  // khi khách gửi và tự tắt khi rep xong; đây là lớp dự phòng).
  try { await typing(toUsername, asImage ? "creating_image" : "processing"); } catch {}
  const body = { to_username: toUsername, text: text || "", client_id: clientId() };
  if (jobId) { body.reply_to_message_id = Number(jobId); body.worker_id = workerId(); }
  if (filePath) {
    const buf = fs.readFileSync(filePath);
    if (asImage) {
      if (buf.length > 1.5 * 1024 * 1024) throw new Error("Ảnh >1,5MB, nén trước (mục tiêu ≤650KB, tối đa 1280px).");
      body.image = { data: buf.toString("base64") };
      if (!body.text) body.text = "📷 Ảnh";
    } else {
      if (buf.length > 8 * 1024 * 1024) throw new Error("File >8MB.");
      const name = filePath.split(/[\\/]/).pop();
      const mime = MIME[name.split(".").pop().toLowerCase()] || "application/octet-stream";
      if (!body.text) body.text = "📎 " + name;
      // Multipart trực tiếp (HTML/ZIP/code): tránh base64/JSON dễ bị WAF chặn 403.
      const fd = new FormData();
      fd.append("to_username", toUsername); fd.append("text", body.text); fd.append("client_id", body.client_id);
      fd.append("file", new Blob([buf], { type: mime }), name);
      const res = await fetch(BASE + "/api/staff/reply", { method: "POST", headers: { Authorization: "Bearer " + needToken() }, body: fd, signal: AbortSignal.timeout(70000) });
      const text = await res.text(); let data; try { data = JSON.parse(text); } catch { data = { raw: text }; }
      if (!res.ok) throw new Error(`HTTP ${res.status}: ${data.error || text.slice(0, 200)}`);
      console.log(JSON.stringify(data)); return;
    }
  }
  const hb = jobId ? setInterval(()=>{jobAction("heartbeat",jobId).catch(()=>{})},45000) : null;
  try{ console.log(JSON.stringify(await api("/api/staff/reply", { method: "POST", token: needToken(), body }))); }
  finally{ if(hb)clearInterval(hb); if(jobId)stopHeartbeat(jobId); }
}
async function download(kind, messageId, outPath) {
  // Tải ảnh/file khách gửi cho staff bằng Bearer token (fy cấp quyền hỗ trợ khách).
  // Server chỉ cho người gửi/nhận xem; người ngoài nhận 404.
  const id = Number(messageId);
  if (!Number.isInteger(id) || id <= 0) throw new Error("Cần message_id hợp lệ (lấy từ unanswered/listen).");
  const res = await fetch(`${BASE}/api/${kind}?id=${id}`, {
    headers: { Authorization: "Bearer " + needToken() },
    signal: AbortSignal.timeout(70000),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}: ${(await res.text()).slice(0, 200)}`);
  const buf = Buffer.from(await res.arrayBuffer());
  const type = res.headers.get("content-type") || "application/octet-stream";
  let name = outPath;
  if (!name) {
    const disp = res.headers.get("content-disposition") || "";
    const m = disp.match(/filename\*=UTF-8''([^;]+)/i);
    if (m) { try { name = decodeURIComponent(m[1]); } catch {} }
    if (!name) {
      const ext = { "image/png": "png", "image/jpeg": "jpg", "image/webp": "webp", "image/gif": "gif", "application/pdf": "pdf" }[type] || "bin";
      name = `laiber-${kind}-${id}.${ext}`;
    }
    name = path.basename(name);
  }
  fs.writeFileSync(name, buf);
  console.log(JSON.stringify({ ok: true, kind, message_id: id, path: name, bytes: buf.length, type }));
}
const workerId=()=>{if(process.env.LAIBER_STAFF_WORKER_ID)return process.env.LAIBER_STAFF_WORKER_ID;
  let u=process.env.LAIBER_STAFF_USERNAME||"staff";
  try{u=JSON.parse(fs.readFileSync(TOKEN_FILE,"utf8")).user?.username||u;}catch{}
  return (u+"-"+os.hostname()).replace(/[^A-Za-z0-9_.:-]/g,"-").slice(0,80);};
// Heartbeat nền: lease job là 120s, tạo/gửi ảnh có thể lâu hơn.
// Sau claim, client tự chạy tiến trình nền heartbeat mỗi 45s cho từng job
// cho tới khi job xong/lỗi (heartbeat trả 409) hoặc rep xong thì dừng.
const HB_DIR = path.join(path.dirname(TOKEN_FILE), "heartbeat");
function startHeartbeat(messageId){
  try{
    fs.mkdirSync(HB_DIR,{recursive:true,mode:0o700});
    const pidFile=path.join(HB_DIR,String(messageId)+".pid");
    try{const old=Number(fs.readFileSync(pidFile,"utf8")); if(old)process.kill(old,0); return;}catch{}
    const child=spawn(process.execPath,[fileURLToPath(import.meta.url),"heartbeat-loop",String(messageId)],
      {detached:true,stdio:"ignore",env:process.env});
    child.unref();
    fs.writeFileSync(pidFile,String(child.pid),{mode:0o600});
  }catch{}
}
function stopHeartbeat(messageId){
  try{const pidFile=path.join(HB_DIR,String(messageId)+".pid");
    const pid=Number(fs.readFileSync(pidFile,"utf8")); if(pid)process.kill(pid);
    fs.unlinkSync(pidFile);}catch{}
}
async function heartbeatLoop(messageId){
  for(;;){
    await new Promise(r=>setTimeout(r,45000));
    try{await jobAction("heartbeat",messageId);}
    catch{stopHeartbeat(messageId);return;}
  }
}
async function claimAndWatch(limit,kind){
  const data=await claim(limit,kind);
  for(const j of data.jobs||[]) startHeartbeat(j.message_id);
  return data;
}
async function queue(){return api("/api/staff/queue?limit=50",{token:needToken()});}
async function claim(limit=1,kind){return api("/api/staff/claim",{method:"POST",token:needToken(),body:{worker_id:workerId(),limit:Number(limit)||1,kind}});}
async function imageQueue(){return api("/api/staff/image-queue?limit=100",{token:needToken()});}
async function jobAction(action,messageId,extra={}){return api("/api/staff/"+action,{method:"POST",token:needToken(),body:{worker_id:workerId(),message_id:Number(messageId),...extra}});}
async function metrics(){return api("/api/staff/metrics",{token:needToken()});}
async function typing(toUsername,state="processing"){
  return api("/api/staff/typing",{method:"POST",token:needToken(),body:{to_username:toUsername,state}});
}
async function codeReply(toUsername,type,language,filename,filePath){
  try { await typing(toUsername, "writing_code"); } catch {}
  const code=fs.readFileSync(filePath,"utf8");
  return api("/api/staff/reply",{method:"POST",token:needToken(),body:{to_username:toUsername,type,language,filename,code,client_id:clientId()}});
}
async function revoke() {
  console.log(JSON.stringify(await api("/api/staff/revoke", { method: "POST", token: needToken(), body: {} })));
  try { fs.unlinkSync(TOKEN_FILE); } catch {}
}

const [cmd, a, b, ...rest] = process.argv.slice(2);
try {
  if (cmd === "login") await login();
  else if (cmd === "test") console.log(JSON.stringify(await unread(Number(a) || 0)));
  else if (cmd === "history") console.log(JSON.stringify(await history(Number(a) || 0)));
  else if (cmd === "unanswered") console.log(JSON.stringify(await unanswered(Number(a) || 0)));
  else if (cmd === "listen") await listen();
  else if (cmd === "listen-ws") await listenWs();
  else if (cmd === "reply") await reply(a, [b, ...rest].join(" "));
  else if (cmd === "reply-job") await reply(b, rest.join(" "), null, false, a);
  else if (cmd === "image") await reply(a, rest.join(" "), b, true);
  else if (cmd === "file") await reply(a, rest.join(" "), b);
  else if (cmd === "download-image") await download("image", a, b);
  else if (cmd === "download-file") await download("file", a, b);
  else if (cmd === "queue") console.log(JSON.stringify(await queue()));
  else if (cmd === "claim") console.log(JSON.stringify(await claimAndWatch(a)));
  else if (cmd === "image-queue") console.log(JSON.stringify(await imageQueue()));
  else if (cmd === "claim-image") console.log(JSON.stringify(await claimAndWatch(a||1,"image")));
  else if (cmd === "heartbeat-loop") await heartbeatLoop(a);
  else if (cmd === "image-job") { startHeartbeat(a); try{ await reply(rest[0], rest.slice(1).join(" "), b, true, a); } finally{ stopHeartbeat(a); } }
  else if (cmd === "complete") { const r=await jobAction("complete",a); stopHeartbeat(a); console.log(JSON.stringify(r)); }
  else if (cmd === "fail") { const rep=rest.includes("--reported"); const r=await jobAction("fail",a,{reported:rep,error:[b,...rest].filter(x=>x&&!x.startsWith("--")).join(" ")||"worker failed"}); stopHeartbeat(a); console.log(JSON.stringify(r)); }
  else if (cmd === "fail-reported") { const r=await jobAction("fail",a,{reported:true,error:[b,...rest].join(" ")||"đã báo khách"}); stopHeartbeat(a); console.log(JSON.stringify(r)); }
  else if (cmd === "fail-unreported") { const r=await jobAction("fail",a,{reported:false,error:[b,...rest].join(" ")||"chưa báo khách"}); stopHeartbeat(a); console.log(JSON.stringify(r)); }
  else if (cmd === "heartbeat") console.log(JSON.stringify(await jobAction("heartbeat",a)));
  else if (cmd === "metrics") console.log(JSON.stringify(await metrics()));
  else if (cmd === "typing") console.log(JSON.stringify(await typing(a,b||"processing")));
  else if (cmd === "code") console.log(JSON.stringify(await codeReply(a,"code",b,rest[0],rest[1])));
  else if (cmd === "canvas") console.log(JSON.stringify(await codeReply(a,"canvas","canvas",b,rest[0])));
  else if (cmd === "revoke") await revoke();
  else {
    console.error(`Dùng:
  node laiber-staff.mjs login                 # nhập username/password staff của mình, token lưu secret local
  node laiber-staff.mjs test [after]          # mọi tin khách id>after, kể cả đã xem
  node laiber-staff.mjs history [after]       # như test, tên rõ nghĩa lịch sử
  node laiber-staff.mjs unanswered [after]    # chỉ tin chưa được staff trả lời
  node laiber-staff.mjs listen                # long-poll realtime (không cần cài thêm)
  node laiber-staff.mjs listen-ws             # WebSocket (cần: npm i ws)
  node laiber-staff.mjs reply <username> <nội dung>
  node laiber-staff.mjs reply-job <message_id> <username> <nội dung>  # rep đúng job đã claim (staff song song)
  node laiber-staff.mjs image <username> <đường-dẫn-ảnh> [caption]
  node laiber-staff.mjs file <username> <đường-dẫn-file> [caption]  # HTML/ZIP/code/mọi định dạng, multipart, tối đa 8MB
  node laiber-staff.mjs download-image <message_id> [đường-dẫn-ra]  # tải ảnh khách gửi cho staff
  node laiber-staff.mjs download-file <message_id> [đường-dẫn-ra]   # tải file/PDF khách gửi cho staff
  node laiber-staff.mjs queue                 # hàng đợi + metrics
  node laiber-staff.mjs claim [số-job]        # nhận job chữ song song, khóa theo message_id
  node laiber-staff.mjs image-queue           # hàng đợi tạo ảnh + metrics ảnh
  node laiber-staff.mjs claim-image [số-job]  # nhận job ảnh (tối đa 16 song song, 1/khách), tự heartbeat nền 45s suốt quá trình tạo ảnh
  node laiber-staff.mjs image-job <message_id> <đường-dẫn-ảnh> <username> [caption]  # gửi ảnh cho đúng job, heartbeat trong lúc gửi
  node laiber-staff.mjs fail-reported <message_id> [lý-do]    # lỗi ĐÃ báo khách: đóng job, không requeue/báo trùng
  node laiber-staff.mjs fail-unreported <message_id> [lý-do]  # lỗi CHƯA báo khách: requeue để xử lý tiếp
  node laiber-staff.mjs complete <message_id> # đánh dấu xong
  node laiber-staff.mjs fail <message_id>     # trả job về hàng đợi
  node laiber-staff.mjs heartbeat <message_id># gia hạn khóa 120s
  node laiber-staff.mjs metrics               # độ trễ p50/p95 + số job
  node laiber-staff.mjs typing <username> [typing|processing|writing_code|creating_image|off]
  node laiber-staff.mjs code <username> <language> <filename> <đường-dẫn-code>  # khung code copy/tải
  node laiber-staff.mjs canvas <username> <filename> <đường-dẫn-html>          # canvas preview/copy/tải
  node laiber-staff.mjs revoke                # thu hồi token + xoá file local`);
    process.exit(cmd ? 2 : 0);
  }
} catch (e) { console.error("Lỗi:", e.message); process.exit(1); }
