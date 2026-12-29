// Laiber Chat — Cloudflare Worker + D1
// Accounts (PBKDF2-SHA256), sessions (hashed token, HttpOnly cookie),
// user list, 1-1 messages with polling, online presence via last_seen.

const enc = new TextEncoder();
const dec = new TextDecoder();

function b64(bytes){let s="";for(const b of new Uint8Array(bytes))s+=String.fromCharCode(b);return btoa(s);}
function unb64(str){const s=atob(str);const a=new Uint8Array(s.length);for(let i=0;i<s.length;i++)a[i]=s.charCodeAt(i);return a;}
function hex(bytes){return [...new Uint8Array(bytes)].map(b=>b.toString(16).padStart(2,"0")).join("");}
async function sha256(str){return hex(await crypto.subtle.digest("SHA-256",enc.encode(str)));}
async function hashPassword(password,saltB64){
  const salt=saltB64?unb64(saltB64):crypto.getRandomValues(new Uint8Array(16));
  const key=await crypto.subtle.importKey("raw",enc.encode(password),"PBKDF2",false,["deriveBits"]);
  const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt,iterations:100000,hash:"SHA-256"},key,256);
  return {salt:b64(salt),hash:b64(bits)};
}
function timingSafeEqual(a,b){
  const x=enc.encode(a),y=enc.encode(b);let diff=x.length^y.length;
  for(let i=0;i<Math.max(x.length,y.length);i++)diff|=(x[i]||0)^(y[i]||0);
  return diff===0;
}
function json(data,status=200,extra={}){
  return new Response(JSON.stringify(data),{status,headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store",...extra}});
}
function cookieToken(request){
  const c=request.headers.get("Cookie")||"";
  const m=c.match(/(?:^|;\s*)lc_session=([A-Za-z0-9_-]+)/);
  return m?m[1]:null;
}
async function currentUser(request,env){
  const token=cookieToken(request); if(!token)return null;
  const th=await sha256(token);
  const row=await env.DB.prepare(
    "SELECT u.id,u.username,u.display_name FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?"
  ).bind(th,Date.now()).first();
  return row||null;
}

function bearerToken(request){
  const h=request.headers.get("Authorization")||"";
  const m=h.match(/^Bearer\s+([A-Za-z0-9._~-]{16,200})$/i);
  return m?m[1]:null;
}
async function staffUser(request,env){
  const bt=bearerToken(request);
  if(bt&&env.STAFF_API_TOKEN&&timingSafeEqual(bt,String(env.STAFF_API_TOKEN))){
    const uname=String(env.STAFF_USERNAME||"staff1").toLowerCase();
    return await env.DB.prepare("SELECT id,username,display_name FROM users WHERE username=?").bind(uname).first()||null;
  }
  if(bt){
    const row=await env.DB.prepare("SELECT u.id,u.username,u.display_name FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?").bind(await sha256(bt),Date.now()).first();
    if(row&&isStaffUsername(row.username,env))return row;
    if(row)return null;
  }
  const cu=await currentUser(request,env);
  return cu&&isStaffUsername(cu.username,env)?cu:null;
}
const staffBuckets=new Map();
async function staffRate(env,userId,limit,bucket="api"){
  // In-memory sliding window per isolate: no D1 write per API request.
  // Approximate across isolates, but enough as anti-spam; message sending
  // still has a hard D1-backed cap. This keeps free-tier D1 writes tiny.
  const now=Date.now(),key=String(userId)+":"+bucket;
  let arr=staffBuckets.get(key)||[];
  arr=arr.filter(t=>now-t<60000);arr.push(now);staffBuckets.set(key,arr);
  if(staffBuckets.size>5000){for(const [k,v] of staffBuckets){if(!v.length||now-v[v.length-1]>60000)staffBuckets.delete(k);}}
  return arr.length<=limit;
}
const touchCache=new Map();
async function touch(env,userId,force){
  const now=Date.now();
  if(!force&&now-(touchCache.get(userId)||0)<60000)return;
  touchCache.set(userId,now);
  await env.DB.prepare("UPDATE users SET last_seen=? WHERE id=? AND last_seen<?").bind(now,userId,now-45000).run();
}
let indexesReady=false;
async function ensureIndexes(env){if(indexesReady)return;indexesReady=true;
  try{await env.DB.batch([
    env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_msg_receiver_unread ON messages(receiver_id,read_at,id)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_msg_receiver_id ON messages(receiver_id,id)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_msg_pair ON messages(sender_id,receiver_id,id)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_msg_sender_time ON messages(sender_id,created_at)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id,expires_at)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_msg_sender_client ON messages(sender_id,client_id)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_users_lastseen ON users(last_seen)")
  ]);}catch(e){indexesReady=false;}
}
async function notifyUser(env,userId,payload){
  if(!env.REALTIME||!userId)return;
  try{
    const stub=env.REALTIME.get(env.REALTIME.idFromName("user:"+userId));
    await stub.fetch("https://realtime/notify",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});
  }catch(e){}
}
async function notifyTyping(env,fromId,toId,state){try{await notifyUser(env,toId,{type:'typing',from_id:fromId,state:state||'processing',at:Date.now()});}catch(e){}}
async function notifyMessage(env,msg){
  // Kèm URL media để staff realtime (WS) tải ngay bằng Bearer token của mình;
  // /api/image + /api/file vẫn kiểm người gửi/nhận nên URL không tự mở quyền.
  const enriched={...msg,image_url:msg.has_image?"/api/image?id="+msg.id:null,file_url:msg.has_file?"/api/file?id="+msg.id:null};
  const payload={type:"message",message:enriched};
  await Promise.all([notifyUser(env,msg.receiver_id,payload),notifyUser(env,msg.sender_id,payload)]);
}

// ---- Support queue: durable in D1, fair per customer, atomic claim by message_id.
// A job is created for customer -> staff/@laiber messages. External staff workers
// claim in parallel; the PRIMARY KEY + conditional UPDATE make double-processing
// impossible even when many workers race for the same message_id. Leases let a
// crashed worker's job be reclaimed instead of being stuck forever.
const QUEUE_LIMITS={perCustomerPending:20,globalPending:2000,leaseMs:120000,claimBatch:50,botConcurrency:8,imageParallel:16,imagePerCustomerRunning:1,imagePerCustomerWaiting:2,imageGlobalWaiting:500,workerMaxHeld:3,maxHoldMs:900000};
function imageParallelLimit(env){const n=parseInt(env.IMAGE_PARALLEL||'',10);return Number.isFinite(n)&&n>0?Math.min(64,n):QUEUE_LIMITS.imageParallel;}
function isImageRequest(text){const t=String(text||'').toLowerCase();return /(tạo|vẽ|sinh|generate|draw|make|create)\s+(cho\s+)?(mình\s+|tôi\s+|em\s+)?(một\s+|1\s+)?(bức\s+)?(ảnh|hình|tranh|image|picture|photo)/.test(t)||/(ảnh|hình)\s+(về|của|theo|phong cách)/.test(t)&&/(tạo|vẽ|sinh|generate|draw)/.test(t);}
async function imageAdmission(env,customerId){await ensureQueue(env);const r=await env.DB.prepare(`SELECT SUM(CASE WHEN customer_id=? AND status='processing' THEN 1 ELSE 0 END) AS running,SUM(CASE WHEN customer_id=? AND status='queued' THEN 1 ELSE 0 END) AS waiting,SUM(CASE WHEN status='queued' THEN 1 ELSE 0 END) AS global_waiting FROM support_jobs WHERE kind='image'`).bind(customerId,customerId).first();const running=r?.running||0,waiting=r?.waiting||0,gw=r?.global_waiting||0;if(running+waiting>=QUEUE_LIMITS.imagePerCustomerRunning+QUEUE_LIMITS.imagePerCustomerWaiting)return{ok:false,error:'Bạn đang có 3 ảnh trong hàng, chờ một ảnh xong rồi tạo tiếp nhé',retry_after_seconds:60,running,waiting};if(gw>=QUEUE_LIMITS.imageGlobalWaiting)return{ok:false,error:'Hàng đợi tạo ảnh đang quá tải, tạm dừng nhận job ảnh mới. Bạn vẫn chat và xem ảnh cũ bình thường nhé',retry_after_seconds:120,running,waiting,global_waiting:gw};return{ok:true,running,waiting,global_waiting:gw};}
async function imageJobInfo(env,messageId){await ensureQueue(env);const j=await env.DB.prepare('SELECT j.*,m.text AS prompt FROM support_jobs j JOIN messages m ON m.id=j.message_id WHERE j.message_id=?').bind(messageId).first();if(!j)return null;let ahead=0;if(j.status==='queued'){const r=await env.DB.prepare(`SELECT COUNT(*) AS c FROM support_jobs WHERE kind='image' AND staff_id=? AND status IN ('queued','processing') AND (created_at<? OR (created_at=? AND message_id<?))`).bind(j.staff_id,j.created_at,j.created_at,messageId).first();ahead=r?.c||0;}const eta=ahead?Math.ceil((ahead+1)/imageParallelLimit(env))*60:null;return{message_id:j.message_id,staff_id:j.staff_id,customer_id:j.customer_id,kind:j.kind||'text',status:j.status,prompt:j.prompt,position:j.status==='queued'?ahead+1:0,ahead,eta_seconds_approx:eta,eta_label:eta?('khoảng '+Math.max(1,Math.round(eta/60))+' phút'):null,attempts:j.attempts,last_error:j.last_error,created_at:j.created_at,started_at:j.started_at,finished_at:j.finished_at};}
async function notifyImageJob(env,messageId){try{const info=await imageJobInfo(env,messageId);if(!info||info.kind!=='image')return;const j=await env.DB.prepare('SELECT customer_id,staff_id FROM support_jobs WHERE message_id=?').bind(messageId).first();if(j)await notifyUser(env,j.customer_id,{type:'image_job',job:info,at:Date.now()});}catch(e){}}
let queueReady=false,botActive=0,metricsCache={at:0,data:null};
async function ensureQueue(env){if(queueReady)return;await env.DB.batch([
 env.DB.prepare(`CREATE TABLE IF NOT EXISTS support_jobs(
  message_id INTEGER PRIMARY KEY,customer_id INTEGER NOT NULL,staff_id INTEGER NOT NULL,
  lane TEXT NOT NULL DEFAULT 'fast',priority INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'queued',attempts INTEGER NOT NULL DEFAULT 0,
  claimed_by TEXT,claimed_at INTEGER,lease_until INTEGER,
  created_at INTEGER NOT NULL,started_at INTEGER,finished_at INTEGER,last_error TEXT)`),
 env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_jobs_claim ON support_jobs(staff_id,status,priority DESC,created_at)"),
 env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_jobs_customer ON support_jobs(customer_id,status,created_at)"),
 env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_jobs_finished ON support_jobs(finished_at,status)")
]);for(const col of ["kind TEXT NOT NULL DEFAULT 'text'","prompt_hash TEXT"]){try{await env.DB.prepare('ALTER TABLE support_jobs ADD COLUMN '+col).run();}catch(e){}}try{await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_jobs_kind ON support_jobs(kind,status,created_at)").run();}catch(e){}queueReady=true;}
function classifyJob(text,hasImage,hasFile){
 const t=String(text||"").toLowerCase();
 const heavy=hasImage||hasFile||t.length>600||/```|canvas|phân tích|phan tich|nghiên cứu|nghien cuu|viết|viet|code|lập trình|lap trinh|tạo|tao|dựng|dung|video|ảnh|anh|pdf|file|bảng|bang|kế hoạch|ke hoach|giải thích|giai thich|tại sao|tai sao|so sánh|so sanh/.test(t);
 const urgent=/gấp|gap|khẩn|khan|urgent|ngay|lỗi|loi|không vào được|khong vao duoc/.test(t);
 return {lane:heavy?"heavy":"fast",priority:urgent?10:(heavy?0:5)};
}
async function queueAdmission(env,customerId){
 await ensureQueue(env);
 const row=await env.DB.prepare(`SELECT
   SUM(CASE WHEN customer_id=? AND status IN ('queued','processing') THEN 1 ELSE 0 END) AS mine,
   SUM(CASE WHEN status IN ('queued','processing') THEN 1 ELSE 0 END) AS total
   FROM support_jobs`).bind(customerId).first();
 if((row?.mine||0)>=QUEUE_LIMITS.perCustomerPending)return {ok:false,error:"Bạn đang có nhiều yêu cầu chờ xử lý, chờ một chút nhé",retry_after_seconds:30};
 if((row?.total||0)>=QUEUE_LIMITS.globalPending)return {ok:false,error:"Hàng đợi đang đầy, thử lại sau ít phút nhé",retry_after_seconds:60};
 return {ok:true,pending_customer:row?.mine||0,pending_total:row?.total||0};
}
async function staffWebhook(env,payload){
  // Webhook đánh thức staff ngay khi có job mới. Payload tối thiểu, KHÔNG nội dung khách.
  // Cấu hình secret Worker: STAFF_WEBHOOK_URL + STAFF_WEBHOOK_SECRET (HMAC-SHA256).
  try{
    const url=env.STAFF_WEBHOOK_URL; if(!url||!env.STAFF_WEBHOOK_SECRET)return; // bắt buộc secret
    const body=JSON.stringify(payload); const ts=Date.now();
    const headers={"Content-Type":"application/json","X-Laiber-Event":payload.event,"X-Laiber-Timestamp":String(ts)};
    const key=await crypto.subtle.importKey("raw",enc.encode(env.STAFF_WEBHOOK_SECRET),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
    const sig=await crypto.subtle.sign("HMAC",key,enc.encode(ts+"."+body));
    headers["X-Laiber-Signature"]="sha256="+[...new Uint8Array(sig)].map(b=>b.toString(16).padStart(2,"0")).join("");
    await fetch(url,{method:"POST",headers,body,signal:AbortSignal.timeout(5000)});
  }catch(e){}
}
async function enqueueJob(env,messageId,customerId,staffId,text,hasImage,hasFile,nowMs){
 await ensureQueue(env);const c=classifyJob(text,hasImage,hasFile);
 const kind=isImageRequest(text)&&!hasImage?'image':'text';
 const ph=kind==='image'?await sha256(String(text||'').toLowerCase().replace(/\s+/g,' ').trim()):null;
 await env.DB.prepare(`INSERT OR IGNORE INTO support_jobs(message_id,customer_id,staff_id,lane,priority,status,created_at,kind,prompt_hash)
  VALUES(?,?,?,?,?,'queued',?,?,?)`).bind(messageId,customerId,staffId,kind==='image'?'heavy':c.lane,c.priority,nowMs,kind,ph).run();
 await notifyTyping(env,staffId,customerId,kind==='image'?'creating_image':'processing');
 staffWebhook(env,{event:'job_new',job_id:messageId,kind,at:nowMs}).catch(()=>{});
 if(kind==='image'){const info=await imageJobInfo(env,messageId);notifyImageJob(env,messageId).catch(()=>{});return {...c,kind,queue_position:info?.position||1,ahead:info?.ahead||0,eta_seconds_approx:info?.eta_seconds_approx||null,eta_label:info?.eta_label||null,image_job:info};}
 const pos=await env.DB.prepare(`SELECT COUNT(*) AS c FROM support_jobs WHERE staff_id=? AND status='queued'
  AND (priority>? OR (priority=? AND message_id<=?))`).bind(staffId,c.priority,c.priority,messageId).first();
 return {...c,kind,queue_position:pos?.c||1};
}
async function claimJobs(env,staffId,workerId,limit,messageId,kindFilter){
 await ensureQueue(env);const now=Date.now(),lease=now+QUEUE_LIMITS.leaseMs;
 limit=Math.min(QUEUE_LIMITS.claimBatch,Math.max(1,parseInt(limit||"1",10)||1));
 // Giới hạn job một luồng được giữ: chỉ claim khi còn slot (bot nội bộ riêng).
 if(workerId!=="laiber-bot"){const held=await env.DB.prepare(`SELECT COUNT(*) AS c FROM support_jobs WHERE status='processing' AND claimed_by=? AND lease_until>? AND claimed_at>?`).bind(workerId,now,now-QUEUE_LIMITS.maxHoldMs).first();limit=Math.min(limit,Math.max(0,QUEUE_LIMITS.workerMaxHeld-(held?.c||0)));if(limit<=0)return[];}
 let candidates;
 if(messageId){
  candidates=[{message_id:messageId}];
 }else{
  // Fairness: oldest job of every customer first (rn=1), then their second, etc.
  const kf=kindFilter==='image'?'image':(kindFilter==='all'?'all':'text');
  const rows=await env.DB.prepare(`SELECT message_id,customer_id,kind FROM (
    SELECT j.message_id,j.customer_id,j.kind,j.priority,j.created_at,
      ROW_NUMBER() OVER (PARTITION BY j.customer_id ORDER BY j.priority DESC,j.created_at ASC,j.message_id ASC) AS rn
    FROM support_jobs j WHERE (j.status='queued' OR (j.status='processing' AND (j.lease_until<? OR j.claimed_at<?)))
      AND (?='all' OR COALESCE(j.kind,'text')=?)
   ) ORDER BY rn ASC,priority DESC,created_at ASC,message_id ASC LIMIT ?`).bind(now,now-QUEUE_LIMITS.maxHoldMs,kf,kf,Math.min(200,limit*10)).all();
  candidates=rows.results;
 }
 const claimed=[];
 for(const c of candidates){
  if(claimed.length>=limit)break;
  const par=imageParallelLimit(env);
  const r=await env.DB.prepare(`UPDATE support_jobs SET status='processing',claimed_by=?,claimed_at=?,lease_until=?,
    started_at=COALESCE(started_at,?),attempts=attempts+1,last_error=NULL
    WHERE message_id=? AND (status='queued' OR (status='processing' AND (lease_until<? OR claimed_at<?)))
    AND (COALESCE(kind,'text')<>'image' OR (
      (SELECT COUNT(*) FROM support_jobs WHERE kind='image' AND status='processing' AND lease_until>? AND message_id<>?)<?
      AND NOT EXISTS(SELECT 1 FROM support_jobs o WHERE o.kind='image' AND o.status='processing' AND o.lease_until>? AND o.customer_id=support_jobs.customer_id AND o.message_id<>support_jobs.message_id)
    ))`)
   .bind(workerId,now,lease,now,c.message_id,now,now-QUEUE_LIMITS.maxHoldMs,now,c.message_id,par,now).run();
  if(r.meta?.changes){
   const job=await env.DB.prepare(`SELECT j.*,m.text,m.sender_id,m.receiver_id,m.created_at AS message_created_at,
     u.username AS customer_username,u.display_name AS customer_display_name,
     CASE WHEN i.message_id IS NULL THEN 0 ELSE 1 END AS has_image,
     CASE WHEN f.message_id IS NULL THEN 0 ELSE 1 END AS has_file,f.name AS file_name,f.mime AS file_mime,f.size AS file_size
     FROM support_jobs j JOIN messages m ON m.id=j.message_id JOIN users u ON u.id=j.customer_id
     LEFT JOIN message_images i ON i.message_id=j.message_id LEFT JOIN message_files f ON f.message_id=j.message_id
     WHERE j.message_id=?`).bind(c.message_id).first();
   if(job){claimed.push({...job,image_url:job.has_image?"/api/image?id="+job.message_id:null,file_url:job.has_file?"/api/file?id="+job.message_id:null,wait_ms:Math.max(0,now-job.created_at)});if(job.kind==='image'){await notifyTyping(env,job.staff_id,job.customer_id,'creating_image');notifyImageJob(env,job.message_id).catch(()=>{});}}
  }
 }
 return claimed;
}
async function finishJob(env,staffId,messageId,workerId,error){
 await ensureQueue(env);const now=Date.now();
 if(error){
  // reported=true: khách đã được báo lỗi -> đóng job 'failed', KHÔNG requeue để tránh báo trùng.
  // reported=false: chưa báo khách -> requeue thử lại (tối đa 3 lần) để staff khác xử lý tiếp.
  const reported=error&&typeof error==='object'&&error.reported===true;
  const errText=String(error&&typeof error==='object'?(error.message||'worker failed'):error).slice(0,280);
  const r=await env.DB.prepare(`UPDATE support_jobs SET status=CASE WHEN ? OR attempts>=3 THEN 'failed' ELSE 'queued' END,
   claimed_by=NULL,lease_until=NULL,last_error=?,finished_at=CASE WHEN ? OR attempts>=3 THEN ? ELSE NULL END
   WHERE message_id=? AND status='processing' AND claimed_by=?`)
   .bind(reported?1:0,(reported?'REPORTED: ':'UNREPORTED: ')+errText,reported?1:0,now,messageId,workerId).run();
  if(r.meta?.changes)notifyImageJob(env,messageId).catch(()=>{});return !!r.meta?.changes;
 }
 const r=await env.DB.prepare(`UPDATE support_jobs SET status='done',finished_at=?,lease_until=NULL,last_error=NULL
  WHERE message_id=? AND status IN ('queued','processing')
  AND (claimed_by IS NULL OR claimed_by=?)`).bind(now,messageId,workerId).run();
 if(r.meta?.changes)notifyImageJob(env,messageId).catch(()=>{});
 return !!r.meta?.changes;
}
function percentile(sorted,q){if(!sorted.length)return null;return sorted[Math.min(sorted.length-1,Math.floor(q*sorted.length))];}
async function queueMetrics(env,staffId){
 await ensureQueue(env);const now=Date.now();
 if(metricsCache.data&&now-metricsCache.at<5000)return metricsCache.data;
 const counts=await env.DB.prepare(`SELECT status,COUNT(*) AS c,MIN(created_at) AS oldest FROM support_jobs
  GROUP BY status`).all();
 const by={};let oldestQueued=null;
 for(const r of counts.results){by[r.status]=r.c;if(r.status==="queued")oldestQueued=r.oldest;}
 const done=await env.DB.prepare(`SELECT created_at,started_at,finished_at,lane FROM support_jobs
  WHERE status='done' AND finished_at>? ORDER BY finished_at DESC LIMIT 500`).bind(now-3600000).all();
 const waits=[],procs=[];
 for(const r of done.results){if(r.started_at)waits.push(Math.max(0,r.started_at-r.created_at));if(r.started_at&&r.finished_at)procs.push(Math.max(0,r.finished_at-r.started_at));}
 waits.sort((a,b)=>a-b);procs.sort((a,b)=>a-b);
 const data={at:now,counts:by,queued:by.queued||0,processing:by.processing||0,done:by.done||0,failed:by.failed||0,
  oldest_queued_wait_ms:oldestQueued?Math.max(0,now-oldestQueued):0,
  last_hour:{completed:done.results.length,wait_p50_ms:percentile(waits,.5),wait_p95_ms:percentile(waits,.95),
   process_p50_ms:percentile(procs,.5),process_p95_ms:percentile(procs,.95)},
  limits:QUEUE_LIMITS};
 try{const ic=await env.DB.prepare(`SELECT status,COUNT(*) AS c,MIN(created_at) AS oldest FROM support_jobs WHERE kind='image' GROUP BY status`).all();const ib={};let io=null;for(const r of ic.results){ib[r.status]=r.c;if(r.status==='queued')io=r.oldest;}const idn=await env.DB.prepare(`SELECT created_at,started_at,finished_at FROM support_jobs WHERE kind='image' AND status='done' AND finished_at>? ORDER BY finished_at DESC LIMIT 500`).bind(now-3600000).all();const iw=[],ip=[];for(const r of idn.results){if(r.started_at)iw.push(Math.max(0,r.started_at-r.created_at));if(r.started_at&&r.finished_at)ip.push(Math.max(0,r.finished_at-r.started_at));}iw.sort((a,b)=>a-b);ip.sort((a,b)=>a-b);data.image={queued:ib.queued||0,processing:ib.processing||0,done:ib.done||0,failed:ib.failed||0,cancelled:ib.cancelled||0,oldest_queued_wait_ms:io?Math.max(0,now-io):0,parallel_limit:imageParallelLimit(env),per_customer:{running:QUEUE_LIMITS.imagePerCustomerRunning,waiting:QUEUE_LIMITS.imagePerCustomerWaiting},global_waiting_limit:QUEUE_LIMITS.imageGlobalWaiting,last_hour:{completed:idn.results.length,wait_p50_ms:percentile(iw,.5),wait_p95_ms:percentile(iw,.95),process_p50_ms:percentile(ip,.5),process_p95_ms:percentile(ip,.95)}};}catch(e){data.image={error:String(e&&e.message||e)};}
 try{const wk=await env.DB.prepare(`SELECT claimed_by,status,COUNT(*) AS c FROM support_jobs WHERE claimed_by IS NOT NULL AND (status='processing' OR finished_at>?) GROUP BY claimed_by,status`).bind(now-3600000).all();const workers={};for(const r of wk.results){workers[r.claimed_by]=workers[r.claimed_by]||{};workers[r.claimed_by][r.status]=r.c;}data.workers=workers;}catch(e){}
 metricsCache={at:now,staffId:'shared',data};return data;
}
async function drainBotQueue(env,botId){
 // Bounded in-isolate concurrency; D1 claim locks remain the source of truth,
 // so multiple isolates/workers can drain safely without duplicate replies.
 while(botActive<QUEUE_LIMITS.botConcurrency){
  const jobs=await claimJobs(env,botId,"laiber-bot",1);
  if(!jobs.length)return;
  const job=jobs[0];botActive++;
  (async()=>{
   try{
    await ensureAiTables(env);
    const tmap=await env.DB.prepare("SELECT thread_id FROM ai_thread_map WHERE message_id=?").bind(job.message_id).first();
    const threadId=tmap?tmap.thread_id:null;
    await notifyUser(env,job.customer_id,{type:"typing",from_id:botId,thread_id:threadId,at:Date.now()}).catch(()=>{});
    const hist=await loadBotHistory(env,botId,job.customer_id,job.message_id,12,threadId);
    let imgInfo=null;
    if(job.has_image&&env.GEMINI_API_KEY){
     imgInfo=await loadMessageImageBase64(env,job.message_id);
    }
    let reply;
    if(job.has_file&&!env.GEMINI_API_KEY){
     reply="Mình nhận được file **"+(job.file_name||"đính kèm")+"** 📎\n\nHiện mình đang ở chế độ cơ bản nên chưa đọc được nội dung file trực tiếp. Bạn dán nội dung hoặc mô tả yêu cầu để mình hỗ trợ nhé!";
    }else if(job.has_image&&job.text==="📷 Ảnh"&&!env.GEMINI_API_KEY){
     reply="Mình nhận được ảnh rồi 📷\n\nHiện mình đang ở chế độ cơ bản nên chưa xem trực tiếp được hình ảnh. Bạn mô tả thêm điều bạn muốn hỏi nhé!";
    }else{
     const promptText=job.has_file?(job.text+"\n[Người dùng đính kèm file: "+(job.file_name||"file")+"]"):job.text;
     reply=await laiberReply(env,promptText,job.customer_display_name,hist,imgInfo);
    }
    const clientId="job_"+job.message_id;
    const dup=await env.DB.prepare("SELECT id FROM messages WHERE sender_id=? AND client_id=?").bind(botId,clientId).first();
    let replyId=dup?.id;
    if(!replyId){
     const nowReply=Date.now();
     const r=await env.DB.prepare("INSERT INTO messages(sender_id,receiver_id,text,created_at,client_id) VALUES(?,?,?,?,?)")
      .bind(botId,job.customer_id,reply,nowReply,clientId).run();replyId=r.meta.last_row_id;
     if(threadId)await mapMessageThread(env,replyId,threadId,job.customer_id,null);
     await notifyMessage(env,{id:replyId,sender_id:botId,receiver_id:job.customer_id,text:reply,created_at:nowReply,client_id:clientId,thread_id:threadId,has_image:0});
    }
    await finishJob(env,botId,job.message_id,"laiber-bot");
   }catch(e){await finishJob(env,botId,job.message_id,"laiber-bot",e?.message||"bot error").catch(()=>{});}
   finally{botActive--;drainBotQueue(env,botId).catch(()=>{});}
  })();
 }
}

async function makeSession(env,userId,days=30){
  const raw=crypto.getRandomValues(new Uint8Array(32));
  const token=b64(raw).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
  const th=await sha256(token);
  const now=Date.now();
  await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,created_at,expires_at) VALUES(?,?,?,?)")
    .bind(th,userId,now,now+days*24*3600*1000).run();
  return token;
}
function sessionCookie(token){
  return "lc_session="+token+"; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age="+(30*24*3600);
}
function reservedName(username,display){
  const norm=(username+" "+display).toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g,"").replace(/đ/g,"d");
  return /(^|[^a-z])(admin|administrator|quan[ _-]?tri|moderator|mod|support|he[ _-]?thong|official|nhan[ _-]?vien|laiber)([^a-z]|$)/.test(norm);
}
async function attemptBlocked(env,key,limit,windowMs){
  const row=await env.DB.prepare("SELECT fails,window_start FROM login_attempts WHERE k=?").bind(key).first();
  return !!(row&&row.fails>=limit&&Date.now()-row.window_start<windowMs);
}
async function attemptHit(env,key,windowMs){
  const now=Date.now();
  const row=await env.DB.prepare("SELECT fails,window_start FROM login_attempts WHERE k=?").bind(key).first();
  if(!row||now-row.window_start>=windowMs){
    await env.DB.prepare("INSERT INTO login_attempts(k,fails,window_start) VALUES(?,1,?) ON CONFLICT(k) DO UPDATE SET fails=1,window_start=?").bind(key,now,now).run();
  }else{
    await env.DB.prepare("UPDATE login_attempts SET fails=fails+1 WHERE k=?").bind(key).run();
  }
}
function ipKey(request){
  const ip=request.headers.get("CF-Connecting-IP")||"unknown";
  return ip.includes(":")?ip.split(":").slice(0,3).join(":")+":/48":ip;
}
async function body(request){
  try{return await request.json();}catch{return {};}
}

const IMAGE_MAX_BYTES = 1500*1024;
function detectImageMime(bytes){
  if(bytes.length>=3&&bytes[0]===0xff&&bytes[1]===0xd8&&bytes[2]===0xff)return "image/jpeg";
  if(bytes.length>=8&&bytes[0]===0x89&&bytes[1]===0x50&&bytes[2]===0x4e&&bytes[3]===0x47)return "image/png";
  if(bytes.length>=6&&/^GIF8[79]a$/.test(String.fromCharCode(...bytes.slice(0,6))))return "image/gif";
  if(bytes.length>=12&&String.fromCharCode(...bytes.slice(0,4))==="RIFF"&&String.fromCharCode(...bytes.slice(8,12))==="WEBP")return "image/webp";
  return null;}
const FILE_MAX_BYTES = 8*1024*1024;
const TEXT_MAX = 20000;
let fileTableReady=false;
async function ensureFileTables(env){if(fileTableReady)return;
 await env.DB.batch([
  env.DB.prepare("CREATE TABLE IF NOT EXISTS message_files(message_id INTEGER PRIMARY KEY,name TEXT NOT NULL,mime TEXT NOT NULL,size INTEGER NOT NULL,created_at INTEGER NOT NULL)"),
  env.DB.prepare("CREATE TABLE IF NOT EXISTS message_file_chunks(message_id INTEGER NOT NULL,idx INTEGER NOT NULL,data BLOB NOT NULL,PRIMARY KEY(message_id,idx))")
 ]);fileTableReady=true;}
function cleanFileName(n){return String(n||"file").split(/[\\/]/).pop().replace(/[\u0000-\u001f<>:"|?*]/g,"_").slice(0,180)||"file";}
function cleanMime(m){m=String(m||"application/octet-stream").toLowerCase().split(";")[0].trim();return /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/.test(m)?m:"application/octet-stream";}
async function parseAttachment(att){
 if(!att||!att.data)return null;
 const raw=String(att.data).replace(/^data:[^;]+;base64,/i,"").replace(/\s/g,"");
 if(!/^[A-Za-z0-9+/=]+$/.test(raw)||raw.length>Math.ceil(FILE_MAX_BYTES*4/3)+8)throw Object.assign(new Error("File quá lớn (tối đa 8 MB)"),{status:413});
 let bytes;try{bytes=unb64(raw);}catch{throw Object.assign(new Error("File không hợp lệ"),{status:400});}
 if(!bytes.length||bytes.length>FILE_MAX_BYTES)throw Object.assign(new Error("File quá lớn (tối đa 8 MB)"),{status:413});
 return {name:cleanFileName(att.name),mime:cleanMime(att.mime),bytes};
}
async function storeFile(env,messageId,file,nowMs){
 await ensureFileTables(env);
 const stmts=[env.DB.prepare("INSERT OR IGNORE INTO message_files(message_id,name,mime,size,created_at) VALUES(?,?,?,?,?)").bind(messageId,file.name,file.mime,file.bytes.length,nowMs)];
 const CH=256*1024;
 for(let i=0,idx=0;i<file.bytes.length;i+=CH,idx++)stmts.push(env.DB.prepare("INSERT OR IGNORE INTO message_file_chunks(message_id,idx,data) VALUES(?,?,?)").bind(messageId,idx,file.bytes.slice(i,i+CH)));
 await env.DB.batch(stmts);
}
let imageTableReady=false;
async function ensureImageTable(env){if(imageTableReady)return;
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS message_images(message_id INTEGER PRIMARY KEY,mime TEXT NOT NULL,data BLOB NOT NULL,width INTEGER,height INTEGER,size INTEGER NOT NULL,created_at INTEGER NOT NULL)").run();
  imageTableReady=true;}
const HTML = `<!doctype html>
<html lang="vi" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no,viewport-fit=cover">
<title>Laiber Chat</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Be+Vietnam+Pro:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
  --accent:#3390ec;
  --accent-hover:#267fd8;
  --accent-soft:#e8f3fd;
  --accent-rgb:51,144,236;
  --bg-app:#ffffff;
  --bg-side:#ffffff;
  --bg-hover:#f4f6f8;
  --bg-active:#e8f3fd;
  --bg-input:#f1f3f5;
  --bg-composer:#ffffff;
  --bg-wall:#d6e5f3;
  --wall-grad:linear-gradient(145deg,#cde0f2 0%,#e2eef7 48%,#d2e3f2 100%);
  --wall-pattern:rgba(255,255,255,0.28);
  --bubble-in:#ffffff;
  --bubble-in-ink:#161e29;
  --bubble-out:#e2f0ff;
  --bubble-out-ink:#101c2c;
  --bubble-out-meta:#4f7ca8;
  --bubble-in-meta:#708499;
  --bubble-shadow:0 1px 2px rgba(16,28,44,0.08),0 0 0 1px rgba(16,28,44,0.03);
  --bubble-out-shadow:0 1px 2px rgba(34,102,175,0.10),0 0 0 1px rgba(51,144,236,0.12);
  --ink:#161e29;
  --ink-2:#546578;
  --ink-3:#8696a7;
  --border:#e4e9ef;
  --danger:#e53935;
  --danger-soft:#fdecea;
  --online:#2bb673;
  --date-bg:rgba(22,34,48,0.28);
  --date-ink:#ffffff;
  --code-bg:#0f172a;
  --code-head:#1e293b;
  --code-ink:#e2e8f0;
  --inline-code-bg:rgba(15,23,42,0.08);
  --quote-bg:rgba(51,144,236,0.09);
  --popover-bg:#ffffff;
  --popover-shadow:0 12px 36px rgba(15,23,42,0.16),0 2px 6px rgba(15,23,42,0.06);
  --radius-bub:16px;
  --font-ui:"Be Vietnam Pro",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  --font-mono:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
}
html[data-theme="dark"]{
  --accent:#6ab2f2;
  --accent-hover:#54a3ec;
  --accent-soft:#20364a;
  --accent-rgb:106,178,242;
  --bg-app:#0e1621;
  --bg-side:#17212b;
  --bg-hover:#202b36;
  --bg-active:#2b5278;
  --bg-input:#242f3d;
  --bg-composer:#17212b;
  --bg-wall:#0e1621;
  --wall-grad:linear-gradient(155deg,#0d1520 0%,#101c2a 55%,#0c141d 100%);
  --wall-pattern:rgba(106,178,242,0.045);
  --bubble-in:#182533;
  --bubble-in-ink:#f2f6fa;
  --bubble-out:#2b5278;
  --bubble-out-ink:#f4f8fc;
  --bubble-out-meta:#9ec5e8;
  --bubble-in-meta:#6c8297;
  --bubble-shadow:0 1px 2px rgba(0,0,0,0.28);
  --bubble-out-shadow:0 1px 2px rgba(0,0,0,0.28);
  --ink:#f2f6fa;
  --ink-2:#93a6b8;
  --ink-3:#6c8297;
  --border:#222e3a;
  --danger:#ff6b6b;
  --danger-soft:rgba(255,107,107,0.14);
  --online:#34d399;
  --date-bg:rgba(255,255,255,0.10);
  --date-ink:#e6eff7;
  --code-bg:#0a1017;
  --code-head:#131e2b;
  --code-ink:#e2e8f0;
  --inline-code-bg:rgba(255,255,255,0.10);
  --quote-bg:rgba(106,178,242,0.13);
  --popover-bg:#1c2937;
  --popover-shadow:0 16px 40px rgba(0,0,0,0.48),0 0 0 1px rgba(255,255,255,0.06);
}
html,body{height:var(--vvh,100dvh);overflow:hidden;background:var(--bg-app);color:var(--ink);font-family:var(--font-ui);-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}
button,input,textarea{font:inherit;color:inherit}
button{cursor:pointer;border:0;background:transparent;-webkit-tap-highlight-color:transparent}
button:focus-visible,input:focus-visible,textarea:focus-visible,a:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
svg{display:block;flex-shrink:0}
/* Scrollbar */
::-webkit-scrollbar{width:6px;height:6px}
::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{background:rgba(112,132,153,0.32);border-radius:99px}
::-webkit-scrollbar-thumb:hover{background:rgba(112,132,153,0.52)}

/* Auth screen */
#auth{height:100%;display:flex;align-items:center;justify-content:center;padding:20px;background:var(--wall-grad);position:relative;overflow:auto}
#auth::before{content:"";position:absolute;inset:0;background-image:radial-gradient(var(--wall-pattern) 1.5px,transparent 1.5px);background-size:28px 28px;pointer-events:none}
.card{position:relative;z-index:1;background:var(--bg-side);border:1px solid var(--border);border-radius:22px;padding:34px 28px 26px;width:min(400px,100%);box-shadow:0 20px 50px rgba(15,23,42,0.12);text-align:center}
.brandIcon{width:64px;height:64px;margin:0 auto 14px;border-radius:50%;background:linear-gradient(135deg,#47a3f3,#2374d1);display:flex;align-items:center;justify-content:center;color:#fff;box-shadow:0 8px 24px rgba(51,144,236,0.35)}
.card h1{font-size:24px;font-weight:700;letter-spacing:-0.02em;margin-bottom:4px}
.sub{color:var(--ink-2);font-size:14px;margin-bottom:20px}
.tabs{display:grid;grid-template-columns:1fr 1fr;gap:4px;background:var(--bg-input);border-radius:12px;padding:4px;margin-bottom:16px}
.tabs button{height:40px;border-radius:9px;font-weight:600;font-size:14px;color:var(--ink-2);transition:background .18s,color .18s,box-shadow .18s}
.tabs button.on{background:var(--bg-side);color:var(--accent);box-shadow:0 2px 6px rgba(15,23,42,0.08)}
.field{width:100%;height:46px;padding:0 14px;border:1.5px solid var(--border);border-radius:12px;background:var(--bg-side);margin-bottom:10px;outline:none;font-size:14.5px;transition:border-color .15s,box-shadow .15s}
.field:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(var(--accent-rgb),0.14)}
.big{width:100%;height:48px;border-radius:12px;background:var(--accent);color:#fff;font-weight:600;font-size:15px;display:flex;align-items:center;justify-content:center;transition:background .15s,transform .1s;margin-top:4px}
.big:hover{background:var(--accent-hover)}
.big:active{transform:scale(0.985)}
.big:disabled{opacity:0.6;cursor:wait}
.err{color:var(--danger);font-size:13px;font-weight:500;min-height:19px;margin:4px 0 6px}
.note{color:var(--ink-3);font-size:12px;line-height:1.5;margin-top:16px}
.repoRow{margin-top:14px;display:flex;justify-content:center}
.repoLink{display:inline-flex;align-items:center;gap:6px;color:var(--ink-2);font-size:12.5px;font-weight:500;text-decoration:none;padding:6px 12px;border-radius:99px;transition:background .15s,color .15s}
.repoLink:hover{background:var(--bg-hover);color:var(--accent)}

/* Main App Layout */
#app{display:none;height:100%;width:100%}
.layout{display:flex;height:100%;width:100%;overflow:hidden;background:var(--bg-app)}
.side{width:clamp(290px,28vw,380px);height:100%;background:var(--bg-side);border-right:1px solid var(--border);display:flex;flex-direction:column;flex-shrink:0;position:relative;z-index:10}
.sideTop{display:flex;align-items:center;gap:8px;padding:10px 12px;height:60px;flex-shrink:0}
.iconBtn{width:38px;height:38px;border-radius:50%;display:inline-flex;align-items:center;justify-content:center;color:var(--ink-2);transition:background .15s,color .15s;flex-shrink:0}
.iconBtn:hover{background:var(--bg-hover);color:var(--ink)}
.iconBtn.active{background:var(--accent-soft);color:var(--accent)}
.searchWrap{flex:1;position:relative;display:flex;align-items:center}
.searchWrap .sIcon{position:absolute;left:12px;color:var(--ink-3);pointer-events:none}
.searchWrap input{width:100%;height:38px;padding:0 32px 0 36px;border:1.5px solid transparent;border-radius:999px;background:var(--bg-input);font-size:14px;outline:none;transition:background .15s,border-color .15s}
.searchWrap input::placeholder{color:var(--ink-3)}
.searchWrap input:focus{background:var(--bg-side);border-color:var(--accent)}
.searchClear{position:absolute;right:6px;width:26px;height:26px;border-radius:50%;display:none;align-items:center;justify-content:center;color:var(--ink-3)}
.searchClear.show{display:inline-flex}
.searchClear:hover{background:var(--bg-hover);color:var(--ink)}

/* Menu popover */
.menuWrap{position:relative}
.popover{display:none;position:absolute;top:44px;left:0;min-width:220px;background:var(--popover-bg);border-radius:14px;padding:6px;box-shadow:var(--popover-shadow);z-index:60;animation:popIn .14s ease-out}
.popover.show{display:block}
.popover .popHead{display:flex;align-items:center;gap:10px;padding:8px 10px 10px;margin-bottom:4px;border-bottom:1px solid var(--border)}
.popover .popHead b{display:block;font-size:14px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.popover .popHead small{display:block;font-size:12px;color:var(--ink-3)}
.popItem{display:flex;align-items:center;gap:11px;width:100%;padding:9px 10px;border-radius:10px;font-size:13.5px;font-weight:500;color:var(--ink);text-decoration:none;text-align:left;transition:background .12s}
.popItem:hover{background:var(--bg-hover)}
.popItem.danger{color:var(--danger)}
.popItem.danger:hover{background:var(--danger-soft)}
.popItem svg{color:var(--ink-2)}
.popItem.danger svg{color:var(--danger)}
@keyframes popIn{from{opacity:0;transform:translateY(-4px) scale(0.97)}to{opacity:1;transform:none}}

/* User list */
.users{flex:1;overflow-y:auto;padding:4px 8px 12px}
.user{display:flex;align-items:center;gap:12px;width:100%;padding:9px 10px;border-radius:12px;text-align:left;transition:background .12s;margin-bottom:2px;position:relative}
.user:hover{background:var(--bg-hover)}
.user.on{background:var(--bg-active)}
html[data-theme="dark"] .user.on .userLast,html[data-theme="dark"] .user.on .userTime{color:rgba(255,255,255,0.78)}
html[data-theme="dark"] .user.on .userName{color:#fff}
.avatar{width:46px;height:46px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:17px;color:#fff;flex-shrink:0;position:relative;user-select:none;background:linear-gradient(135deg,#4ba3f5,#2374d1)}
.avatar.sm{width:38px;height:38px;font-size:15px}
.avatar.xs{width:30px;height:30px;font-size:12px}
.avatar.lg{width:76px;height:76px;font-size:28px}
.avatar img{width:100%;height:100%;object-fit:cover;border-radius:50%;display:block}
.avatar .dot{position:absolute;right:1px;bottom:1px;width:12px;height:12px;border-radius:50%;background:var(--online);border:2px solid var(--bg-side)}
.user.on .avatar .dot{border-color:var(--bg-active)}
.userBody{flex:1;min-width:0;display:flex;flex-direction:column;gap:3px}
.userRow{display:flex;align-items:center;gap:6px;min-width:0}
.userName{font-size:14.5px;font-weight:600;color:var(--ink);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;display:flex;align-items:center;gap:4px;flex:1;min-width:0}
.userName .nm{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.aiTick{color:var(--accent);flex-shrink:0}
html[data-theme="dark"] .user.on .aiTick{color:#fff}
.userTime{font-size:11.5px;color:var(--ink-3);white-space:nowrap;flex-shrink:0}
.userLast{font-size:13px;color:var(--ink-2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;flex:1;min-width:0}
.userMeta{display:flex;align-items:center;gap:5px;flex-shrink:0}
.pinIcon{color:var(--ink-3)}
.badge{background:var(--accent);color:#fff;font-size:11.5px;font-weight:700;min-width:20px;height:20px;padding:0 6px;border-radius:999px;display:inline-flex;align-items:center;justify-content:center;line-height:1}
html[data-theme="dark"] .user.on .badge{background:#fff;color:var(--accent)}
.empty{padding:28px 18px;text-align:center;color:var(--ink-2);font-size:13.5px;line-height:1.55}

/* Chat pane */
.main{flex:1;min-width:0;height:100%;display:flex;flex-direction:column;position:relative;background:var(--wall-grad)}
.main::before{content:"";position:absolute;inset:0;background-image:radial-gradient(var(--wall-pattern) 1.4px,transparent 1.4px);background-size:26px 26px;pointer-events:none;z-index:0}
.placeholder{position:relative;z-index:1;flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:24px;text-align:center;gap:12px}
.placeholderPill{background:var(--date-bg);color:var(--date-ink);padding:8px 18px;border-radius:999px;font-size:14px;font-weight:500;backdrop-filter:blur(8px)}
.placeholderSub{max-width:340px;font-size:13px;color:var(--ink-2);line-height:1.55}
#chatView{position:relative;z-index:1;display:none;flex-direction:column;height:100%;min-height:0}

/* Chat header */
.head{height:60px;padding:0 12px 0 14px;background:var(--bg-side);border-bottom:1px solid var(--border);display:flex;align-items:center;gap:10px;flex-shrink:0;z-index:5}
.backBtn{display:none}
.peerInfo{flex:1;min-width:0;display:flex;flex-direction:column;justify-content:center;gap:1px}
.peerNameRow{display:flex;align-items:center;gap:5px;min-width:0}
.peerNameRow b{font-size:15px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.peerSt{font-size:12.5px;color:var(--ink-2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;display:flex;align-items:center;gap:4px}
.peerSt.online{color:var(--accent)}
.peerSt.typing{color:var(--accent);font-weight:500}
.connBadge{display:none;align-items:center;gap:5px;padding:4px 10px;border-radius:999px;background:var(--danger-soft);color:var(--danger);font-size:12px;font-weight:600;white-space:nowrap}
.connBadge.show{display:inline-flex}
.connBadge.reconn{background:var(--accent-soft);color:var(--accent)}
.headTools{display:flex;align-items:center;gap:2px;flex-shrink:0}

/* In-chat search bar */
.chatSearch{display:none;align-items:center;gap:8px;padding:8px 14px;background:var(--bg-side);border-bottom:1px solid var(--border);flex-shrink:0;z-index:4}
.chatSearch.show{display:flex}
.chatSearch input{flex:1;min-width:0;height:36px;padding:0 13px;border:1.5px solid var(--border);border-radius:999px;background:var(--bg-input);font-size:13.5px;outline:none}
.chatSearch input:focus{border-color:var(--accent);background:var(--bg-side)}
.chatSearch .btnSm{height:34px;padding:0 14px;border-radius:999px;background:var(--accent);color:#fff;font-size:13px;font-weight:600}
.chatSearch .btnSm:hover{background:var(--accent-hover)}

/* Messages stream */
.msgsWrap{flex:1;min-height:0;position:relative;display:flex;flex-direction:column}
.msgs{flex:1;min-height:0;overflow-y:auto;overflow-x:hidden;padding:12px clamp(12px,3vw,28px) 16px;display:flex;flex-direction:column;overscroll-behavior:contain;scroll-behavior:auto}
.msgsInner{width:100%;min-width:0;max-width:860px;margin:0 auto;padding-top:16px;display:flex;flex-direction:column;gap:2px}
.loadOlder{align-self:center;margin:4px auto 10px;background:var(--bg-side);color:var(--accent);border:1px solid var(--border);border-radius:999px;padding:7px 16px;font-size:12.5px;font-weight:600;box-shadow:0 2px 6px rgba(15,23,42,0.06)}
.loadOlder:hover{background:var(--accent-soft)}
.dateChip{align-self:center;margin:12px auto 8px;padding:4px 12px;border-radius:999px;background:var(--date-bg);color:var(--date-ink);font-size:12px;font-weight:600;letter-spacing:0.01em;backdrop-filter:blur(8px);user-select:none}

/* AI Welcome Card */
.aiWelcome{margin:24px auto;max-width:460px;width:100%;background:var(--bg-side);border:1px solid var(--border);border-radius:20px;padding:24px 20px;text-align:center;box-shadow:0 8px 28px rgba(15,23,42,0.08)}
.aiWelcome .avatar{margin:0 auto 12px;box-shadow:0 6px 18px rgba(51,144,236,0.22)}
.aiWelcome h2{font-size:18px;font-weight:700;margin-bottom:6px;display:flex;align-items:center;justify-content:center;gap:5px}
.aiWelcome p{font-size:13.5px;color:var(--ink-2);line-height:1.55;margin-bottom:16px}
.chipGrid{display:flex;flex-wrap:wrap;gap:8px;justify-content:center}
.chip{padding:8px 14px;border-radius:999px;background:var(--bg-input);color:var(--ink);font-size:13px;font-weight:500;border:1px solid var(--border);transition:background .15s,border-color .15s,color .15s}
.chip:hover{background:var(--accent-soft);border-color:rgba(var(--accent-rgb),0.4);color:var(--accent)}

/* Bubbles */
.msgRow{display:flex;flex-direction:column;position:relative;margin-top:6px}
.msgRow.grouped{margin-top:2px}
.msgRow.mine{align-items:flex-end}
.msgRow.theirs{align-items:flex-start}
.bubble{position:relative;max-width:min(78%,680px);min-width:68px;padding:8px 12px 7px;border-radius:16px;font-size:14.5px;line-height:1.48;word-break:break-word;overflow-wrap:anywhere;box-shadow:var(--bubble-shadow);transition:outline-color .2s}
.bubble.mine{background:var(--bubble-out);color:var(--bubble-out-ink);box-shadow:var(--bubble-out-shadow);border-bottom-right-radius:4px}
.bubble.theirs{background:var(--bubble-in);color:var(--bubble-in-ink);border-bottom-left-radius:4px}
.msgRow.grouped .bubble.mine{border-top-right-radius:8px}
.msgRow.grouped .bubble.theirs{border-top-left-radius:8px}
.msgRow.hasTail .bubble.mine::after{content:"";position:absolute;right:-6px;bottom:0;width:12px;height:14px;background:var(--bubble-out);clip-path:path("M0,0 C0,8 4,13 12,14 L0,14 Z")}
.msgRow.hasTail .bubble.theirs::after{content:"";position:absolute;left:-6px;bottom:0;width:12px;height:14px;background:var(--bubble-in);clip-path:path("M12,0 C12,8 8,13 0,14 L12,14 Z")}
.msgRow.noTail .bubble.mine{border-bottom-right-radius:10px}
.msgRow.noTail .bubble.theirs{border-bottom-left-radius:10px}
.bubble.hit{outline:3px solid #f59e0b;outline-offset:2px}
.bubble.wide{max-width:min(88%,760px)}

/* Reply quote inside bubble */
.replyQuote{border-left:3px solid var(--accent);background:var(--quote-bg);border-radius:6px 8px 8px 6px;padding:5px 9px;margin-bottom:6px;font-size:12.5px;line-height:1.35;color:var(--ink-2);max-height:54px;overflow:hidden}
.replyQuote b{display:block;font-size:11.5px;color:var(--accent);font-weight:600;margin-bottom:1px}

/* Bubble footer meta (time + ticks) */
.bMeta{display:flex;align-items:center;justify-content:flex-end;gap:4px;margin-top:3px;font-size:11px;line-height:1;user-select:none;white-space:nowrap}
.bubble.mine .bMeta{color:var(--bubble-out-meta)}
.bubble.theirs .bMeta{color:var(--bubble-in-meta)}
.bMeta .tick{display:inline-flex;align-items:center;color:var(--bubble-out-meta)}
.bMeta .tick.seen{color:var(--accent)}
.bMeta .tick.failed{color:var(--danger)}
.retryBtn{display:inline-flex;align-items:center;gap:4px;margin-top:5px;padding:4px 10px;border-radius:999px;background:var(--danger-soft);color:var(--danger);font-size:12px;font-weight:600}
.retryBtn:hover{filter:brightness(0.96)}

/* Hover action bar */
.msgActions{position:absolute;top:-12px;display:flex;align-items:center;gap:2px;background:var(--popover-bg);border:1px solid var(--border);border-radius:999px;padding:2px 4px;box-shadow:0 4px 14px rgba(15,23,42,0.12);opacity:0;pointer-events:none;transform:translateY(3px);transition:opacity .14s,transform .14s;z-index:8}
.msgRow.mine .msgActions{right:6px}
.msgRow.theirs .msgActions{left:6px}
.msgRow:hover .msgActions,.msgRow:focus-within .msgActions{opacity:1;pointer-events:auto;transform:none}
.msgActions button{height:26px;padding:0 8px;border-radius:999px;font-size:11.5px;font-weight:600;color:var(--ink-2);display:inline-flex;align-items:center;gap:4px;transition:background .12s,color .12s}
.msgActions button:hover{background:var(--bg-hover);color:var(--accent)}

/* AI Typing / Thinking Bubble */
.typingBubble{display:inline-flex;align-items:center;gap:8px;padding:10px 14px;background:var(--bubble-in);border-radius:16px;border-bottom-left-radius:4px;box-shadow:var(--bubble-shadow);font-size:13px;color:var(--ink-2)}
.dotWave{display:inline-flex;align-items:center;gap:4px;height:14px}
.dotWave span{width:6px;height:6px;border-radius:50%;background:var(--accent);opacity:0.45;animation:wave 1.2s ease-in-out infinite}
.dotWave span:nth-child(2){animation-delay:.16s}
.dotWave span:nth-child(3){animation-delay:.32s}
@keyframes wave{0%,60%,100%{transform:translateY(0);opacity:0.4}30%{transform:translateY(-4px);opacity:1}}

/* Rich Markdown */
.rich{white-space:normal;overflow-wrap:anywhere;min-width:0;max-width:100%}
.rich>*:first-child{margin-top:0}
.rich>*:last-child{margin-bottom:0}
.rich p{margin:0 0 7px}
.rich h1{font-size:17.5px;font-weight:700;margin:10px 0 5px;line-height:1.3}
.rich h2{font-size:16px;font-weight:700;margin:9px 0 4px;line-height:1.32}
.rich h3,.rich h4{font-size:14.5px;font-weight:700;margin:8px 0 3px;line-height:1.35}
.rich ul,.rich ol{margin:4px 0 8px 20px;display:flex;flex-direction:column;gap:3px}
.rich li{line-height:1.46}
.rich blockquote{border-left:3px solid var(--accent);padding:4px 10px;margin:6px 0;background:var(--quote-bg);border-radius:0 8px 8px 0;color:var(--ink-2)}
.rich hr{border:0;border-top:1px solid var(--border);margin:10px 0}
.rich a{color:var(--accent);font-weight:500;text-decoration:none}
.rich a:hover{text-decoration:underline}
.rich del{opacity:0.7}
.rich code.inline{font-family:var(--font-mono);font-size:0.86em;background:var(--inline-code-bg);padding:1px 5px;border-radius:5px}
.tblWrap{overflow-x:auto;margin:8px 0;border:1px solid var(--border);border-radius:10px;background:var(--bg-side)}
.rich table{width:100%;border-collapse:collapse;font-size:13px}
.rich th,.rich td{padding:7px 10px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top}
.rich th{font-weight:600;background:var(--bg-input);color:var(--ink)}
.rich tr:last-child td{border-bottom:0}

/* Code blocks */
.codeblock{margin:8px 0;border-radius:12px;overflow:hidden;background:var(--code-bg);color:var(--code-ink);border:1px solid rgba(255,255,255,0.08)}
.codehead{display:flex;align-items:center;gap:8px;padding:6px 10px 6px 12px;background:var(--code-head);font-size:11.5px;font-weight:600;color:#94a3b8}
.codehead span{flex:1;text-transform:uppercase;letter-spacing:0.06em}
.codehead button{background:rgba(255,255,255,0.10);color:#f1f5f9;border-radius:6px;padding:3px 9px;font-size:11.5px;font-weight:600;transition:background .12s}
.codehead button:hover{background:rgba(255,255,255,0.20)}
.codeblock pre{margin:0;padding:11px 13px;overflow-x:auto;max-height:420px;font:12.8px/1.55 var(--font-mono);white-space:pre;tab-size:2}
.tok-k{color:#7dd3fc;font-weight:500}.tok-s{color:#fde68a}.tok-n{color:#f9a8d4}.tok-c{color:#64748b;font-style:italic}

/* Attachments */
.bubble .msgimg{display:block;max-width:min(340px,100%);max-height:360px;width:auto;height:auto;object-fit:contain;border-radius:12px;margin:2px 0 4px;cursor:zoom-in;background:var(--bg-input)}.bubble .imgDl{display:inline-flex;align-items:center;min-height:44px;padding:6px 14px;margin:2px 0 4px;border-radius:999px;background:var(--bg-input,#e8f3fd);color:#0b6fc2;font-weight:700;font-size:13px;text-decoration:none}
.fileCard{display:flex;align-items:center;gap:10px;padding:8px 10px;margin:4px 0;border-radius:12px;background:var(--bg-input);min-width:0;max-width:100%}
.fileIcon{width:38px;height:38px;border-radius:10px;background:var(--accent-soft);color:var(--accent);display:flex;align-items:center;justify-content:center;font-size:18px;flex-shrink:0}
.fileMeta{flex:1;min-width:0}
.fileMeta b{display:block;font-size:13px;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fileMeta small{display:block;font-size:11.5px;color:var(--ink-2);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fileCard a,.fileCard button{height:30px;padding:0 10px;border-radius:8px;background:var(--accent);color:#fff;font-size:12px;font-weight:600;text-decoration:none;display:inline-flex;align-items:center;flex-shrink:0}
.fileCard button.sec{background:var(--bg-side);color:var(--ink);border:1px solid var(--border)}
.bubble video,.bubble audio{max-width:min(420px,100%);width:100%;border-radius:10px;margin:4px 0;background:#000}
.bubble iframe.pdf{width:100%;max-width:520px;height:300px;border:1px solid var(--border);border-radius:10px;background:#fff;margin:4px 0}
.longWrap{max-height:460px;overflow:hidden;position:relative}
.longWrap:not(.open)::after{content:"";position:absolute;left:0;right:0;bottom:0;height:56px;background:linear-gradient(transparent,var(--bubble-in));pointer-events:none}
.bubble.mine .longWrap:not(.open)::after{background:linear-gradient(transparent,var(--bubble-out))}
.moreBtn{margin-top:6px;padding:4px 12px;border-radius:999px;background:var(--accent-soft);color:var(--accent);font-size:12px;font-weight:600}

/* Scroll to bottom button */
.scrollDownBtn{display:none;position:absolute;right:clamp(14px,3vw,26px);bottom:14px;width:42px;height:42px;border-radius:50%;background:var(--bg-side);color:var(--ink-2);border:1px solid var(--border);box-shadow:0 4px 14px rgba(15,23,42,0.14);align-items:center;justify-content:center;z-index:12;transition:transform .14s,background .14s}
.scrollDownBtn:hover{background:var(--bg-hover);color:var(--accent)}
.scrollDownBtn.show{display:inline-flex}
.scrollDownBtn .newDot{display:none;position:absolute;top:-3px;right:-3px;width:12px;height:12px;border-radius:50%;background:var(--accent);border:2px solid var(--bg-side)}
.scrollDownBtn.hasNew .newDot{display:block}

/* Composer Dock */
.composerDock{padding:6px clamp(8px,2.5vw,20px) calc(10px + env(safe-area-inset-bottom));position:relative;z-index:10;flex-shrink:0}
.composerInner{width:100%;min-width:0;max-width:860px;margin:0 auto;position:relative;display:flex;flex-direction:column;gap:6px}
.replyBar{display:none;align-items:center;gap:10px;padding:7px 10px 7px 12px;background:var(--bg-composer);border:1px solid var(--border);border-radius:14px;box-shadow:0 2px 10px rgba(15,23,42,0.06)}
.replyBar.show{display:flex}
.replyBar .rLine{width:3px;height:28px;border-radius:99px;background:var(--accent);flex-shrink:0}
.replyBar .rBody{flex:1;min-width:0;font-size:12.5px}
.replyBar .rBody b{display:block;color:var(--accent);font-weight:600;font-size:12px}
.replyBar .rBody span{display:block;color:var(--ink-2);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.previewTray{display:none;gap:8px;padding:8px 10px;background:var(--bg-composer);border:1px solid var(--border);border-radius:14px;overflow-x:auto;box-shadow:0 2px 10px rgba(15,23,42,0.06)}
.previewTray.show{display:flex}
.previewItem{position:relative;flex-shrink:0}
.previewItem img{width:68px;height:68px;object-fit:cover;border-radius:10px;display:block;border:1px solid var(--border)}
.previewItem.filePrev{width:175px;min-height:68px;padding:8px 28px 8px 10px;border-radius:10px;border:1px solid var(--border);background:var(--bg-input);font-size:12.5px}
.previewItem.filePrev b{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.previewItem.filePrev small{display:block;color:var(--ink-2);font-size:11px;margin-top:2px}
.previewItem button{position:absolute;top:4px;right:4px;width:22px;height:22px;border-radius:50%;background:rgba(15,23,42,0.72);color:#fff;font-size:12px;font-weight:700;display:flex;align-items:center;justify-content:center}

/* Tools popover */
.toolsPopover{display:none;position:absolute;right:0;bottom:58px;width:min(300px,calc(100vw - 24px));background:var(--popover-bg);border-radius:16px;padding:10px;box-shadow:var(--popover-shadow);z-index:30;animation:popIn .14s ease-out}
.toolsPopover.show{display:block}
.toolsGrid{display:grid;grid-template-columns:repeat(3,1fr);gap:6px;margin-bottom:8px}
.toolCard{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:4px;padding:9px 6px;border-radius:10px;background:var(--bg-input);color:var(--ink);font-size:12px;font-weight:600;transition:background .12s,color .12s}
.toolCard:hover{background:var(--accent-soft);color:var(--accent)}
.emojiBar{display:flex;justify-content:space-between;padding-top:6px;border-top:1px solid var(--border)}
.emojiBar button{width:34px;height:34px;border-radius:8px;font-size:19px;display:flex;align-items:center;justify-content:center;transition:background .12s}
.emojiBar button:hover{background:var(--bg-hover)}

.mdLivePrev{display:none;max-height:160px;overflow-y:auto;padding:9px 12px;background:var(--bg-composer);border:1px solid var(--border);border-radius:14px;box-shadow:0 2px 10px rgba(15,23,42,0.06);font-size:13.5px;line-height:1.45}
.mdLivePrev.show{display:block}
.mdLiveHead{display:flex;align-items:center;justify-content:space-between;font-size:11px;font-weight:700;color:var(--accent);text-transform:uppercase;letter-spacing:0.04em;margin-bottom:5px}
.mdLiveHead button{font-size:11px;color:var(--ink-3);font-weight:600;padding:1px 6px;border-radius:6px}
.mdLiveHead button:hover{background:var(--bg-hover);color:var(--ink)}
.composerBar{display:flex;align-items:flex-end;gap:8px;width:100%;min-width:0}
.composerPill{flex:1;min-width:0;display:flex;align-items:flex-end;gap:4px;background:var(--bg-composer);border:1px solid var(--border);border-radius:24px;padding:4px 6px 4px 6px;box-shadow:0 2px 10px rgba(15,23,42,0.06);transition:border-color .15s}
.composerPill:focus-within{border-color:rgba(var(--accent-rgb),0.55)}
.composerPill textarea{flex:1;min-width:0;border:0;background:transparent;outline:none;resize:none;padding:9px 6px;min-height:40px;max-height:176px;line-height:1.45;font-size:14.5px;color:var(--ink)}
.composerPill textarea::placeholder{color:var(--ink-3)}
.charCount{display:none;align-self:flex-end;font-size:10.5px;color:var(--ink-3);padding:0 4px 10px;white-space:nowrap}
.charCount.show{display:block}
.sendBtn{width:46px;height:46px;border-radius:50%;background:var(--accent);color:#fff;display:inline-flex;align-items:center;justify-content:center;flex-shrink:0;box-shadow:0 3px 12px rgba(var(--accent-rgb),0.36);transition:background .15s,transform .12s}
.sendBtn:hover{background:var(--accent-hover)}
.sendBtn:active{transform:scale(0.93)}
.sendBtn svg{margin-left:2px}

/* Drag & drop hint */
.dropHint{display:none;position:absolute;inset:12px;border:2px dashed var(--accent);border-radius:20px;background:rgba(var(--accent-rgb),0.14);backdrop-filter:blur(4px);z-index:40;align-items:center;justify-content:center;font-weight:700;color:var(--accent);font-size:18px;text-align:center;pointer-events:none}
.main.dragover .dropHint{display:flex}

/* Skeleton */
.skelRow{display:flex;align-items:center;gap:12px;padding:10px}
.skelCirc{width:46px;height:46px;border-radius:50%;background:var(--bg-input);flex-shrink:0;animation:pulse 1.2s ease-in-out infinite}
.skelLines{flex:1;display:flex;flex-direction:column;gap:7px}
.skelLine{height:12px;border-radius:6px;background:var(--bg-input);animation:pulse 1.2s ease-in-out infinite}
.skelLine.s{width:55%}
@keyframes pulse{0%,100%{opacity:0.55}50%{opacity:1}}

/* Modal, Lightbox, Toast */
.modal{display:none;position:fixed;inset:0;background:rgba(8,14,22,0.88);z-index:100;padding:16px;backdrop-filter:blur(4px)}
.modal.show{display:flex;flex-direction:column}
.modalBar{display:flex;gap:8px;align-items:center;color:#fff;margin-bottom:12px}
.modalBar b{flex:1;font-size:15px;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.modalBar button{height:36px;padding:0 14px;border-radius:999px;background:rgba(255,255,255,0.14);color:#fff;font-size:13px;font-weight:600;transition:background .15s}
.modalBar button:hover{background:rgba(255,255,255,0.24)}
.modal iframe{flex:1;width:100%;border:0;border-radius:14px;background:#fff}
.modal pre{flex:1;overflow:auto;background:var(--code-bg);color:var(--code-ink);border-radius:14px;padding:16px;font:13px/1.55 var(--font-mono);white-space:pre-wrap;overflow-wrap:anywhere}
.lightbox{display:none;position:fixed;inset:0;background:rgba(8,14,22,0.94);z-index:105;align-items:center;justify-content:center;padding:18px}
.lightbox.show{display:flex}
.lightbox img{max-width:100%;max-height:92dvh;border-radius:10px;box-shadow:0 20px 60px rgba(0,0,0,0.5)}
.lightbox button{position:absolute;top:16px;right:16px;width:42px;height:42px;border-radius:50%;background:rgba(255,255,255,0.16);color:#fff;display:flex;align-items:center;justify-content:center}
.lightbox button:hover{background:rgba(255,255,255,0.28)}
.toast{position:fixed;left:50%;bottom:calc(20px + env(safe-area-inset-bottom));transform:translate(-50%,80px);background:rgba(15,23,42,0.92);color:#fff;border-radius:999px;padding:9px 18px;font-size:13px;font-weight:500;z-index:130;transition:transform .2s,opacity .2s;opacity:0;pointer-events:none;max-width:92vw;text-align:center;box-shadow:0 8px 24px rgba(0,0,0,0.22)}
.toast.show{transform:translate(-50%,0);opacity:1}

/* AI Header buttons & Thread History Drawer */
.aiTools{display:none;align-items:center;gap:4px;margin-right:2px}
.aiTools.show{display:inline-flex}
.pillBtn{height:34px;padding:0 11px;border-radius:999px;background:var(--accent-soft);color:var(--accent);font-size:12.5px;font-weight:600;display:inline-flex;align-items:center;gap:5px;white-space:nowrap;transition:background .14s,transform .1s}
.pillBtn:hover{background:rgba(var(--accent-rgb),0.20)}
.pillBtn:active{transform:scale(0.96)}
.threadWrap{position:relative}
.threadDrawer{display:none;position:absolute;top:44px;right:0;width:min(310px,calc(100vw - 24px));max-height:min(440px,70dvh);background:var(--popover-bg);border-radius:16px;box-shadow:var(--popover-shadow);z-index:55;flex-direction:column;overflow:hidden;animation:popIn .14s ease-out}
.threadDrawer.show{display:flex}
.tdHead{display:flex;align-items:center;justify-content:space-between;padding:11px 12px 9px;border-bottom:1px solid var(--border);font-size:13.5px;font-weight:700}
.tdList{overflow-y:auto;padding:6px;display:flex;flex-direction:column;gap:2px}
.tdItem{display:flex;align-items:center;gap:8px;width:100%;padding:8px 10px;border-radius:10px;text-align:left;transition:background .12s;color:var(--ink)}
.tdItem:hover{background:var(--bg-hover)}
.tdItem.on{background:var(--accent-soft);color:var(--accent)}
.tdInfo{flex:1;min-width:0}
.tdInfo b{display:block;font-size:13px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.tdInfo small{display:block;font-size:11px;color:var(--ink-3);margin-top:1px}
.tdDel{width:28px;height:28px;border-radius:8px;display:inline-flex;align-items:center;justify-content:center;color:var(--ink-3);flex-shrink:0;opacity:0.75}
.tdDel:hover{background:var(--danger-soft);color:var(--danger);opacity:1}

/* AI Spinning Loader */
.aiSpinner{width:18px;height:18px;border-radius:50%;border:2.2px solid rgba(var(--accent-rgb),0.22);border-top-color:var(--accent);animation:lcSpin .75s linear infinite;flex-shrink:0}
.aiSpinner.white{border-color:rgba(255,255,255,0.32);border-top-color:#fff;width:20px;height:20px}
@keyframes lcSpin{to{transform:rotate(360deg)}}
.avatar.spinning::before{content:"";position:absolute;inset:-3px;border-radius:50%;border:2px solid transparent;border-top-color:var(--accent);border-right-color:rgba(var(--accent-rgb),0.4);animation:lcSpin .9s linear infinite;pointer-events:none}
.aiTimer{font-size:11.5px;color:var(--ink-3);font-variant-numeric:tabular-nums;margin-left:auto}
.thinkLive{display:flex;flex-direction:column;gap:5px;padding:10px 14px;background:var(--bubble-in);border:1px solid var(--border);border-radius:16px;border-bottom-left-radius:4px;box-shadow:var(--bubble-shadow);min-width:230px;max-width:min(86%,380px)}
.thinkTop{display:flex;align-items:center;gap:8px}
.thinkText{font-size:13.5px;font-weight:600;background:linear-gradient(90deg,var(--ink-2) 0%,var(--accent) 45%,var(--ink-2) 90%);background-size:220% 100%;-webkit-background-clip:text;background-clip:text;color:transparent;animation:thinkShimmer 2.2s linear infinite}
@keyframes thinkShimmer{0%{background-position:120% 0}100%{background-position:-100% 0}}
.thinkSub{font-size:12px;color:var(--ink-3);padding-left:26px;line-height:1.35;transition:opacity .2s}
.thinkBox{margin:0 0 8px;border-left:2.5px solid rgba(var(--accent-rgb),0.55);background:rgba(var(--accent-rgb),0.06);border-radius:0 10px 10px 0;padding:6px 10px;font-size:12.5px;color:var(--ink-2)}
.thinkBox summary{cursor:pointer;font-weight:600;color:var(--accent);font-size:12px;list-style:none;display:flex;align-items:center;gap:6px;user-select:none}
.thinkBox summary::-webkit-details-marker{display:none}
.thinkBox summary::before{content:"▸";display:inline-block;transition:transform .15s}
.thinkBox[open] summary::before{transform:rotate(90deg)}
.thinkContent{margin-top:6px;line-height:1.5;color:var(--ink-2);font-size:12.5px}
.sendBtn.busy{background:var(--accent-hover)}

/* Gemini Canvas Workspace (True 2-pane: Chat | Resizer | Canvas) */
body.canvasOpen .side{display:none}
body.canvasOpen .main{min-width:300px}
.cvSideToggle{display:none}
body.canvasOpen .cvSideToggle{display:inline-flex}
.canvasResizer{display:none;width:7px;flex-shrink:0;cursor:col-resize;background:var(--border);position:relative;z-index:26;transition:background .15s}
.canvasResizer::after{content:"";position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);width:3px;height:38px;border-radius:99px;background:var(--ink-3);opacity:0.45}
.canvasResizer:hover,.canvasResizer.dragging{background:rgba(var(--accent-rgb),0.45)}
body.canvasOpen .canvasResizer{display:block}
body.resizing iframe{pointer-events:none}

.canvasPane{display:none;width:58%;min-width:340px;max-width:78%;height:100%;background:var(--bg-side);flex-direction:column;flex-shrink:0;z-index:25;position:relative;box-shadow:-6px 0 24px rgba(15,23,42,0.06)}
.canvasPane.show{display:flex;animation:canvasIn .18s ease-out}
.canvasPane.full{position:fixed;inset:0;width:100%!important;max-width:100%!important;min-width:0;z-index:115}
@keyframes canvasIn{from{opacity:0;transform:translateX(14px)}to{opacity:1;transform:none}}

.cvHead{height:58px;padding:0 10px 0 12px;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:8px;flex-shrink:0;background:var(--bg-side)}
.cvDocMeta{display:flex;align-items:center;gap:5px;flex:1 1 auto;min-width:0;overflow:hidden}
.cvDocIcon{width:30px;height:30px;border-radius:8px;background:var(--accent-soft);color:var(--accent);display:flex;align-items:center;justify-content:center;flex-shrink:0}
.cvTitleInput{flex:1;min-width:70px;max-width:220px;border:1px solid transparent;border-radius:8px;padding:4px 7px;background:transparent;font-size:13.5px;font-weight:700;color:var(--ink);outline:none;text-overflow:ellipsis}
.cvTitleInput:hover{background:var(--bg-hover)}
.cvTitleInput:focus{background:var(--bg-side);border-color:var(--accent)}
.cvVerSel{height:26px;padding:0 6px;border-radius:7px;border:1px solid var(--border);background:var(--bg-input);color:var(--ink-2);font-size:11.5px;font-weight:600;cursor:pointer;outline:none;flex-shrink:0}
.cvHistBtns{display:inline-flex;align-items:center;gap:1px;flex-shrink:0}
.cvIconBtn{width:28px;height:28px;border-radius:8px;display:inline-flex;align-items:center;justify-content:center;color:var(--ink-2);transition:background .12s,color .12s;flex-shrink:0;position:relative}
.cvIconBtn:hover{background:var(--bg-hover);color:var(--ink)}
.cvIconBtn.on{background:var(--accent-soft);color:var(--accent)}
.cvIconBtn:disabled{opacity:0.35;cursor:default}
.cvIconBtn .cvErrDot{position:absolute;top:1px;right:1px;min-width:14px;height:14px;font-size:9.5px;padding:0 3px}

.cvTabs{display:inline-flex;align-items:center;gap:2px;background:var(--bg-input);padding:3px;border-radius:999px;flex-shrink:0}
.cvTab{height:28px;padding:0 12px;border-radius:999px;font-size:12px;font-weight:600;color:var(--ink-2);display:inline-flex;align-items:center;gap:5px;transition:background .12s,color .12s,box-shadow .12s}
.cvTab.on{background:var(--bg-side);color:var(--ink);box-shadow:0 1px 4px rgba(15,23,42,0.12)}
.cvActionsRow{display:inline-flex;align-items:center;gap:2px;flex-shrink:0}
.cvErrDot{display:none;min-width:16px;height:16px;padding:0 4px;border-radius:99px;background:var(--danger);color:#fff;font-size:10px;font-weight:700;align-items:center;justify-content:center}
.cvErrDot.show{display:inline-flex}

.cvSubBar{display:flex;align-items:center;gap:6px;padding:5px 12px;border-bottom:1px solid var(--border);background:var(--bg-app);font-size:11.5px;color:var(--ink-2);flex-shrink:0;flex-wrap:wrap}
.cvSubBar .spacer{flex:1}
.cvBadge{font-size:10.5px;font-weight:700;padding:2px 7px;border-radius:6px;background:var(--accent-soft);color:var(--accent);text-transform:uppercase;letter-spacing:0.03em}
.cvToggle{display:inline-flex;align-items:center;gap:5px;cursor:pointer;font-size:11.5px;font-weight:500;color:var(--ink-2);user-select:none}
.cvToggle input{accent-color:var(--accent);cursor:pointer}
.cvVpBtns{display:inline-flex;gap:2px;background:var(--bg-input);padding:2px;border-radius:8px}
.cvVpBtn{height:24px;padding:0 8px;border-radius:6px;font-size:11px;font-weight:600;color:var(--ink-2);display:inline-flex;align-items:center;gap:4px}
.cvVpBtn.on{background:var(--bg-side);color:var(--accent);box-shadow:0 1px 3px rgba(15,23,42,0.08)}
.cvAct{height:26px;padding:0 10px;border-radius:7px;font-size:11.5px;font-weight:600;color:var(--ink-2);background:var(--bg-input);display:inline-flex;align-items:center;gap:4px;transition:background .12s,color .12s}
.cvAct:hover{background:var(--accent-soft);color:var(--accent)}
.cvAct.primary{background:var(--accent);color:#fff}
.cvAct.primary:hover{background:var(--accent-hover)}

.cvBody{flex:1;min-height:0;position:relative;display:flex;flex-direction:column;background:var(--bg-app);overflow:hidden}
/* Preview area with Desktop / Mobile frame */
.cvPreviewStage{flex:1;min-height:0;width:100%;height:100%;display:flex;align-items:stretch;justify-content:center;background:#e9eef5;overflow:auto;padding:0;transition:padding .18s}
html[data-theme="dark"] .cvPreviewStage{background:#0a1017}
.cvPreviewStage.mobile{padding:18px 12px;align-items:flex-start}
.cvFrameWrap{width:100%;height:100%;background:#fff;display:flex;flex-direction:column;overflow:hidden;transition:width .2s,border-radius .2s,box-shadow .2s}
.cvPreviewStage.mobile .cvFrameWrap{width:390px;max-width:100%;height:740px;max-height:calc(100% - 8px);border-radius:28px;border:8px solid #1e293b;box-shadow:0 20px 50px rgba(0,0,0,0.28)}
.cvFrame{flex:1;width:100%;height:100%;border:0;background:#fff;display:block}
.cvDocPaper{display:none;flex:1;width:100%;height:100%;overflow-y:auto;padding:28px clamp(20px,5vw,54px);background:var(--bg-side);color:var(--ink)}
.cvDocPaper .rich{max-width:740px;margin:0 auto;font-size:15px;line-height:1.7}

/* Line-numbered syntax-highlighted code editor */
.cvEditorWrap{display:none;flex:1;min-height:0;position:relative;background:#0d1117;overflow:hidden}
.ceGutter{position:absolute;top:0;left:0;bottom:0;width:48px;padding:14px 10px 14px 4px;text-align:right;background:#0d1117;border-right:1px solid rgba(255,255,255,0.08);color:#475569;font:13px/1.6 var(--font-mono);overflow:hidden;user-select:none;white-space:pre}
.ceStage{position:absolute;top:0;left:48px;right:0;bottom:0;overflow:hidden}
.ceHighlight,.ceInput{position:absolute;inset:0;margin:0;padding:14px 16px;font:13px/1.6 var(--font-mono);tab-size:2;white-space:pre;overflow:auto;letter-spacing:0;word-spacing:0;border:0;outline:none}
.ceHighlight{color:#e2e8f0;pointer-events:none;background:transparent}
.ceInput{background:transparent;color:transparent;caret-color:#fff;resize:none;-webkit-text-fill-color:transparent}
.ceInput::selection{background:rgba(56,189,248,0.32)}

/* Collapsible bottom Console Drawer */
.cvConsoleDrawer{display:none;height:165px;border-top:1px solid #1e293b;background:#0b111a;color:#e2e8f0;flex-direction:column;flex-shrink:0}
.cvConsoleDrawer.show{display:flex}
.cvConHead{height:30px;padding:0 10px;border-bottom:1px solid rgba(255,255,255,0.07);display:flex;align-items:center;gap:8px;font-size:11.5px;font-weight:600;color:#94a3b8}
.cvConHead .spacer{flex:1}
.cvConHead button{font-size:11px;color:#94a3b8;padding:2px 7px;border-radius:5px}
.cvConHead button:hover{background:rgba(255,255,255,0.09);color:#fff}
.cvConsole{flex:1;overflow-y:auto;padding:8px 10px;font:12px/1.55 var(--font-mono);display:flex;flex-direction:column;gap:4px}
.logLine{padding:5px 8px;border-radius:6px;background:rgba(255,255,255,0.05);white-space:pre-wrap;word-break:break-word;border-left:3px solid #64748b}
.logLine.error{background:rgba(239,68,68,0.16);border-left-color:#ef4444;color:#fecaca}
.logLine.warn{background:rgba(245,158,11,0.14);border-left-color:#f59e0b;color:#fde68a}
.logEmpty{color:#64748b;font-style:italic;padding:4px}

/* Bottom Quick AI Actions Strip inside Canvas */
.cvQuickBar{display:flex;align-items:center;gap:6px;padding:7px 12px;border-top:1px solid var(--border);background:var(--bg-side);overflow-x:auto;flex-shrink:0}
.cvQuickLabel{font-size:11px;font-weight:700;color:var(--ink-3);white-space:nowrap;margin-right:2px}
.cvChip{height:28px;padding:0 11px;border-radius:999px;background:var(--bg-input);border:1px solid var(--border);color:var(--ink);font-size:12px;font-weight:500;white-space:nowrap;transition:background .12s,border-color .12s,color .12s}
.cvChip:hover{background:var(--accent-soft);border-color:rgba(var(--accent-rgb),0.45);color:var(--accent)}

/* Mode switches */
.cvPaneMode-preview .cvPreviewStage{display:flex}
.cvPaneMode-preview .cvEditorWrap{display:none}
.cvPaneMode-code .cvPreviewStage{display:none}
.cvPaneMode-code .cvEditorWrap{display:block}
.cvIsDoc .cvFrameWrap{display:none}
.cvIsDoc .cvDocPaper{display:block}

/* Compact Gemini-style Artifact Card inside chat bubble */
.canvasCard{display:flex;align-items:center;gap:10px;width:100%;max-width:100%;min-width:0;overflow:hidden;box-sizing:border-box;margin:6px 0;padding:10px 12px;border-radius:14px;background:var(--bg-side);border:1px solid var(--border);box-shadow:0 2px 8px rgba(15,23,42,0.05);cursor:pointer;transition:border-color .15s,background .15s,box-shadow .15s;text-align:left;flex-wrap:wrap}
.canvasCard:hover{border-color:rgba(var(--accent-rgb),0.55);background:var(--accent-soft)}
.canvasCard.active{border-color:var(--accent);box-shadow:0 0 0 2px rgba(var(--accent-rgb),0.18)}
.ccIcon{width:38px;height:38px;border-radius:10px;background:var(--accent-soft);color:var(--accent);display:flex;align-items:center;justify-content:center;flex-shrink:0}
.ccMeta{flex:1;min-width:0}
.ccMeta b{display:block;font-size:13.5px;font-weight:700;color:var(--ink);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.ccMeta small{display:block;font-size:11.5px;color:var(--ink-2);margin-top:2px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.ccOpen{height:30px;padding:0 12px;border-radius:999px;background:var(--accent);color:#fff;font-size:12px;font-weight:600;white-space:nowrap;flex-shrink:0}
.canvasCard.active .ccOpen{background:var(--ink);color:#fff}
.codehead .chBtns{display:inline-flex;align-items:center;gap:5px}
.codehead button.runBtn{background:rgba(51,144,236,0.28);color:#bae6fd}
.codehead button.runBtn:hover{background:rgba(51,144,236,0.48);color:#fff}

/* === EXACT GEMINI CANVAS OVERLAY === */
.canvasPane{background:var(--bg-app);padding:8px 8px 8px 0;box-shadow:none}
.cvSheet{flex:1;min-width:0;min-height:0;display:flex;flex-direction:column;background:#ffffff;border:1px solid var(--border);border-radius:20px;overflow:hidden;box-shadow:0 12px 36px rgba(15,23,42,0.08)}
html[data-theme="dark"] .cvSheet{background:#1b1c1d;border-color:rgba(255,255,255,0.08);box-shadow:0 16px 48px rgba(0,0,0,0.45)}
.cvHead{height:52px;padding:0 8px 0 12px;background:#f4f6f9;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:6px;flex-shrink:0;min-width:0;overflow:visible}
html[data-theme="dark"] .cvHead{background:#232426;border-bottom-color:rgba(255,255,255,0.07)}
.cvDots{display:inline-flex;align-items:center;gap:3px;flex-shrink:0;margin-right:2px}
.cvDots span{width:5px;height:5px;border-radius:50%;background:var(--ink-2)}
.cvDots span:last-child{transform:translateY(-2px);width:4px;height:4px;opacity:0.7}
.cvDots.gen span{background:var(--accent);animation:cvDotPulse 1s ease-in-out infinite}
.cvDots.gen span:last-child{animation-delay:.2s}
@keyframes cvDotPulse{0%,100%{opacity:0.35;transform:scale(0.85)}50%{opacity:1;transform:scale(1.25)}}
.cvTitleInput{font-size:13.5px;font-weight:600;max-width:200px;min-width:54px;color:var(--ink);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.cvExportWrap{position:relative;flex-shrink:0}
.cvExportBtn{height:32px;padding:0 11px;border-radius:9px;background:rgba(15,23,42,0.07);border:1px solid var(--border);color:var(--ink);font-size:12.5px;font-weight:500;display:inline-flex;align-items:center;gap:5px;transition:background .12s}
html[data-theme="dark"] .cvExportBtn{background:rgba(255,255,255,0.08);border-color:rgba(255,255,255,0.10);color:#e3e3e3}
.cvExportBtn:hover{background:rgba(15,23,42,0.12)}
html[data-theme="dark"] .cvExportBtn:hover{background:rgba(255,255,255,0.14)}
.cvMenu{display:none;position:absolute;top:38px;right:0;min-width:196px;background:var(--popover-bg);border-radius:14px;padding:6px;box-shadow:var(--popover-shadow);z-index:80;animation:popIn .12s ease-out}
.cvMenu.show{display:block}
.cvMenu button{display:flex;align-items:center;gap:9px;width:100%;padding:8px 10px;border-radius:9px;font-size:13px;font-weight:500;color:var(--ink);text-align:left}
.cvMenu button:hover{background:var(--bg-hover)}
.cvMenu button.on{color:var(--accent);background:var(--accent-soft)}
.cvMenu hr{border:0;border-top:1px solid var(--border);margin:4px 0}
.cvAmbient{display:none;position:absolute;inset:0;background:radial-gradient(circle at 22% 45%,rgba(120,120,128,0.18),transparent 52%),radial-gradient(circle at 75% 35%,rgba(160,160,170,0.16),transparent 55%),#181819;align-items:center;justify-content:center;flex-direction:column;gap:12px;color:#cbd5e1;font-size:14px;z-index:5}
html[data-theme="light"] .cvAmbient{background:radial-gradient(circle at 25% 45%,rgba(51,144,236,0.10),transparent 55%),radial-gradient(circle at 75% 35%,rgba(148,163,184,0.16),transparent 55%),#f4f6f9;color:var(--ink-2)}
.cvAmbient.show{display:flex}
.cvSubBar{display:none!important}
.cvQuickBar{display:none!important}
.cvPaneMode-preview .cvPreviewStage{display:flex}
.cvPaneMode-code .cvEditorWrap{display:block}

/* === GEMINI 2-ROW FLOATING COMPOSER (when chatting with @laiber) === */
.composerPill.aiMode{flex-direction:column;align-items:stretch;border-radius:24px;padding:10px 12px 8px;gap:6px;background:var(--bg-composer);border:1px solid var(--border);box-shadow:0 6px 26px rgba(15,23,42,0.10)}
html[data-theme="dark"] .composerPill.aiMode{background:#1e1f20;border-color:rgba(255,255,255,0.10);box-shadow:0 10px 30px rgba(0,0,0,0.45)}
.composerPill.aiMode textarea{width:100%;padding:4px 4px 6px;min-height:30px;max-height:160px;font-size:15px}
.aiCompRow{display:none;align-items:center;gap:6px}
.composerPill.aiMode .aiCompRow{display:flex}
.composerPill.aiMode>.aiHide{display:none}
.aiCanvasToggle{height:32px;padding:0 12px;border-radius:999px;display:inline-flex;align-items:center;gap:6px;font-size:13px;font-weight:500;color:var(--ink-2);background:transparent;border:1px solid transparent;transition:background .14s,color .14s,border-color .14s}
.aiCanvasToggle:hover{background:var(--bg-hover);color:var(--ink)}
.aiCanvasToggle.on{background:var(--accent-soft);color:var(--accent);border-color:rgba(var(--accent-rgb),0.32)}
html[data-theme="dark"] .aiCanvasToggle.on{background:#2d3035;color:#e3e3e3;border-color:rgba(255,255,255,0.14)}
.aiModelWrap{position:relative;margin-left:auto}
.aiModelBtn{height:32px;padding:0 10px;border-radius:999px;font-size:13px;font-weight:500;color:var(--ink-2);display:inline-flex;align-items:center;gap:4px}
.aiModelBtn:hover{background:var(--bg-hover);color:var(--ink)}
.aiModelMenu{display:none;position:absolute;bottom:38px;right:0;min-width:170px;background:var(--popover-bg);border-radius:12px;padding:5px;box-shadow:var(--popover-shadow);z-index:40}
.aiModelMenu.show{display:block}
.aiModelMenu button{display:flex;align-items:center;justify-content:space-between;width:100%;padding:8px 10px;border-radius:8px;font-size:12.5px;color:var(--ink);text-align:left}
.aiModelMenu button:hover{background:var(--bg-hover)}
.aiModelMenu button.on{color:var(--accent);font-weight:600}
.aiSendBtn{width:34px;height:34px;border-radius:50%;background:var(--ink);color:var(--bg-side);display:inline-flex;align-items:center;justify-content:center;flex-shrink:0;transition:transform .12s,opacity .15s}
html[data-theme="dark"] .aiSendBtn{background:#e3e3e3;color:#111}
.aiSendBtn:hover{opacity:0.88}
.aiSendBtn:active{transform:scale(0.92)}
.aiSendBtn .stopSq{width:10px;height:10px;border-radius:2px;background:currentColor}
.composerBar.aiActive .sendBtn{display:none}
.aiPlusBtn{width:32px;height:32px;border-radius:50%;display:inline-flex;align-items:center;justify-content:center;color:var(--ink-2)}
.aiPlusBtn:hover{background:var(--bg-hover);color:var(--ink)}

/* Friends button & modal */
.frBtnWrap{position:relative;flex-shrink:0}
.frBadge{display:none;position:absolute;top:2px;right:2px;min-width:16px;height:16px;padding:0 4px;border-radius:99px;background:var(--danger);color:#fff;font-size:10px;font-weight:700;align-items:center;justify-content:center;border:2px solid var(--bg-side);pointer-events:none}
.frBadge.show{display:inline-flex}
.frModal{display:none;position:fixed;inset:0;background:rgba(8,14,22,0.58);backdrop-filter:blur(4px);z-index:120;align-items:center;justify-content:center;padding:16px}
.frModal.show{display:flex}
.frCard{width:min(440px,100%);max-height:min(620px,88dvh);background:var(--bg-side);color:var(--ink);border:1px solid var(--border);border-radius:20px;box-shadow:var(--popover-shadow);display:flex;flex-direction:column;overflow:hidden;animation:popIn .16s ease-out}
.frHead{display:flex;align-items:center;justify-content:space-between;padding:14px 16px 10px;border-bottom:1px solid var(--border)}
.frHead h3{font-size:16px;font-weight:700}
.frTabs{display:grid;grid-template-columns:1fr 1fr;gap:4px;background:var(--bg-input);padding:4px;border-radius:12px;margin:12px 16px 8px;flex-shrink:0}
.frTab{height:36px;border-radius:9px;font-size:13px;font-weight:600;color:var(--ink-2);display:inline-flex;align-items:center;justify-content:center;gap:6px;transition:background .14s,color .14s}
.frTab.on{background:var(--bg-side);color:var(--accent);box-shadow:0 1px 4px rgba(15,23,42,0.10)}
.frTab .miniDot{display:none;min-width:17px;height:17px;padding:0 5px;border-radius:99px;background:var(--danger);color:#fff;font-size:10.5px;font-weight:700;align-items:center;justify-content:center}
.frTab .miniDot.show{display:inline-flex}
.frSearchBox{padding:0 16px 10px;flex-shrink:0}
.frSearchBox input{width:100%;height:40px;padding:0 14px;border:1.5px solid var(--border);border-radius:999px;background:var(--bg-input);color:var(--ink);font-size:14px;outline:none}
.frSearchBox input:focus{background:var(--bg-side);border-color:var(--accent)}
.frBody{flex:1;overflow-y:auto;padding:4px 12px 16px;display:flex;flex-direction:column;gap:4px}
.frSecLabel{font-size:11.5px;font-weight:700;color:var(--ink-3);text-transform:uppercase;letter-spacing:0.04em;padding:10px 6px 4px}
.frRow{display:flex;align-items:center;gap:10px;padding:8px 8px;border-radius:12px;transition:background .12s}
.frRow:hover{background:var(--bg-hover)}
.frInfo{flex:1;min-width:0}
.frInfo b{display:block;font-size:14px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.frInfo small{display:block;font-size:12px;color:var(--ink-2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.frActs{display:inline-flex;align-items:center;gap:5px;flex-shrink:0}
.frAct{height:30px;padding:0 12px;border-radius:999px;font-size:12px;font-weight:600;background:var(--accent);color:#fff;white-space:nowrap;transition:background .12s}
.frAct:hover{background:var(--accent-hover)}
.frAct.sec{background:var(--bg-input);color:var(--ink);border:1px solid var(--border)}
.frAct.sec:hover{background:var(--bg-hover)}
.frAct.danger{background:var(--danger-soft);color:var(--danger)}
.frEmpty{padding:26px 14px;text-align:center;color:var(--ink-2);font-size:13.5px;line-height:1.5}

/* Responsive tablet & mobile (placed LAST so source order always wins!) */
@media(max-width:1024px){
  body.canvasOpen .canvasResizer{display:none}
  .canvasPane{position:fixed;inset:0;width:100%!important;max-width:100%!important;min-width:0;border-left:0;padding:0;z-index:115;background:var(--bg-side)}
  .cvSheet{border-radius:0;border:0;box-shadow:none;height:100%}
  .cvTitleInput{max-width:180px}
}
@media(max-width:768px){
  html,body{width:100%;overflow-x:hidden}
  .side{width:100%;border-right:0;padding-top:env(safe-area-inset-top)}
  .sideTop{padding:8px 10px;height:56px;gap:6px}
  .main{display:none;width:100%;min-width:0}
  body.chatting .side{display:none}
  body.chatting .main{display:flex}
  .head{height:auto;min-height:56px;padding:calc(6px + env(safe-area-inset-top)) 6px 6px 6px;gap:6px}
  .backBtn{display:inline-flex}
  .head .iconBtn,.headTools .iconBtn{width:34px;height:34px}
  .avatar.sm{width:36px;height:36px;font-size:14px}
  .peerNameRow b{font-size:14.5px}
  .peerSt{font-size:11.5px}
  .aiTools{gap:2px;margin-right:0}
  .pillBtn{width:34px;height:34px;padding:0;justify-content:center;border-radius:50%}
  .pillBtn .lbl{display:none}
  .connBadge{font-size:10.5px;padding:3px 7px}
  .msgs{padding:10px 8px 14px}
  .bubble{max-width:88%;font-size:14.5px}
  .bubble.wide{max-width:94%}
  .bubble .msgimg{max-width:100%;max-height:280px}
  .canvasCard{gap:8px;padding:9px 10px}
  .ccIcon{width:34px;height:34px}
  .ccOpen{padding:0 10px;height:28px;font-size:11.5px}
  .composerDock{padding:4px 8px calc(8px + env(safe-area-inset-bottom))}
  .composerBar{gap:6px}
  .composerPill textarea,.searchWrap input,.chatSearch input,.field{font-size:16px}
  .composerPill.aiMode{padding:8px 10px 7px;border-radius:20px}
  .composerPill.aiMode textarea{font-size:16px;padding:2px 4px 4px}
  .aiCompRow{gap:4px}
  .aiCanvasToggle{height:30px;padding:0 9px;font-size:12.5px}
  .aiModelBtn{height:30px;padding:0 8px;font-size:12.5px}
  .sendBtn{width:42px;height:42px}
  .toolsPopover{right:0;left:0;width:auto;bottom:56px}
  .toolsGrid{grid-template-columns:repeat(4,1fr)!important;gap:5px}
  .toolCard{padding:8px 4px;font-size:11px}
  .emojiBar button{width:32px;height:32px;font-size:18px}
  .threadDrawer{position:fixed;top:calc(58px + env(safe-area-inset-top));left:8px;right:8px;width:auto;max-height:68dvh}
  .msgActions{position:static;opacity:1;pointer-events:auto;transform:none;box-shadow:none;background:transparent;border:0;padding:2px 0 0;justify-content:flex-end}
  .msgRow.theirs .msgActions{justify-content:flex-start}
  .msgActions button{height:24px;padding:0 7px;font-size:11px;background:rgba(var(--accent-rgb),0.08);color:var(--ink-2)}
  /* Clean 2-row Canvas header on phones so NOTHING gets clipped! */
  .cvHead{height:auto;flex-wrap:wrap;padding:calc(8px + env(safe-area-inset-top)) 10px 8px 12px;gap:6px 8px}
  .cvDocMeta{flex:1 1 calc(100% - 120px);min-width:0;order:1}
  .cvTitleInput{max-width:100%;font-size:14px;padding:3px 4px}
  .cvActionsRow{order:2;gap:2px}
  #cvUndoBtn,#cvRedoBtn,#cvShareBtn,#cvFullBtn{display:none}
  .cvTabs{order:3;width:100%;justify-content:stretch;padding:3px}
  .cvTabs .cvTab{flex:1;justify-content:center;height:30px;font-size:12.5px}
  .cvExportBtn{height:30px;padding:0 9px;font-size:12px}
  .cvMenu{right:0;min-width:185px}
  .cvPreviewStage.mobile{padding:0}
  .cvPreviewStage.mobile .cvFrameWrap{width:100%;height:100%;max-height:none;border-radius:0;border:0;box-shadow:none}
  .ceGutter{width:38px;font-size:12px;padding:12px 6px 12px 2px}
  .ceStage{left:38px}
  .ceHighlight,.ceInput{font-size:12px;padding:12px 10px}
  .cvConsoleDrawer{height:150px}
  .scrollDownBtn{right:12px;bottom:10px;width:38px;height:38px}
  .popover{left:0;max-width:calc(100vw - 20px)}
  .cvSideToggle{display:none!important}
}
</style>
</head>
<body>

<div id="auth">
  <div class="card">
    <div class="brandIcon" aria-hidden="true">
      <svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 11.5a8.38 8.38 0 0 1-.9 3.8 8.5 8.5 0 0 1-7.6 4.7 8.38 8.38 0 0 1-3.8-.9L3 21l1.9-5.7a8.38 8.38 0 0 1-.9-3.8 8.5 8.5 0 0 1 4.7-7.6 8.38 8.38 0 0 1 3.8-.9h.5a8.48 8.48 0 0 1 8 8v.5z"/></svg>
    </div>
    <h1>Laiber Chat</h1>
    <div class="sub">Nhắn tin nhanh gọn cùng bạn bè &amp; trợ lý AI</div>
    <div class="tabs">
      <button type="button" id="tabLogin" class="on">Đăng nhập</button>
      <button type="button" id="tabReg">Đăng ký</button>
    </div>
    <input id="displayName" class="field" placeholder="Tên hiển thị (vd: Minh)" maxlength="40" style="display:none" autocomplete="name">
    <input id="username" class="field" placeholder="Tên đăng nhập (a-z, 0-9, _)" maxlength="24" autocomplete="username" autocapitalize="none">
    <input id="password" class="field" type="password" placeholder="Mật khẩu (ít nhất 6 ký tự)" maxlength="72" autocomplete="current-password">
    <div class="err" id="authErr"></div>
    <button type="button" class="big" id="authBtn">Đăng nhập</button>
    <div class="note">Mật khẩu được mã hoá một chiều (PBKDF2) trước khi lưu.<br>Không dùng mật khẩu của tài khoản quan trọng khác.</div>
  </div>
</div>

<div id="app">
  <div class="layout">
    <aside class="side">
      <div class="sideTop">
        <div class="menuWrap">
          <button type="button" class="iconBtn" id="menuBtn" aria-label="Menu" title="Menu">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="4" y1="7" x2="20" y2="7"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="17" x2="20" y2="17"/></svg>
          </button>
          <div class="popover" id="sideMenu" role="menu">
            <div class="popHead">
              <div class="avatar sm" id="myAvatar">?</div>
              <div style="min-width:0"><b id="myName"></b><small id="myHandle"></small></div>
            </div>
            <button type="button" class="popItem" id="menuThemeBtn">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>
              <span id="menuThemeLabel">Chế độ tối</span>
            </button>
            <button type="button" class="popItem danger" id="logoutBtn">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>
              <span>Đăng xuất</span>
            </button>
          </div>
        </div>
        <div class="searchWrap">
          <svg class="sIcon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
          <input id="search" placeholder="Tìm kiếm" autocomplete="off">
          <button type="button" class="searchClear" id="searchClear" aria-label="Xoá tìm kiếm">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
          </button>
        </div>
        <div class="frBtnWrap">
          <button type="button" class="iconBtn" id="friendsBtn" title="Kết bạn & Lời mời" aria-label="Kết bạn">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="8.5" cy="7" r="4"/><line x1="20" y1="8" x2="20" y2="14"/><line x1="23" y1="11" x2="17" y2="11"/></svg>
          </button>
          <span class="frBadge" id="friendBadge">0</span>
        </div>
      </div>
      <div class="users" id="users"></div>
    </aside>

    <section class="main" id="main">
      <div class="dropHint" id="dropHint">Thả ảnh hoặc tệp vào đây để gửi</div>
      <div class="placeholder" id="placeholder">
        <div class="placeholderPill">Chọn một cuộc trò chuyện để bắt đầu</div>
        <div class="placeholderSub">Nhắn với tài khoản hỗ trợ có tích xanh, hoặc bấm biểu tượng <b>Thêm bạn</b> phía trên để kết bạn và nhắn tin.</div>
      </div>
      <div id="chatView">
        <header class="head">
          <button type="button" class="iconBtn cvSideToggle" id="cvSideToggle" title="Mở danh sách chat" aria-label="Danh sách chat"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="4" y1="7" x2="20" y2="7"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="17" x2="20" y2="17"/></svg></button><button type="button" class="iconBtn backBtn" id="backBtn" aria-label="Quay lại">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><polyline points="15 18 9 12 15 6"/></svg>
          </button>
          <div class="avatar sm" id="peerAvatar">?</div>
          <div class="peerInfo">
            <div class="peerNameRow"><b id="peerName"></b><span id="peerAiTick" style="display:none"></span></div>
            <div class="peerSt" id="peerStatus"></div>
          </div>
          <span class="connBadge" id="connPill"></span>
          <div class="aiTools" id="aiTools">
            <button type="button" class="pillBtn" id="newChatBtn" title="Cuộc trò chuyện AI mới" aria-label="Chat mới">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>
              <span class="lbl">Chat mới</span>
            </button>
            <div class="threadWrap">
              <button type="button" class="iconBtn" id="historyBtn" title="Lịch sử chat AI" aria-label="Lịch sử chat AI">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15 14"/></svg>
              </button>
              <div class="threadDrawer" id="threadDrawer">
                <div class="tdHead">
                  <span>Lịch sử chat AI</span>
                  <button type="button" class="pillBtn" id="tdNewBtn" style="height:28px;font-size:11.5px">+ Mới</button>
                </div>
                <div class="tdList" id="tdList"></div>
              </div>
            </div>
          </div>
          <div class="headTools">
            <button type="button" class="iconBtn" id="chatSearchBtn" title="Tìm trong tin nhắn" aria-label="Tìm trong tin nhắn">
              <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
            </button>
            <button type="button" class="iconBtn" id="themeBtn" title="Đổi giao diện sáng/tối" aria-label="Đổi giao diện sáng/tối"></button>
          </div>
        </header>

        <div class="chatSearch" id="chatSearch">
          <input id="chatSearchInput" placeholder="Tìm trong tin nhắn đã tải…">
          <button type="button" class="btnSm" id="chatSearchGo">Tìm</button>
          <button type="button" class="iconBtn" id="chatSearchClose" aria-label="Đóng tìm kiếm">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
          </button>
        </div>

        <div class="msgsWrap">
          <div class="msgs" id="msgs"><div class="msgsInner" id="msgsInner"></div></div>
          <button type="button" class="scrollDownBtn" id="newMsgBtn" aria-label="Xuống tin mới nhất" title="Xuống tin mới nhất">
            <span class="newDot"></span>
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"/></svg>
          </button>
        </div>

        <div class="composerDock">
          <div class="composerInner">
            <div class="replyBar" id="replyBar">
              <div class="rLine"></div>
              <div class="rBody"><b>Trả lời tin nhắn</b><span id="replyText"></span></div>
              <button type="button" class="iconBtn" id="replyCancel" aria-label="Huỷ trả lời">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
              </button>
            </div>

            <div class="mdLivePrev" id="mdLivePrev"><div class="mdLiveHead"><span>Xem trước Markdown (sẽ hiển thị đẹp khi gửi)</span><button type="button" id="mdLiveHide">Ẩn</button></div><div id="mdLiveBody"></div></div>
            <div class="previewTray" id="previewTray" aria-label="Tệp sắp gửi"></div>

            <div class="toolsPopover" id="toolsPopover">
              <div class="toolsGrid" style="grid-template-columns:repeat(4,1fr)"><button type="button" class="toolCard" id="popAttachBtn"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21.44 11.05l-9.19 9.19a6 6 0 0 1-8.49-8.49l9.19-9.19a4 4 0 0 1 5.66 5.66l-9.2 9.19a2 2 0 0 1-2.83-2.83l8.49-8.48"/></svg><span>Đính kèm</span></button>
                <button type="button" class="toolCard" id="codeBtn">
                  <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg>
                  <span>Code</span>
                </button>
                <button type="button" class="toolCard" id="canvasBtn">
                  <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="3"/><line x1="3" y1="9" x2="21" y2="9"/><line x1="9" y1="21" x2="9" y2="9"/></svg>
                  <span>Canvas</span>
                </button>
                <button type="button" class="toolCard" id="mdBtn">
                  <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7V4h16v3"/><path d="M9 20h6"/><path d="M12 4v16"/></svg>
                  <span>Markdown</span>
                </button>
              </div>
              <div class="emojiBar">
                <button type="button" data-emoji="😊">😊</button>
                <button type="button" data-emoji="❤️">❤️</button>
                <button type="button" data-emoji="👍">👍</button>
                <button type="button" data-emoji="😂">😂</button>
                <button type="button" data-emoji="🔥">🔥</button>
                <button type="button" data-emoji="✨">✨</button>
                <button type="button" data-emoji="🙏">🙏</button>
              </div>
            </div>

            <form class="composerBar" id="composer">
              <div class="composerPill" id="composerPill">
                <button type="button" class="iconBtn aiHide" id="attachBtn" aria-label="Đính kèm ảnh hoặc tệp" title="Đính kèm ảnh hoặc tệp">
                  <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M21.44 11.05l-9.19 9.19a6 6 0 0 1-8.49-8.49l9.19-9.19a4 4 0 0 1 5.66 5.66l-9.2 9.19a2 2 0 0 1-2.83-2.83l8.49-8.48"/></svg>
                </button>
                <input id="imageInput" type="file" multiple hidden>
                <textarea id="text" placeholder="Tin nhắn" maxlength="20000" rows="1"></textarea>
                <span class="charCount aiHide" id="charCount">0/20000</span>
                <button type="button" class="iconBtn aiHide" id="toolsBtn" aria-label="Công cụ & emoji" title="Code, Canvas, Markdown & Emoji">
                  <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M8 14s1.5 2 4 2 4-2 4-2"/><line x1="9" y1="9" x2="9.01" y2="9"/><line x1="15" y1="9" x2="15.01" y2="9"/></svg>
                </button>
                <div class="aiCompRow" id="aiCompRow">
                  <button type="button" class="aiPlusBtn" id="aiPlusBtn" title="Đính kèm / Công cụ" aria-label="Thêm">
                    <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>
                  </button>
                  <button type="button" class="aiCanvasToggle" id="aiCanvasToggle" title="Bật/tắt chế độ Canvas">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="3"/><line x1="9" y1="3" x2="9" y2="21"/></svg>
                    <span>Canvas</span>
                  </button>
                  <div class="aiModelWrap">
                    <button type="button" class="aiModelBtn" id="aiModelBtn">
                      <span id="aiModelLabel">LAI</span>
                      <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"/></svg>
                    </button>
                    <div class="aiModelMenu" id="aiModelMenu">
                      <button type="button" class="on" data-model="LAI">LAI (Tự động) ✓</button>
                      <button type="button" data-model="Flash">Flash (Nhanh)</button>
                      <button type="button" data-model="Pro">Pro (Sâu hơn)</button>
                    </div>
                  </div>
                  <button type="button" class="aiSendBtn" id="aiSendBtn" title="Gửi">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="19" x2="12" y2="5"/><polyline points="5 12 12 5 19 12"/></svg>
                  </button>
                </div>
              </div>
              <button type="submit" class="sendBtn" id="sendBtn" aria-label="Gửi tin nhắn" title="Gửi">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg>
              </button>
            </form>
          </div>
        </div>
      </div>
    </section>

    <div class="canvasResizer" id="canvasResizer" title="Kéo để chỉnh kích thước Canvas"></div>

    <aside class="canvasPane" id="canvasPane" aria-label="Gemini Canvas">
      <div class="cvSheet">
        <div class="cvHead">
          <div class="cvDocMeta">
            <span class="cvDots" id="cvDots" aria-hidden="true"><span></span><span></span></span>
            <input class="cvTitleInput" id="cvTitleInput" value="Canvas" aria-label="Tên Canvas" title="Bấm để đổi tên">
          </div>
          <div class="cvTabs" role="tablist" aria-label="Chế độ xem Canvas">
            <button type="button" class="cvTab on" data-cvtab="preview">Preview</button>
            <button type="button" class="cvTab" data-cvtab="code">Code</button>
          </div>
          <div class="cvActionsRow">
            <button type="button" class="cvIconBtn" id="cvRunBtn" title="Tải lại / Chạy lại">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 16h5v5"/></svg>
            </button>
            <button type="button" class="cvIconBtn" id="cvUndoBtn" title="Hoàn tác" disabled>
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M9 14L4 9l5-5"/><path d="M4 9h10.5a5.5 5.5 0 0 1 0 11H11"/></svg>
            </button>
            <button type="button" class="cvIconBtn" id="cvRedoBtn" title="Làm lại" disabled>
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M15 14l5-5-5-5"/><path d="M20 9H9.5a5.5 5.5 0 0 0 0 11H13"/></svg>
            </button>
            <div class="cvExportWrap">
              <button type="button" class="cvExportBtn" id="cvExportBtn" title="Xuất & Tuỳ chọn">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>
                <span>Xuất</span>
                <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"/></svg>
              </button>
              <div class="cvMenu" id="cvMenu">
                <button type="button" id="cvVpToggle">📱 Khung Mobile</button>
                <button type="button" id="cvConsoleBtn">>_ Console <span class="cvErrDot" id="cvErrDot" style="margin-left:auto">0</span></button>
                <hr>
                <button type="button" id="cvCopyBtn">⧉ Copy code</button>
                <button type="button" id="cvDownloadBtn">↓ Tải file</button>
                <button type="button" id="cvNewTabBtn">↗ Mở tab mới</button>
                <hr>
                <button type="button" id="cvModeSwitch" style="display:none"></button>
                <select class="cvVerSel" id="cvVerSel" style="width:100%;margin-top:2px" title="Phiên bản"><option value="0">v1</option></select>
              </div>
            </div>
            <button type="button" class="cvIconBtn" id="cvShareBtn" title="Sao chép nhanh">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/></svg>
            </button>
            <button type="button" class="cvIconBtn" id="cvFullBtn" title="Toàn màn hình">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M8 3H5a2 2 0 0 0-2 2v3m18 0V5a2 2 0 0 0-2-2h-3m0 18h3a2 2 0 0 0 2-2v-3M3 16v3a2 2 0 0 0 2 2h3"/></svg>
            </button>
            <button type="button" class="cvIconBtn" id="cvCloseBtn" title="Đóng Canvas">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
            </button>
          </div>
        </div>

        <div class="cvSubBar" aria-hidden="true">
          <span class="cvBadge" id="cvLangBadge">HTML</span>
          <span id="cvLineInfo">0 dòng</span>
          <label class="cvToggle"><input type="checkbox" id="cvAutoRun" checked> Tự chạy</label>
          <span class="spacer"></span>
          <div class="cvVpBtns" id="cvVpBtns"><button type="button" class="cvVpBtn on" data-vp="desktop">Desktop</button><button type="button" class="cvVpBtn" data-vp="mobile">Mobile</button></div>
        </div>

        <div class="cvBody cvPaneMode-preview" id="cvBody">
          <div class="cvAmbient" id="cvAmbient">
            <span class="aiSpinner" style="width:28px;height:28px"></span>
            <span id="cvAmbientText">Đang xây dựng trong Canvas…</span>
          </div>
          <div class="cvPreviewStage" id="cvPreviewStage">
            <div class="cvFrameWrap">
              <iframe class="cvFrame" id="cvFrame" sandbox="allow-scripts allow-forms allow-modals allow-popups allow-downloads" title="Live Code Preview"></iframe>
            </div>
            <div class="cvDocPaper" id="cvDocPaper"><div class="rich" id="cvDocRich"></div></div>
          </div>

          <div class="cvEditorWrap">
            <div class="ceGutter" id="ceGutter">1</div>
            <div class="ceStage">
              <pre class="ceHighlight" id="ceHighlight" aria-hidden="true"><code id="ceCode"></code></pre>
              <textarea class="ceInput" id="cvEditor" spellcheck="false" wrap="off" aria-label="Trình sửa code"></textarea>
            </div>
          </div>

          <div class="cvConsoleDrawer" id="cvConsoleDrawer">
            <div class="cvConHead">
              <span>CONSOLE</span>
              <span class="spacer"></span>
              <button type="button" id="cvConClear">Xoá log</button>
              <button type="button" id="cvConClose">Ẩn</button>
            </div>
            <div class="cvConsole" id="cvConsole"><div class="logEmpty">Chưa có log hoặc lỗi nào.</div></div>
          </div>
        </div>
        <div class="cvQuickBar" id="cvQuickBar"></div>
      </div>
    </aside>
  </div>
</div>

<div class="frModal" id="friendsModal" role="dialog" aria-label="Bạn bè và kết bạn">
  <div class="frCard">
    <div class="frHead">
      <h3>Bạn bè</h3>
      <button type="button" class="iconBtn" id="friendsClose" aria-label="Đóng">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>
    <div class="frTabs">
      <button type="button" class="frTab on" data-frtab="search">Tìm bạn</button>
      <button type="button" class="frTab" data-frtab="list">Lời mời &amp; Bạn bè <span class="miniDot" id="frTabDot">0</span></button>
    </div>
    <div class="frSearchBox" id="frSearchBox">
      <input id="frSearchInput" placeholder="Nhập @username hoặc tên (tối thiểu 2 ký tự)…" autocomplete="off">
    </div>
    <div class="frBody" id="frBody"><div class="frEmpty">Nhập tên đăng nhập hoặc tên hiển thị để tìm và gửi lời mời kết bạn.</div></div>
  </div>
</div>
<div class="toast" id="toast" role="status"></div>
<div class="modal" id="previewModal" role="dialog" aria-label="Xem trước">
  <div class="modalBar">
    <b id="previewTitle">Xem trước</b>
    <button type="button" id="previewCopy">Sao chép</button>
    <button type="button" id="previewClose">Đóng</button>
  </div>
  <iframe id="previewFrame" sandbox="allow-scripts allow-forms allow-modals allow-popups allow-downloads" title="Canvas preview"></iframe>
  <pre id="previewText" style="display:none"></pre>
</div>
<div class="lightbox" id="lightbox" role="dialog" aria-label="Xem ảnh lớn">
  <button id="lightboxClose" type="button" aria-label="Đóng ảnh">
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
  </button>
  <img id="lightboxImg" alt="Ảnh trong cuộc trò chuyện">
</div>

<script>
var mode="login",me=null,peer=null,lastId=0,pollTimer=null,usersCache=[],readUpTo=0,sendQueue=Promise.resolve(),lastSubmitText="",lastSubmitAt=0,authBusy=false,pendingImages=[],pendingFiles=[],previewCopyText="",ws=null,wsOpen=false,wsRetry=0,wsTimer=null,usersLoadTimer=null,chatCache={},firstId=0,hasMore=false,loadingOlder=false,replyTo=null,typingTimer=0,lastTypingSent=0,aiWaitTimer=null,aiTickTimer=null,aiWaitStart=0,activeThreadId="default",aiThreads=[],cvLang="html",cvTitle="Canvas",cvErrCount=0,cvVersions=[],cvVerIdx=-1,cvLogs=[],cvAutoTimer=null,cvActiveKey="",pinned={};
var SVG_SEND='<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg>';
var SVG_TRASH='<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/></svg>';
try{pinned=JSON.parse(localStorage.getItem("lc_pinned")||"{}")}catch(e){}
function $(id){return document.getElementById(id)}
function esc(s){return String(s).replace(/[&<>"']/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]})}
function initials(n){return (n||"?").trim().charAt(0).toUpperCase()}

var LAIBER_AVATAR="data:image/jpeg;base64,/9j/4AAQSkZJRgABAQEAYABgAAD/2wBDAAUEBAQEAwUEBAQGBQUGCA0ICAcHCBALDAkNExAUExIQEhIUFx0ZFBYcFhISGiMaHB4fISEhFBkkJyQgJh0gISD/2wBDAQUGBggHCA8ICA8gFRIVICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICD/wAARCACgAKADASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwD6cY9OB0Hb2pMn0H5ClYcj6D+VJius4AyfQfkKNx9B+QoxRQAhY+g/IUbj6D8hS4pMUAJk+g/IUbjnoPypcUmKAELH0H5Ck3ew/IUuKCKAG5PoPyFISfQfkKXFGKYDST6D8qaSfQflT8ZppFUA3cfQfkKQk+g/IUtJimIQk+g/IU0k+g/IU4immkA0k+35U3J56dD2pxFJj+RoA1G6/gP5UmKew5/AfypKguw3FGKdijFAWGYNGKkxRigLEeDRipMUfWgLEeKTFJJPBGwV5AGPQDk/pVdtStFlEYZjnuBxTsToWNtJiqo1WyaXYHbpndt4x9alivLSdykU6Mw7ZwaLMV0PIpMVLjjNIRQMiK0wipiKYRTuBERSEVIQaaaYEZFJjn8DT8UmOfwNMRqsOfwH8qTFSMOR9B/KkArI0GYoxUmKXFAEe2l21JjiuW8QeJItMVwxwg4IXlm9f896qMXJ2REpqKvI1L7VLe0tzIro2Dt3E8D/ABrjb3xX/aDeRpzi4nBKeWeMEDO7HTHP6Gs02d7rcj3Ml7LBZuDGsQTaJUzkZB6dBitqC1hgJZYkQgYyAAfpmuyFJR1Z5860p6LRGFfL4j1XS1dpxYTqoDYb7x5BPHQYxTbzSry5+z3Zv9s8cqykIP3eQcgY9K3bhxs56N0qm0u77hBGcZIwBzWqStoYtu+rMq60i4fVbSeC/dXjVg/m8hsqQWx685H0pIv7Rh1icm5L2u0YBbGCDzkd8jp9TV+aU/aHJOSAMEn1rOuLry0ZdwZn7D9PrVcie4udrYk0TxZeo90HYW8UTsCHy3THOOgznjHoa7TRvFVhqVurTSJC5OA/Ox/xPT6GvObxPPsns3QEScYXg/X61VujcWp0+xt5pjCMI5VQ21QoA4HHQAY9TzWM6SeptTrtaHuJFMK1wvh3xeqX0OkahcxvlcDsYsDv6r2zXekAjI6GuOUXF2Z3xkpK6ISKaRUxFMK0iiIimgfyNSkcU3HP4H+VUmBqsOfwH8qSnHr+A/lSVmWHSilFRzzJb28k8n3UUsaAMjXtREFs8ELgzYyU3Bd3ouTwM15/p0V1rEkGrX5AVWdooivIJOOT6Z9f0qXWpF1nXYViZmjSQm4iKEqeO7Z/DGPzrYjCRR7I1AQcBVwPyrvpw5UeXVqOcvIm3KODjPpUEk3VRtOPfOD6YqKS4EUZZiQSfTms2W9UIVYFWJwAD69s1qkZNk1xcbZNm0sVHJHv2qpIxRRG7cr79Oeaha42DYxDtgYIbj2qq8xdSJJPkQcn+8fT9KtIzbH3c4MZRGBIJOScA96pzSM235l3A8HH+e9MnkMyKrKwzjt19qqyzpLkNlRDlS5OB1/nVJEk/mmGZXZySFzgfzqo8+11kZ23DsO/1qtJdu1s28NG27Kjpx0H1qv5jMqRg7gW5z3x3NOwrkiXa6fM0kNv5rzyfeYD7x46/n14Ga9U8Ea4Z7GPTL1/33zGA5yGUHlQe+P5V5VIySHGFIA575781L4d1G5h1MXzTfvbSQtHA/AbH3QDnJz06CuWrC60OyjU5XqfQRFMNMsbyLUdOt76HIjnjEig9RntUprgPS8yI0mOv0P8qeRSAcn6GmI0GPP4D+VAxQ3X8B/KkFSWPrG8R3gs9IckDDZySM4AGf8ACtgVyHje+ksrRX8svGibiu3IJz3GORx0q6avJIzqy5YNnKaHHE4n1K3LKk7j5HYt06nkZ5NaEkpIcKO/UGqmmiE6VDLH+7WUbwuMAZOeg7e1MurpSuxGUL3r07Hj3M3V7+KOF2nkAA65bsO1ebap8S7TT/ssmoWl3bWl0x8i7aMiOQDgsvqBXQeNNNutX8OX8Fj/AK4wuikEkk9wK+ZPEWo+IdXktE1bUlmi0+MQRBvlEar229jxXLia86TSgjuwmGhWUnUZ9bWE8F5paXlvIlwJV3RsCMY7HPpzUk5IGHII3cHpXKfCCK8j+Gts97C0RMkjx+YMbYy2V4/Wunu2VYpJViLEnGGHP4+g+tdcHzJNnDUjyyaRUeSR3V3GDn5E6AL7Vz+r6lb2drJNcFY1iBJySBnua3JC5jbdt49unQj/APVXnPxCstQm8O/a7aMk27pKqou7dht33e/rj2pzk4xbQU4qUlFvcrv8RLSHVo7PVLW4sGkUMhuISmQfutjqAc131vzbrMVLq6/Lt5H+eRXzDqmq63rPieTXtZvlvLmZstIT14xgDsPavePBE8j+ErVr8uZY02qjHnbngflXFhq86jamjvxmGhSSlBm8rCRLhjJxj06+9Z0qrDqkN1JKBCRsO7IweoPBHP14q7JIXQrwQQPlxxms7VJEjsluJBxG6uMYOTnHQ9a7JI4IvU998Aai194feBsFbWTZGwHVCNw/ma6w15t8LrqaR7uIRuluYEcq4wVkyc/iQa9KIzXmTVpM9em7wRGRSdz9DTjSdz9D/KoKLbHkfQUoNNbqPoP5UUFjxXG+NzeJHG9qpd2XagWQIQec8kjHFdiK5nxjazy6cJrZ1WQAoA2cEkg/41dPSSMqusHY5KC5WTToZFHlsUGEHP4fzrRstOtJ1Dzxxlyof5xkKCeBt7kgHk1hWcTLYhriQSyIdoIUrkdjg9Kvx6s1pB5UyO6opQPERkE88g4zj61rjI1ZUrUd/wBCMsnQhXviNul9VcuXmm2krEeUgCgkFECN14AxgfnXnmpeF/CuoanPd32i2gvbZyjPsGSw/i9+Oa6S88UWxUjTLG7vbkHKxyRiOMn/AGiSSR7AVzwt5Gs5G1CQSX1xKZ5mXjcx64HYdhXJl9OupP2t7eZ6Ob1cLKEfYtc3l2LNrrFjLaulq6MkHyEIQdpH8PHf2qFrl3+eVcHPCdN3+H1rm7m0vNDvjqthbGbSNgN3pkU+1w+DmeMEYLYxuUEbuv0sWHiXR9XjhNnewfaJjsW3kfZJFxnDK2CPX0969lSWzPnJU5W5o6mlNL8rMjAgH7oHAPuazJb2zjmRJZIxJI3lxiRsfMfT+n0qnqniHTLG1kNxqNvGquY2QSAyMcdEUHLcd+nvVDTba61XVF1KSLGkxET28M7jeG7SuF6HaDtUk7d2Tz1TmtlqONJ25paI0T4D8N6jrqkabBDdTOD5u3G0AZZseuB+ddta6NpFlboltZwjaoJMy+axHvk4H4Cuf897e5j1C2RFmQ7hv5zwQVI9Dn9at/8ACQWSRMLqO4t5wDlTF5q9eMEY4+orx8wp13Jeyvby7n0uTVsIoP27XN59husafaG3ku0gjgmhXf8AuvlRlzzwT15HNcprMiDSpWdQQoGB/L6VranrX2+JrO1ikEb482aRQpYDB2qB0GcZyTWDrErrp8EI4EzqjNjdt554HWuzBRqxpfvdzzM0qYeeIvh9uttrnr/woFw87ysAsa2u1grhhu3DHI68d69VNedfCqwkh066vGkVlKpAqjtjLHr06ivRjWVR+8OirQRGaTv+BpaQd/oazNC0ev4D+VAFKev4D+VFIoUVR1e1W70uVGJBQbwQPTr+mav0v16U07O4mrqzPE4ms9N1J7KW8aaaUBlVm4Le3px2qWVv3jsN27+LJrU8aaWumXM13a2h3MFaNlHUZ+7+Z/lWGk7XNsPMjMLqxDrkMM47EHnvXqU5KSueJVi4uxFJLtZcFdzNk4XH41nHBmaf7x5O3HJ9KtyYRmfaOO+c4+marDERZ9oxweGzW9jC44RBh5k5jUoCWVe3f8e1Yuo2Gm6xcrdanY29zJGgCrcRq5HpnP8AKtC4uDJudG2Y6Ajgf4mqhCou+QY5Hf8AzzScU9ylUcdijZ+H9IsTcyWdnFbxTYV1ijC5GOnA4HsOver29okCwIoU8BemPyp0kwRSzsNvXYOf5VVZ28wOfukfXNCilsOU5S3Y2V1KGRcyOpA+YjGfSoGLSKXckuzYB7nn+VMJ29Pl6t6AD/8AXUSuz8BwV6ex9hTsRcekeVVue+QP8KzJY1v/ABJFBu329suWKtgI3cnjn6cVYv702MSiNDJM52RxrjkkV1Hwv8LJfakj3sYmgC+bKcAcbshSe+T2PYGsqklFG1KLk0e1eEtKTSPDNvCCS83+kOSMHLc4/AYFbZphcAYHAphkrym7u57aSSsh5pM8/gaYXoDjJ+hpBcvt1H0H8qKG6/gKSkMcPelplLQMq6nYx6lp0to+AWGVYjODXkGt6Tf6VqM99dkgRbdkMZBBU9eMc57H+te0kgVmatplhq0Hl3sQYgHaw6j29x7VtSqcj8jnrUlNabniqXCXULGNSGOG2sCCAeh57VXmkEcmAM4P5VteIvDF/b3CPv8As8CN88qNxJ6cnpzjr2HFclJLfpdGB4jLFDgPIDgtnPIHfoa9SE1JXPGqQcXaxYklAiy67WXIGev51XJKx5HYn8P8ai/tKyuXYxTZ2fKd2e319M0x7qHd53mI4B4GcDPetDF3JHJEecYz8xzgmqoYMSckg89MAD0ps95bQhZpZUUHpuIHWqUuq2cUuXkHzcAf40wTZZPJIxg5zz2qvdX9vZjczMc9EUZxjr9B71nyXl5dxt9ii+8WCPnpjGeO3UfhWro3h2e8miu41dwePMkb5UB4YEj73cYHUdaylNJaG0Kbk9SHQdCvdf1ETmF55GJZIpSAqrng+wHfP4da+hNEt7XRdJhsodu5RmRwMb29f8PauK022t9JjdbRcO+N7nqcdB7D2q9/aM+fvV59WfPp0PUo01DXqdub5T/FSfbF9a4pdSmJxyTVyG8lbGQawsdFzqxdA96kWcE9exrAildsVeiZj+RosO51zDkfQfypMU5uv4D+VJxUGgmOKSnU00CENQSxFhwamPFNJNUhMwb/AEu5uI2VHVgwxhuhrz3VfCniCKVm0+2hZTn5AQB+vSvXDk0wrntWsajRjOmpbnzheaB4qS0e2m8IPIoB2vDMp6nJwO2TWLdaLqv2KNG8D6srrtDEKjfdwOgbuBX1MYlPVRTTBEeqD8q19szH6sj5KuNK1USIY/BGsOPmyrxIBhs8YLY78elSRaN4nZyIPB88SMoU+dIOcHIJx6EV9Xm3hP8AyzH5U37NB/zzFHtWCoJHzjpnhbXyS11phwxBKE4X8h1/Gu0s9H1sIq+QI1AwFA4Feti3hH/LMU8RR/3BWbqXNVSsebxaDqLAbzj6VoReHpf4yTXdeWn92l8tPSo5i1E5KLQgo5WrcelBf4a6QIvoKNi+lTzFJGKlht6LU6WuO3Y1p7B6UBRn8DSuOxebr+A/lSUrAk9ug7+1Nx7j86ksKDRg+o/OjB9vzoAaRTSKfg+35igj3H50CIiKaVqUj6fnSFfp+YphYiK0m2pSp9vzpu0+350BYjxxSYqTafUfmKNp9vzoFYi20YqTYfb86Tb9PzoCw2lpdp9vzowfb86ACilx7j86TB9R+dAwozz+Bowfb86Qg57dD39qAP/Z";
var GRADIENTS=[
  "linear-gradient(135deg,#4ba3f5,#2374d1)",
  "linear-gradient(135deg,#38bdf8,#0284c7)",
  "linear-gradient(135deg,#34d399,#059669)",
  "linear-gradient(135deg,#fb923c,#ea580c)",
  "linear-gradient(135deg,#f472b6,#db2777)",
  "linear-gradient(135deg,#818cf8,#4f46e5)",
  "linear-gradient(135deg,#2dd4bf,#0d9488)"
];
var SVG_CHECK='<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>';
var SVG_CHECKS='<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="18 6 7 17 2 12"/><polyline points="22 10 14.5 17.5 12 15"/></svg>';
var SVG_CLOCK='<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15 14"/></svg>';
var SVG_WARN='<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>';
var SVG_VERIFIED='<svg class="aiTick" width="15" height="15" viewBox="0 0 24 24" fill="currentColor" aria-label="Trợ lý AI"><path d="M12 2l2.4 2.1 3.1-.4 1.1 2.9 2.8 1.5-.6 3.1 1.6 2.7-2.2 2.2.1 3.1-3 .8-1.8 2.6-3-.8-3 .8-1.8-2.6-3-.8.1-3.1-2.2-2.2 1.6-2.7-.6-3.1 2.8-1.5 1.1-2.9 3.1.4L12 2zm-1.2 13.6l5.4-5.4-1.4-1.4-4 4-1.9-1.9-1.4 1.4 3.3 3.3z"/></svg>';
var SVG_SUN='<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32l1.41 1.41M2 12h2m16 0h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>';
var SVG_MOON='<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';
var SVG_PIN='<svg class="pinIcon" width="13" height="13" viewBox="0 0 24 24" fill="currentColor"><path d="M16 3l5 5-2 2-3-1-4 4 1 5-2 2-4-5-4 4-1-1 4-4-5-4 2-2 5 1 4-4-1-3 2-2z"/></svg>';

function hashId(u){var s=String(u.username||u.id||"0"),h=0;for(var i=0;i<s.length;i++)h=(h*31+s.charCodeAt(i))>>>0;return h}
function isStaff(u){return !!(u&&(u.is_staff||/^laiberstaff[12]$|^staff1$/i.test(u.username||"")))}
function avatarStyle(u){return isStaff(u)?"background:#e8f3fd":("background:"+GRADIENTS[hashId(u)%GRADIENTS.length])}
function avatarInner(u){return isStaff(u)?'<img src="'+LAIBER_AVATAR+'" alt="'+esc(u.display_name||"Staff")+'">':esc(initials(u.display_name))}
function setAvatar(el,u){el.setAttribute("style",avatarStyle(u));el.innerHTML=avatarInner(u)}
function fmtTime(ts){var d=new Date(ts);return d.toLocaleTimeString("vi-VN",{hour:"2-digit",minute:"2-digit"})}
function cleanPreviewText(t){
  t=String(t||"").replace(/^>\\s*↩[^\\n]*\\n+/,"").replace(/\`\`\`[\\s\\S]*?\`\`\`/g,"[Code]").replace(/[#*_\`>~]+/g,"").replace(/\\s+/g," ").trim();
  return t;
}

/* Theme */
function applyTheme(th){
  document.documentElement.setAttribute("data-theme",th);
  try{localStorage.setItem("lc_theme",th)}catch(e){}
  var dark=th==="dark";
  if($("themeBtn"))$("themeBtn").innerHTML=dark?SVG_SUN:SVG_MOON;
  if($("menuThemeLabel"))$("menuThemeLabel").textContent=dark?"Chế độ sáng":"Chế độ tối";
}
function toggleTheme(){applyTheme(document.documentElement.getAttribute("data-theme")==="dark"?"light":"dark")}
applyTheme((function(){try{return localStorage.getItem("lc_theme")||"light"}catch(e){return"light"}})());
$("themeBtn").onclick=toggleTheme;
$("menuThemeBtn").onclick=function(){toggleTheme();$("sideMenu").classList.remove("show")};

/* Menus & popovers */
$("menuBtn").onclick=function(e){e.stopPropagation();$("sideMenu").classList.toggle("show")};
$("toolsBtn").onclick=function(e){e.stopPropagation();$("toolsPopover").classList.toggle("show")};
document.addEventListener("click",function(e){
  if(!e.target.closest(".menuWrap"))$("sideMenu").classList.remove("show");
  if(!e.target.closest("#toolsPopover")&&!e.target.closest("#toolsBtn"))$("toolsPopover").classList.remove("show");
  if(!e.target.closest(".threadWrap"))$("threadDrawer").classList.remove("show");
  if(!e.target.closest(".cvExportWrap"))$("cvMenu").classList.remove("show");
  if(!e.target.closest(".aiModelWrap"))$("aiModelMenu").classList.remove("show");
});

function toast(msg){var t=$("toast");if(!t)return;t.textContent=msg;t.classList.add("show");clearTimeout(t._h);t._h=setTimeout(function(){t.classList.remove("show")},2400)}
function setConn(){
  var p=$("connPill");if(!p)return;
  var on=navigator.onLine&&wsOpen;
  if(on){p.classList.remove("show","reconn");p.textContent="";return}
  p.classList.add("show");
  if(navigator.onLine){p.classList.add("reconn");p.textContent="Đang kết nối…"}
  else{p.classList.remove("reconn");p.textContent="Mất mạng"}
}
window.addEventListener("online",function(){setConn();loadUsers(true);if(peer)loadMessages(true);if(!wsOpen)connectWs()});
window.addEventListener("offline",setConn);

async function api(path,opts){
  var r,ctl=(typeof AbortController!=="undefined")?new AbortController():null,timer=null;
  if(ctl)timer=setTimeout(function(){ctl.abort()},120000);
  try{r=await fetch(path,Object.assign({headers:{"Content-Type":"application/json"}},opts||{},ctl?{signal:ctl.signal}:{}))}
  catch(e){var ne=new Error("Mạng yếu, chưa kết nối được. Nội dung vẫn được giữ, thử lại nhé.");ne.network=true;throw ne}
  finally{if(timer)clearTimeout(timer)}
  var data={};try{data=await r.json()}catch(e){}
  if(!r.ok){var er=new Error(data.error||"Có lỗi xảy ra");er.status=r.status;throw er}
  return data;
}
function newClientId(){return "c"+Date.now().toString(36)+Math.random().toString(36).slice(2,12)}
function draftKey(){return peer?"lc_draft_"+peer.id:""}
function saveDraft(){try{if(peer)localStorage.setItem(draftKey(),$("text").value)}catch(e){}}
function clearDraft(){try{if(peer)localStorage.removeItem(draftKey())}catch(e){}}

/* Auth */
function setMode(m){
  mode=m;
  $("tabLogin").classList.toggle("on",m==="login");
  $("tabReg").classList.toggle("on",m==="register");
  $("displayName").style.display=m==="register"?"block":"none";
  $("authBtn").textContent=m==="register"?"Tạo tài khoản":"Đăng nhập";
  $("password").autocomplete=m==="register"?"new-password":"current-password";
  $("authErr").textContent="";
}
$("tabLogin").onclick=function(){setMode("login")};
$("tabReg").onclick=function(){setMode("register")};
$("authBtn").onclick=async function(){
  if(authBusy)return;authBusy=true;$("authBtn").disabled=true;
  $("authBtn").textContent=mode==="register"?"Đang tạo tài khoản…":"Đang đăng nhập…";
  $("authErr").textContent="";
  var payload={username:$("username").value.trim(),password:$("password").value,display_name:$("displayName").value.trim()};
  try{var data=await api("/api/"+mode,{method:"POST",body:JSON.stringify(payload)});enterApp(data.user)}
  catch(e){$("authErr").textContent=e.message}
  finally{authBusy=false;$("authBtn").disabled=false;$("authBtn").textContent=mode==="register"?"Tạo tài khoản":"Đăng nhập"}
};
$("password").addEventListener("keydown",function(e){if(e.key==="Enter")$("authBtn").click()});
$("username").addEventListener("keydown",function(e){if(e.key==="Enter")$("password").focus()});

function enterApp(user){
  me=user;
  $("auth").style.display="none";$("app").style.display="block";
  $("myName").textContent=user.display_name;
  $("myHandle").textContent="@"+user.username;
  setAvatar($("myAvatar"),user);
  $("users").innerHTML='<div class="skelRow"><div class="skelCirc"></div><div class="skelLines"><div class="skelLine s"></div><div class="skelLine"></div></div></div>'.repeat(4);
  loadUsers();loadFriends();connectWs();setConn();schedulePoll();
}
function schedulePoll(){
  clearInterval(pollTimer);
  var delay=document.hidden?60000:(wsOpen?30000:3000);
  pollTimer=setInterval(function(){if(document.hidden)return;loadUsers(true);if(peer)loadMessages(true)},delay);
}
document.addEventListener("visibilitychange",function(){schedulePoll();if(!document.hidden){loadUsers(true);if(peer)loadMessages(true);if(!wsOpen)connectWs()}});

/* WebSocket realtime */
function connectWs(){
  if(!me||wsOpen||(ws&&(ws.readyState===0||ws.readyState===1)))return;
  try{var proto=location.protocol==="https:"?"wss:":"ws:";ws=new WebSocket(proto+"//"+location.host+"/api/ws")}
  catch(e){scheduleWsRetry();return}
  ws.onopen=function(){wsOpen=true;wsRetry=0;schedulePoll();setConn();loadUsers(true);if(peer)loadMessages(true)};
  ws.onmessage=function(ev){
    var data=null;try{data=JSON.parse(ev.data)}catch(e){return}
    if(data.type==="ping"){try{ws.send(JSON.stringify({type:"pong"}))}catch(e){}return}
    if(data.type==="typing"&&peer&&data.from_id===peer.id){
      showPeerTyping(true);
      if(isStaff(peer))showAiThinking(true);
      clearTimeout(typingTimer);typingTimer=setTimeout(function(){showPeerTyping(false)},3500);
      return;
    }
    if(data.type==="friend_request"||data.type==="friend_accepted"){
      loadFriends();loadUsers(true);
      if(data.type==="friend_request")toast((data.from_name||"Ai đó")+" vừa gửi lời mời kết bạn");
      else toast((data.by_name||"Bạn bè")+" đã chấp nhận kết bạn!");
      return;
    }
    if(data.type==="message"||data.type==="read"){
      clearTimeout(usersLoadTimer);usersLoadTimer=setTimeout(function(){loadUsers(true)},450);
      var m=data.message||{};
      if(data.type==="message"&&peer&&(m.sender_id===peer.id||m.receiver_id===peer.id)&&m.id){
        var isAiPeer=isStaff(peer);
        if(isAiPeer&&m.thread_id&&activeThreadId!=="default"&&m.thread_id!==activeThreadId)return;
        if(m.sender_id===peer.id&&isAiPeer&&!/^⏳ Mình nhận rồi/.test(m.text||"")){
          showAiThinking(false);showPeerTyping(false);
          if(window.innerWidth>1024&&m.text){
            var cm=String(m.text).match(/\`\`\`(canvas|html|htm)[ \\t]*\\n([\\s\\S]*?)\`\`\`/i);
            if(cm)openCanvasPane(cm[2].replace(/\\n$/,""),cm[1],"Canvas · LAI","preview");
          }
          loadAiThreads();
        }
        removeAiWelcome();
        var box=$("msgs"),near=box.scrollHeight-box.scrollTop-box.clientHeight<180;
        var inner=$("msgsInner");
        var dup=(m.client_id&&inner.querySelector('[data-client-id="'+m.client_id+'"]'))||inner.querySelector('[data-id="'+m.id+'"]');
        if(!dup){
          appendBubble(m);lastId=Math.max(lastId,m.id);refreshLayout();
          if(near||m.sender_id===me.id)scrollBottom(true);
          else{$("newMsgBtn").classList.add("show","hasNew")}
        }else if(dup.dataset.state==="sending"){
          dup.dataset.id=m.id;dup.dataset.state="sent";statusText(dup);
        }
        cacheCurrent();
        setTimeout(function(){loadMessages(true)},700);
      }else if(peer&&data.type==="read"){loadMessages(true)}
    }
  };
  ws.onclose=function(){wsOpen=false;setConn();schedulePoll();scheduleWsRetry()};
  ws.onerror=function(){try{ws.close()}catch(e){}};
}
function scheduleWsRetry(){
  if(!me)return;clearTimeout(wsTimer);
  var delay=Math.min(30000,1000*Math.pow(2,Math.min(wsRetry++,5)))+Math.random()*500;
  wsTimer=setTimeout(connectWs,delay);
}
$("logoutBtn").onclick=async function(){
  if($("logoutBtn").disabled)return;$("logoutBtn").disabled=true;me=null;
  try{if(ws)ws.close()}catch(e){}
  await api("/api/logout",{method:"POST",body:"{}"}).catch(function(){});
  location.reload();
};

/* Users list */
async function loadUsers(silent){
  try{var data=await api("/api/users");usersCache=data.users;renderUsers()}
  catch(e){if(!silent)$("users").innerHTML='<div class="empty">'+esc(e.message)+'</div>'}
}
function renderUsers(){
  var q=$("search").value.trim().toLowerCase();
  $("searchClear").classList.toggle("show",!!q);
  var list=usersCache.filter(function(u){return !q||u.display_name.toLowerCase().includes(q)||u.username.toLowerCase().includes(q)})
    .sort(function(a,b){return ((pinned[b.id]?1:0)-(pinned[a.id]?1:0))||((b.last_msg_id||0)-(a.last_msg_id||0))});
  if(!list.length){$("users").innerHTML='<div class="empty">Chưa có bạn bè nào.<br>Bấm nút <b>Thêm bạn</b> phía trên để tìm <b>@username</b> và kết bạn nhé!</div>';return}
  $("users").innerHTML=list.map(function(u){
    var isAi=isStaff(u);
    var prev=u.last_text?cleanPreviewText(u.last_text):(isAi?"Trợ lý AI · sẵn sàng hỗ trợ":"@"+u.username);
    var unreadTxt=u.unread>99?"99+":String(u.unread||"");
    return '<button type="button" class="user'+(peer&&peer.id===u.id?" on":"")+'" data-id="'+u.id+'">'
      +'<div class="avatar" style="'+avatarStyle(u)+'">'+avatarInner(u)+(u.online||isAi?'<span class="dot"></span>':"")+'</div>'
      +'<div class="userBody">'
        +'<div class="userRow"><span class="userName"><span class="nm">'+esc(u.display_name)+'</span>'+(isAi?SVG_VERIFIED:"")+'</span>'+(u.last_at?'<span class="userTime">'+fmtTime(u.last_at)+'</span>':"")+'</div>'
        +'<div class="userRow"><span class="userLast">'+esc(prev)+'</span><span class="userMeta">'+(pinned[u.id]?SVG_PIN:"")+(u.unread?'<span class="badge" aria-label="'+u.unread+' tin chưa đọc">'+unreadTxt+'</span>':"")+'</span></div>'
      +'</div></button>';
  }).join("");
  Array.prototype.forEach.call(document.querySelectorAll(".user"),function(el){
    el.onclick=function(){var u=usersCache.find(function(x){return x.id==el.dataset.id});if(u)openChat(u)};
    el.ondblclick=function(ev){
      ev.preventDefault();var id=el.dataset.id;pinned[id]=!pinned[id];
      try{localStorage.setItem("lc_pinned",JSON.stringify(pinned))}catch(e){}
      renderUsers();toast(pinned[id]?"Đã ghim cuộc trò chuyện":"Đã bỏ ghim");
    };
  });
}
$("search").addEventListener("input",renderUsers);
$("searchClear").onclick=function(){$("search").value="";renderUsers();$("search").focus()};

/* Gemini Canvas Workspace Engine */
function langExt(lang){
  lang=(lang||"txt").toLowerCase();
  return {canvas:"html",html:"html",htm:"html",svg:"svg",js:"js",javascript:"js",ts:"ts",typescript:"ts",py:"py",python:"py",css:"css",json:"json",sql:"sql",md:"md",markdown:"md",doc:"md",sh:"sh",bash:"sh",java:"java",cpp:"cpp",c:"c",php:"php",go:"go",rs:"rs"}[lang]||"txt";
}
function isPreviewableLang(lang){
  lang=(lang||"").toLowerCase();
  return ["canvas","html","htm","svg","js","javascript","css","md","markdown","doc"].indexOf(lang)>=0;
}
function isDocLang(lang){
  lang=(lang||"").toLowerCase();
  return ["md","markdown","doc"].indexOf(lang)>=0;
}
function detectArtifactTitle(code,lang){
  code=String(code||"");
  var tm=code.match(/<title[^>]*>([^<]{2,60})<\\/title>/i);
  if(tm)return tm[1].trim();
  var hm=code.match(/<h1[^>]*>([^<]{2,60})<\\/h1>/i);
  if(hm)return hm[1].trim();
  var mdh=code.match(/^#\\s+(.{2,60})$/m);
  if(mdh)return mdh[1].trim();
  var cm=code.match(/^(?:\\/\\/|#|<!--)\\s*(.{3,50})/m);
  if(cm)return cm[1].replace(/-->/g,"").trim();
  return (isDocLang(lang)?"Tài liệu mới":(lang==="canvas"||lang==="html"?"Ứng dụng Canvas":"File code"))+"."+langExt(lang);
}
function buildPreviewDoc(code,lang){
  lang=(lang||"html").toLowerCase();
  code=String(code||"").trim();
  var shim='(function(){'
    +'try{var _t="__lc_t";window.localStorage.setItem(_t,"1");window.localStorage.removeItem(_t)}catch(e){'
      +'var mk=function(){var d={};return{getItem:function(k){return Object.prototype.hasOwnProperty.call(d,k)?d[k]:null},setItem:function(k,v){d[k]=String(v)},removeItem:function(k){delete d[k]},clear:function(){d={}},key:function(i){return Object.keys(d)[i]||null},get length(){return Object.keys(d).length}}};'
      +'try{Object.defineProperty(window,"localStorage",{value:mk(),configurable:true})}catch(e2){}'
      +'try{Object.defineProperty(window,"sessionStorage",{value:mk(),configurable:true})}catch(e3){}'
    +'}'
    +'function s(lv,args){try{var m=Array.prototype.map.call(args,function(a){if(a instanceof Error)return a.stack||a.message;if(typeof a==="object"){try{return JSON.stringify(a)}catch(e){return String(a)}}return String(a)}).join(" ");parent.postMessage({type:"lc_console",level:lv,text:m},"*")}catch(e){}}'
    +'["log","warn","error","info"].forEach(function(lv){var o=console[lv];console[lv]=function(){s(lv,arguments);try{o.apply(console,arguments)}catch(e){}}});'
    +'window.addEventListener("error",function(e){s("error",[(e.message||"Error")+(e.lineno?" (dòng "+e.lineno+")":"")])});'
    +'window.addEventListener("unhandledrejection",function(e){s("error",["Promise rejected: "+(e.reason&&e.reason.message||e.reason)])});'
  +'})();';
  var bridge='<script>'+shim+'<\\/scr'+'ipt>';
  if(lang==="svg"){
    return '<!doctype html><html><head><meta charset="utf-8"><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f8fafc;background-image:linear-gradient(45deg,#e2e8f0 25%,transparent 25%),linear-gradient(-45deg,#e2e8f0 25%,transparent 25%),linear-gradient(45deg,transparent 75%,#e2e8f0 75%),linear-gradient(-45deg,transparent 75%,#e2e8f0 75%);background-size:20px 20px;background-position:0 0,0 10px,10px -10px,-10px 0}svg{max-width:92vw;max-height:92vh}</style>'+bridge+'</head><body>'+code+'</body></html>';
  }
  if(lang==="js"||lang==="javascript"){
    return '<!doctype html><html><head><meta charset="utf-8"><style>body{font:13.5px/1.6 ui-monospace,Menlo,Consolas,monospace;padding:16px;margin:0;background:#0f172a;color:#e2e8f0}h4{margin:0 0 10px;color:#38bdf8;font-family:system-ui,sans-serif}.l{padding:6px 10px;margin-bottom:5px;border-radius:7px;background:rgba(255,255,255,.06);white-space:pre-wrap}.e{background:rgba(239,68,68,.2);color:#fecaca}</style>'+bridge+'</head><body><h4>Kết quả chạy JavaScript</h4><div id="out"></div><script>(function(){var out=document.getElementById("out");function p(t,err){var d=document.createElement("div");d.className="l"+(err?" e":"");d.textContent=t;out.appendChild(d)}var _l=console.log;console.log=function(){p(Array.prototype.map.call(arguments,function(x){try{return typeof x==="object"?JSON.stringify(x,null,2):String(x)}catch(e){return String(x)}}).join(" "));_l.apply(console,arguments)};try{'+code.replace(new RegExp("</scr"+"ipt>","gi"),"<\\\\/scr"+"ipt>")+'\\n}catch(err){p(err.stack||err.message,true);console.error(err)}})();<\\/scr'+'ipt></body></html>';
  }
  if(lang==="css"){
    return '<!doctype html><html><head><meta charset="utf-8"><style>'+code+'</style>'+bridge+'</head><body><div class="demo card box"><h2>CSS Preview</h2><p>Đây là văn bản mẫu để xem CSS.</p><button class="btn">Nút bấm mẫu</button></div></body></html>';
  }
  if(/<\\/head>/i.test(code))return code.replace(/<\\/head>/i,function(){return bridge+'</head>'});
  if(/<head[\\s>]/i.test(code))return code.replace(/(<head[^>]*>)/i,function(m){return m+bridge});
  if(/<html[\\s>]/i.test(code))return code.replace(/(<html[^>]*>)/i,function(m){return m+'<head><meta charset="utf-8">'+bridge+'</head>'});
  return '<!doctype html><html><head><meta charset="utf-8">'+bridge+'</head><body>'+code+'</body></html>';
}
function syncCodeHighlight(){
  var ed=$("cvEditor"),co=$("ceCode"),gu=$("ceGutter");
  if(!ed||!co||!gu)return;
  var val=ed.value||"";
  co.innerHTML=highlightCode(val)+(val.endsWith("\\n")?" ":"");
  var cnt=val.split("\\n").length;
  var nums="";for(var i=1;i<=cnt;i++)nums+=i+"\\n";
  gu.textContent=nums;
  $("cvLineInfo").textContent=cnt+" dòng";
}
function syncCodeScroll(){
  var ed=$("cvEditor"),hl=$("ceHighlight"),gu=$("ceGutter");
  hl.scrollTop=ed.scrollTop;hl.scrollLeft=ed.scrollLeft;gu.scrollTop=ed.scrollTop;
}
function setCanvasTab(tab){
  Array.prototype.forEach.call(document.querySelectorAll(".cvTab"),function(b){b.classList.toggle("on",b.dataset.cvtab===tab)});
  var body=$("cvBody");
  body.classList.remove("cvPaneMode-preview","cvPaneMode-code");
  body.classList.add("cvPaneMode-"+tab);
  $("cvVpBtns").style.display=(tab==="preview"&&!isDocLang(cvLang))?"inline-flex":"none";
  if(tab==="code")syncCodeHighlight();
}
function clearCvConsole(){
  cvErrCount=0;cvLogs=[];
  $("cvErrDot").textContent="0";$("cvErrDot").classList.remove("show");
  $("cvConsole").innerHTML='<div class="logEmpty">Chưa có log hoặc lỗi nào.</div>';
}
function pushVersion(code,label){
  if(cvVerIdx>=0&&cvVersions[cvVerIdx]&&cvVersions[cvVerIdx].code===code)return;
  cvVersions=cvVersions.slice(0,cvVerIdx+1);
  cvVersions.push({code:code,label:label||("v"+(cvVersions.length+1)),at:Date.now()});
  if(cvVersions.length>30)cvVersions.shift();
  cvVerIdx=cvVersions.length-1;
  renderVersionControls();
}
function renderVersionControls(){
  var sel=$("cvVerSel");if(!sel)return;
  sel.innerHTML=cvVersions.map(function(v,i){return '<option value="'+i+'"'+(i===cvVerIdx?" selected":"")+'>v'+(i+1)+'</option>'}).join("");
  $("cvUndoBtn").disabled=cvVerIdx<=0;
  $("cvRedoBtn").disabled=cvVerIdx>=cvVersions.length-1;
}
function restoreVersion(idx){
  if(idx<0||idx>=cvVersions.length)return;
  cvVerIdx=idx;
  $("cvEditor").value=cvVersions[idx].code;
  syncCodeHighlight();
  renderVersionControls();
  runCanvasPreview(false);
}
function runCanvasPreview(saveVer){
  clearCvConsole();
  var code=$("cvEditor").value;
  if(saveVer)pushVersion(code);
  if(isDocLang(cvLang)){
    $("cvBody").classList.add("cvIsDoc");
    $("cvDocRich").innerHTML=renderRich(code);
    $("cvFrame").srcdoc="";
  }else{
    $("cvBody").classList.remove("cvIsDoc");
    var docHtml=buildPreviewDoc(code,cvLang);
    var fr=$("cvFrame");
    fr.srcdoc=docHtml;
  }
}
function markActiveArtifact(){
  Array.prototype.forEach.call(document.querySelectorAll(".canvasCard"),function(card){
    var match=cvActiveKey&&card.dataset.cvkey===cvActiveKey;
    card.classList.toggle("active",!!match);
    var lbl=card.querySelector(".ccOpen");if(lbl)lbl.textContent=match?"Đang mở":"Mở Canvas";
  });
}
function openCanvasPane(code,lang,title,autoTab,artifactKey){
  cvLang=(lang||"html").toLowerCase();
  cvTitle=title||detectArtifactTitle(code,cvLang);
  $("cvTitleInput").value=cvTitle;
  $("cvLangBadge").textContent=cvLang.toUpperCase();
  cvActiveKey=artifactKey||encodeURIComponent(String(code||"").slice(0,60));
  $("cvEditor").value=code||"";
  syncCodeHighlight();
  cvVersions=[];cvVerIdx=-1;pushVersion(code||"","v1");
  document.body.classList.add("canvasOpen");
  $("cvAmbient").classList.remove("show");$("canvasPane").classList.add("show");
  if(isPreviewableLang(cvLang)){
    $("cvRunBtn").style.display="inline-flex";
    runCanvasPreview(false);
    setCanvasTab(autoTab||"preview");
  }else{
    $("cvRunBtn").style.display="none";
    $("cvBody").classList.remove("cvIsDoc");
    $("cvFrame").srcdoc="";
    setCanvasTab("code");
  }
  markActiveArtifact();
}
function closeCanvasPane(){
  document.body.classList.remove("canvasOpen");
  $("canvasPane").classList.remove("show","full");
  $("cvFrame").srcdoc="";
  cvActiveKey="";markActiveArtifact();
}
/* Draggable split divider */
(function(){
  var res=$("canvasResizer"),pane=$("canvasPane"),dragging=false;
  res.addEventListener("mousedown",function(e){dragging=true;res.classList.add("dragging");document.body.classList.add("resizing");e.preventDefault()});
  window.addEventListener("mousemove",function(e){
    if(!dragging)return;
    var pct=((window.innerWidth-e.clientX)/window.innerWidth)*100;
    pct=Math.max(32,Math.min(76,pct));
    pane.style.width=pct+"%";
  });
  window.addEventListener("mouseup",function(){if(dragging){dragging=false;res.classList.remove("dragging");document.body.classList.remove("resizing")}});
})();
$("cvSideToggle").onclick=function(){
  var side=document.querySelector(".side");
  side.style.display=side.style.display==="flex"?"":"flex";
};
$("cvEditor").addEventListener("scroll",syncCodeScroll);
$("cvEditor").addEventListener("input",function(){
  syncCodeHighlight();
  if($("cvAutoRun").checked&&isPreviewableLang(cvLang)){
    clearTimeout(cvAutoTimer);
    cvAutoTimer=setTimeout(function(){runCanvasPreview(false)},600);
  }
});
$("cvEditor").addEventListener("keydown",function(e){
  if(e.key==="Tab"){
    e.preventDefault();var el=this,s=el.selectionStart,en=el.selectionEnd;
    el.value=el.value.slice(0,s)+"  "+el.value.slice(en);
    el.selectionStart=el.selectionEnd=s+2;syncCodeHighlight();
  }
});
$("cvTitleInput").addEventListener("change",function(){cvTitle=this.value.trim()||"Canvas"});
$("cvVerSel").addEventListener("change",function(){restoreVersion(Number(this.value))});
$("cvUndoBtn").onclick=function(){restoreVersion(cvVerIdx-1)};
$("cvRedoBtn").onclick=function(){restoreVersion(cvVerIdx+1)};
Array.prototype.forEach.call(document.querySelectorAll(".cvVpBtn"),function(btn){
  btn.onclick=function(){
    Array.prototype.forEach.call(document.querySelectorAll(".cvVpBtn"),function(x){x.classList.toggle("on",x===btn)});
    $("cvPreviewStage").classList.toggle("mobile",btn.dataset.vp==="mobile");
  };
});
$("cvConsoleBtn").onclick=function(){
  var dr=$("cvConsoleDrawer");dr.classList.toggle("show");this.classList.toggle("on",dr.classList.contains("show"));
};
$("cvConClose").onclick=function(){$("cvConsoleDrawer").classList.remove("show");$("cvConsoleBtn").classList.remove("on")};
$("cvConClear").onclick=clearCvConsole;
$("cvNewTabBtn").onclick=function(){
  var blob=new Blob([isDocLang(cvLang)?('<!doctype html><meta charset="utf-8"><style>body{font-family:system-ui,sans-serif;max-width:760px;margin:40px auto;padding:0 20px;line-height:1.7}</style>'+renderRich($("cvEditor").value)):buildPreviewDoc($("cvEditor").value,cvLang)],{type:"text/html;charset=utf-8"});
  var u=URL.createObjectURL(blob);window.open(u,"_blank","noopener");setTimeout(function(){URL.revokeObjectURL(u)},30000);
};
Array.prototype.forEach.call(document.querySelectorAll("[data-cvai]"),function(btn){
  btn.onclick=function(){
    if(!peer){toast("Mở chat với @laiber trước nhé");return}
    var act=btn.dataset.cvai;
    if(act==="FIX_ERRORS"){
      var errs=cvLogs.filter(function(l){return l.level==="error"}).map(function(l){return l.text}).join("\\n");
      if(!errs){toast("Hiện không có lỗi nào trong Console!");return}
      act="Sửa giúp mình các lỗi Console sau trong code hiện tại:\\n"+errs;
    }
    var snippet=$("cvEditor").value.slice(0,8000);
    $("text").value=act+"\\n\\n\`\`\`"+cvLang+"\\n"+snippet+"\\n\`\`\`";
    syncComposer();$("composer").requestSubmit();
  };
});
window.addEventListener("message",function(e){
  if(!e.data||e.data.type!=="lc_console")return;
  cvLogs.push({level:e.data.level||"log",text:String(e.data.text||"")});
  var box=$("cvConsole"),empty=box.querySelector(".logEmpty");if(empty)empty.remove();
  var d=document.createElement("div");
  d.className="logLine "+(e.data.level==="error"?"error":e.data.level==="warn"?"warn":"");
  d.textContent="["+String(e.data.level||"log").toUpperCase()+"] "+String(e.data.text||"");
  box.appendChild(d);box.scrollTop=box.scrollHeight;
  if(e.data.level==="error"){cvErrCount++;$("cvErrDot").textContent=cvErrCount;$("cvErrDot").classList.add("show")}
});
Array.prototype.forEach.call(document.querySelectorAll(".cvTab"),function(b){b.onclick=function(){var t=b.dataset.cvtab;if(t==="preview"&&$("cvEditor").value.trim())runCanvasPreview(false);setCanvasTab(t)}});
$("cvRunBtn").onclick=function(){runCanvasPreview(true);if($("cvBody").classList.contains("cvPaneMode-code"))setCanvasTab("preview")};
$("cvCopyBtn").onclick=function(){copyText($("cvEditor").value,null);toast("Đã copy code")};
$("cvDownloadBtn").onclick=function(){
  var a=document.createElement("a");
  a.href=URL.createObjectURL(new Blob([$("cvEditor").value],{type:"text/plain;charset=utf-8"}));
  var fn=cvTitle.replace(/[^a-zA-Z0-9._-]+/g,"-").replace(/^-|-$/g,"")||("laiber-"+cvLang);
  if(fn.indexOf(".")<0)fn+="."+langExt(cvLang);
  a.download=fn;a.click();
  setTimeout(function(){URL.revokeObjectURL(a.href)},1000);
};
$("cvFullBtn").onclick=function(){$("canvasPane").classList.toggle("full")};
$("cvCloseBtn").onclick=closeCanvasPane;
$("cvExportBtn").onclick=function(e){e.stopPropagation();$("cvMenu").classList.toggle("show")};
$("cvShareBtn").onclick=function(){copyText($("cvEditor").value,null);toast("Đã sao chép nội dung Canvas")};
$("cvVpToggle").onclick=function(){
  var on=$("cvPreviewStage").classList.toggle("mobile");
  this.classList.toggle("on",on);
  this.textContent=on?"🖥 Khung Desktop":"📱 Khung Mobile";
  $("cvMenu").classList.remove("show");
};
var canvasModeOn=false,aiModelName="LAI",aiBusy=false;
var SVG_UP='<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="19" x2="12" y2="5"/><polyline points="5 12 12 5 19 12"/></svg>';
function syncCanvasModeUi(){
  var isAi=peer&&isStaff(peer);
  $("composerPill").classList.toggle("aiMode",!!isAi);
  $("composer").classList.toggle("aiActive",!!isAi);
  $("aiCanvasToggle").classList.toggle("on",canvasModeOn);
  if(isAi)$("text").placeholder=canvasModeOn?"Hãy cùng nhau viết hoặc xây dựng":"Nhắn với "+((peer&&peer.display_name)||"LAI")+"…";
  else $("text").placeholder="Tin nhắn";
}
$("aiPlusBtn").onclick=function(e){e.stopPropagation();$("toolsPopover").classList.toggle("show")};
$("aiCanvasToggle").onclick=function(){
  canvasModeOn=!canvasModeOn;syncCanvasModeUi();
  if(canvasModeOn&&!$("canvasPane").classList.contains("show")){
    document.body.classList.add("canvasOpen");$("canvasPane").classList.add("show");
    $("cvTitleInput").value="Canvas mới";$("cvAmbient").classList.add("show");$("cvAmbientText").textContent="Nhập mô tả bên trái để cùng xây dựng…";
  }else if(!canvasModeOn&&$("cvAmbient").classList.contains("show")&&!$("cvEditor").value.trim()){
    closeCanvasPane();
  }
};
$("aiModelBtn").onclick=function(e){e.stopPropagation();$("aiModelMenu").classList.toggle("show")};
Array.prototype.forEach.call(document.querySelectorAll("#aiModelMenu button"),function(b){
  b.onclick=function(){
    aiModelName=b.dataset.model;$("aiModelLabel").textContent=aiModelName;
    Array.prototype.forEach.call(document.querySelectorAll("#aiModelMenu button"),function(x){
      var on=x===b;x.classList.toggle("on",on);
      x.textContent=x.dataset.model+(x.dataset.model==="LAI"?" (Tự động)":x.dataset.model==="Flash"?" (Nhanh)":" (Sâu hơn)")+(on?" ✓":"");
    });
    $("aiModelMenu").classList.remove("show");
  };
});
$("aiSendBtn").onclick=function(){
  if(aiBusy){showAiThinking(false);showPeerTyping(false);toast("Đã dừng chờ");return}
  $("composer").requestSubmit();
};

/* AI Threads (New Chat & History) */
function cacheKey(){return peer?(peer.id+(isStaff(peer)?":"+activeThreadId:"")):""}
function fmtShortDate(ts){
  if(!ts)return"";var d=new Date(ts),n=new Date();
  if(d.toDateString()===n.toDateString())return fmtTime(ts);
  return d.toLocaleDateString("vi-VN",{day:"2-digit",month:"2-digit"});
}
async function loadAiThreads(){
  if(!peer||!isStaff(peer))return;
  try{
    var data=await api("/api/ai/threads");
    aiThreads=data.threads||[];
    renderThreadDrawer(data.default_count||0);
  }catch(e){}
}
function renderThreadDrawer(defCount){
  var box=$("tdList");if(!box)return;
  var html='<button type="button" class="tdItem'+(activeThreadId==="default"?" on":"")+'" data-tid="default">'
    +'<div class="tdInfo"><b>Cuộc trò chuyện chính</b><small>'+(defCount||0)+' tin nhắn cũ</small></div></button>';
  aiThreads.forEach(function(t){
    html+='<div class="tdItem'+(activeThreadId===t.id?" on":"")+'" data-tid="'+esc(t.id)+'">'
      +'<div class="tdInfo"><b>'+esc(t.title||"Cuộc trò chuyện mới")+'</b><small>'+fmtShortDate(t.updated_at)+' · '+(t.msg_count||0)+' tin</small></div>'
      +'<button type="button" class="tdDel" data-del-tid="'+esc(t.id)+'" title="Xoá cuộc trò chuyện" aria-label="Xoá">'+SVG_TRASH+'</button>'
      +'</div>';
  });
  box.innerHTML=html;
  Array.prototype.forEach.call(box.querySelectorAll("[data-tid]"),function(el){
    el.onclick=function(ev){
      if(ev.target.closest("[data-del-tid]"))return;
      switchAiThread(el.dataset.tid);
      $("threadDrawer").classList.remove("show");
    };
  });
  Array.prototype.forEach.call(box.querySelectorAll("[data-del-tid]"),function(btn){
    btn.onclick=async function(ev){
      ev.stopPropagation();
      var tid=btn.dataset.delTid;
      try{
        await api("/api/ai/threads?id="+encodeURIComponent(tid),{method:"DELETE"});
        delete chatCache[peer.id+":"+tid];
        if(activeThreadId===tid)switchAiThread("default");
        toast("Đã xoá cuộc trò chuyện");
        loadAiThreads();
      }catch(e){toast(e.message)}
    };
  });
}
async function createNewAiChat(){
  if(!peer||!isStaff(peer))return;
  try{
    var data=await api("/api/ai/threads",{method:"POST",body:JSON.stringify({title:"Cuộc trò chuyện mới"})});
    if(data.thread&&data.thread.id){
      $("threadDrawer").classList.remove("show");
      await loadAiThreads();
      switchAiThread(data.thread.id);
      toast("Đã tạo cuộc trò chuyện mới");
    }
  }catch(e){toast(e.message||"Không tạo được chat mới")}
}
function switchAiThread(tid){
  if(peer)cacheCurrent();
  activeThreadId=tid||"default";
  try{localStorage.setItem("lc_ai_thread",activeThreadId)}catch(e){}
  lastId=0;firstId=0;hasMore=false;replyTo=null;
  $("replyBar").classList.remove("show");
  showAiThinking(false);
  var cached=chatCache[cacheKey()];
  $("msgsInner").innerHTML=cached?cached.html:"";
  $("newMsgBtn").classList.remove("show","hasNew");
  if(cached){lastId=cached.lastId;firstId=cached.firstId;hasMore=cached.hasMore;bindBubbleMedia();refreshLayout();scrollBottom(false)}
  loadMessages(false).then(function(){if(window.innerWidth>768)$("text").focus()});
}
$("newChatBtn").onclick=createNewAiChat;
$("tdNewBtn").onclick=createNewAiChat;
$("historyBtn").onclick=function(e){e.stopPropagation();$("threadDrawer").classList.toggle("show");if($("threadDrawer").classList.contains("show"))loadAiThreads()};

/* Chat view lifecycle */
function cacheCurrent(){
  if(!peer)return;
  var inner=$("msgsInner");
  var cloned=inner.cloneNode(true);
  var tb=cloned.querySelector("#aiThinkingRow");if(tb)tb.remove();
  chatCache[cacheKey()]={html:cloned.innerHTML,lastId:lastId,firstId:firstId,hasMore:hasMore,readUpTo:readUpTo};
}
function openChat(u){
  if(peer&&(peer.id!==u.id))cacheCurrent();
  peer=u;document.body.dataset.peerId=u.id;if(window.__imgJobsReload)window.__imgJobsReload();lastId=0;firstId=0;hasMore=false;readUpTo=0;replyTo=null;
  var isAi=isStaff(u);
  if(isAi){try{activeThreadId=localStorage.getItem("lc_ai_thread")||"default"}catch(e){activeThreadId="default"}}
  else{activeThreadId="default";closeCanvasPane()}
  $("aiTools").classList.toggle("show",isAi);
  $("threadDrawer").classList.remove("show");
  $("replyBar").classList.remove("show");$("toolsPopover").classList.remove("show");
  $("chatSearch").classList.remove("show");
  pendingImages=[];pendingFiles=[];renderPreview();showAiThinking(false);
  document.body.classList.add("chatting");
  $("placeholder").style.display="none";
  $("chatView").style.display="flex";
  $("peerName").textContent=u.display_name;
  $("peerAiTick").innerHTML=isAi?SVG_VERIFIED:"";
  $("peerAiTick").style.display=isAi?"inline-flex":"none";
  setAvatar($("peerAvatar"),u);
  updatePeerStatus();
  var cached=chatCache[cacheKey()];
  $("msgsInner").innerHTML=cached?cached.html:"";
  $("newMsgBtn").classList.remove("show","hasNew");
  if(cached){
    lastId=cached.lastId;firstId=cached.firstId;hasMore=cached.hasMore;readUpTo=cached.readUpTo;
    bindBubbleMedia();
    var oldBtn=$("loadOlder");if(oldBtn)oldBtn.onclick=loadOlder;
    refreshLayout();
    requestAnimationFrame(function(){scrollBottom(false)});
  }
  setConn();
  try{$("text").value=localStorage.getItem(draftKey())||""}catch(e){$("text").value=""}
  syncCanvasModeUi();renderUsers();syncComposer();
  loadMessages(false).then(function(){if(!cached&&window.innerWidth>768)$("text").focus()});
  if(isAi)loadAiThreads();
}
function showPeerTyping(on){
  if(!peer)return;
  var el=$("peerStatus");
  if(on){el.className="peerSt typing";el.textContent=isStaff(peer)?"đang trả lời…":"đang nhập…"}
  else updatePeerStatus();
}
function updatePeerStatus(){
  if(!peer)return;
  var fresh=usersCache.find(function(u){return u.id===peer.id});
  if(fresh)peer.online=fresh.online;
  var el=$("peerStatus");
  if(isStaff(peer)){el.className="peerSt online";el.textContent="Hỗ trợ chính thức · @"+peer.username}
  else if(peer.online){el.className="peerSt online";el.textContent="đang hoạt động"}
  else{el.className="peerSt";el.textContent="ngoại tuyến"}
}
$("backBtn").onclick=function(){
  if(peer)cacheCurrent();
  document.body.classList.remove("chatting");peer=null;showAiThinking(false);
  pendingImages=[];pendingFiles=[];renderPreview();renderUsers();
};

/* AI Welcome & Thinking indicator */
function renderAiWelcome(){
  if(!peer||!isStaff(peer))return;
  var inner=$("msgsInner");
  if(inner.querySelector(".msgRow")||inner.querySelector(".aiWelcome"))return;
  var w=document.createElement("div");
  w.className="aiWelcome";
  w.innerHTML='<div class="avatar lg" style="background:#e8f3fd"><img src="'+LAIBER_AVATAR+'" alt="Laiber"></div>'
    +'<h2>'+esc(peer?peer.display_name:"LAI")+' '+SVG_VERIFIED+'</h2>'
    +'<p>Tài khoản hỗ trợ chính thức của Laiber Chat. Bạn có thể hỏi đáp, gửi ảnh, gửi code hoặc bật chế độ Canvas để xem trước trực tiếp.</p>'
    +'<div class="chipGrid">'
      +'<button type="button" class="chip" data-prompt="Chào Laiber, bạn có thể giúp gì cho mình?">Chào Laiber</button>'
      +'<button type="button" class="chip" data-prompt="Bây giờ là mấy giờ rồi?">Mấy giờ rồi?</button>'
      +'<button type="button" class="chip" data-prompt="Tính giúp mình 125 * 48">Tính 125 × 48</button>'
      +'<button type="button" class="chip" data-prompt="Tạo đồng hồ web bằng Canvas để xem trước">Tạo đồng hồ Canvas</button>'
      +'<button type="button" class="chip" data-prompt="Cho mình ví dụ code JS">Ví dụ code</button>'
    +'</div>';
  inner.appendChild(w);
}
function removeAiWelcome(){var w=$("msgsInner").querySelector(".aiWelcome");if(w)w.remove()}
function showAiThinking(on){
  clearTimeout(aiWaitTimer);clearInterval(aiTickTimer);
  var existing=$("aiThinkingRow");
  var pa=$("peerAvatar"),sb=$("sendBtn");
  aiBusy=!!on;
  var asb=$("aiSendBtn"),dots=$("cvDots");
  if(!on){
    if(existing)existing.remove();
    if(pa)pa.classList.remove("spinning");
    if(dots)dots.classList.remove("gen");
    if(sb){sb.classList.remove("busy");sb.innerHTML=SVG_SEND;sb.title="Gửi"}
    if(asb){asb.innerHTML=SVG_UP;asb.title="Gửi"}
    return;
  }
  if(!peer||!isStaff(peer))return;
  removeAiWelcome();
  if(pa)pa.classList.add("spinning");
  if(dots)dots.classList.add("gen");
  if(sb){sb.classList.add("busy");sb.innerHTML='<span class="aiSpinner white"></span>';sb.title="Đang chờ AI trả lời"}
  if(asb){asb.innerHTML='<span class="stopSq"></span>';asb.title="Dừng chờ"}
  if(canvasModeOn){$("cvAmbientText").textContent="Đang xây dựng trong Canvas…";$("cvAmbient").classList.add("show")}
  var stages=canvasModeOn?["Đang đọc yêu cầu thiết kế…","Đang dựng bố cục & giao diện…","Đang viết code HTML/CSS/JS…","Đang hoàn thiện bản xem trước…"]:["Đang đọc câu hỏi của bạn…","Đang phân tích ngữ cảnh…","Đang tổng hợp ý chính…","Đang soạn câu trả lời…"];
  if(!existing){
    aiWaitStart=Date.now();
    existing=document.createElement("div");
    existing.id="aiThinkingRow";
    existing.className="msgRow theirs hasTail";
    existing.innerHTML='<div class="thinkLive"><div class="thinkTop"><span class="aiSpinner"></span><span class="thinkText">'+esc((peer&&peer.display_name)||"LAI")+' đang suy nghĩ</span><span class="aiTimer" id="aiTimer">0.0s</span></div><div class="thinkSub" id="aiThinkStage">'+esc(stages[0])+'</div></div>';
    $("msgsInner").appendChild(existing);
    scrollBottom(true);
  }
  aiTickTimer=setInterval(function(){
    var elapsed=(Date.now()-aiWaitStart)/1000;
    var el=$("aiTimer");if(el)el.textContent=elapsed.toFixed(1)+"s";
    var st=$("aiThinkStage");
    if(st){
      var idx=Math.floor(elapsed/2.4)%stages.length;
      if(st.textContent!==stages[idx])st.textContent=stages[idx];
    }
  },150);
  aiWaitTimer=setTimeout(function(){showAiThinking(false);showPeerTyping(false)},120000);
}

/* Status ticks */
function statusText(row){
  var meta=row.querySelector(".bMeta");if(!meta)return;
  var state=row.dataset.state;
  var timeEl=meta.querySelector(".tm");
  var tStr=timeEl?timeEl.textContent:fmtTime(Number(row.dataset.at)||Date.now());
  var icon="";
  if(state==="sending")icon='<span class="tick" title="Đang gửi">'+SVG_CLOCK+'</span>';
  else if(state==="failed")icon='<span class="tick failed" title="Gửi thất bại">'+SVG_WARN+'</span>';
  else if(state==="seen")icon='<span class="tick seen" title="Đã xem">'+SVG_CHECKS+'</span>';
  else icon='<span class="tick" title="Đã gửi">'+SVG_CHECK+'</span>';
  meta.innerHTML='<span class="tm">'+esc(tStr)+'</span>'+icon;
  var oldRetry=row.querySelector(".retryBtn");
  if(state==="failed"){
    if(!oldRetry){
      var b=document.createElement("button");b.type="button";b.className="retryBtn";b.textContent="↻ Gửi lại";
      b.onclick=function(){queueSend(row)};
      var bub=row.querySelector(".bubble");if(bub)bub.appendChild(b);
    }
  }else if(oldRetry){oldRetry.remove()}
}

/* File helpers */
function fmtSize(n){n=Number(n)||0;if(n<1024)return n+" B";if(n<1048576)return (n/1024).toFixed(1)+" KB";return (n/1048576).toFixed(2)+" MB"}
function fileIcon(name,mime){mime=mime||"";name=(name||"").toLowerCase();
  if(mime.indexOf("image/")===0)return "🖼";if(mime.indexOf("video/")===0)return "🎬";if(mime.indexOf("audio/")===0)return "🎵";
  if(mime==="application/pdf"||name.endsWith(".pdf"))return "📕";if(/\\.(zip|rar|7z|tar|gz)$/.test(name))return "🗜";
  if(/\\.(doc|docx|odt|rtf)$/.test(name))return "📘";if(/\\.(xls|xlsx|csv|ods)$/.test(name))return "📗";if(/\\.(ppt|pptx|odp)$/.test(name))return "📙";
  if(/\\.(js|ts|py|html|css|json|java|c|cpp|cs|php|rb|go|rs|sh|md)$/.test(name))return "💻";return "📄"}

/* Syntax highlight & safe Markdown renderer (fixed placeholders, tables, ol/ul, hr, strike, unclosed fences) */
function highlightCode(code){
  var out=esc(code);
  return out.replace(/(\\/\\/[^\\n]*|#[^\\n]*|\\/\\*[\\s\\S]*?\\*\\/)|(&quot;(?:[^&]|&(?!quot;))*?&quot;|&#39;(?:[^&]|&(?!#39;))*?&#39;)|\\b(const|let|var|function|return|if|else|for|while|class|import|from|export|new|await|async|try|catch|throw|def|print|public|static|void|int|true|false|null|undefined|None|True|False)\\b|\\b(\\d+(?:\\.\\d+)?)\\b/g,function(m,c,str,k,n){
    if(c)return '<span class="tok-c">'+c+'</span>';
    if(str)return '<span class="tok-s">'+str+'</span>';
    if(k)return '<span class="tok-k">'+k+'</span>';
    return '<span class="tok-n">'+n+'</span>';
  });
}
function safeUrl(u){
  u=String(u||"").trim();
  return /^https?:\\/\\/[^\\s<>"']+$/i.test(u)?u:"";
}
function inlineMd(raw){
  var codes=[];
  var t=String(raw||"").replace(/\`([^\`\\n]+)\`/g,function(_,c){
    codes.push('<code class="inline">'+esc(c)+'</code>');
    return "\\u0000C"+(codes.length-1)+"\\u0000";
  });
  var links=[];
  t=t.replace(/\\[([^\\]]+)\\]\\((https?:\\/\\/[^\\s)]+)\\)/g,function(_,label,url){
    var su=safeUrl(url);if(!su)return label;
    links.push('<a href="'+esc(su)+'" target="_blank" rel="noopener noreferrer">'+esc(label)+'</a>');
    return "\\u0000L"+(links.length-1)+"\\u0000";
  });
  t=esc(t);
  t=t.replace(/\\*\\*([^*]+)\\*\\*/g,'<strong>$1</strong>');
  t=t.replace(/~~([^~]+)~~/g,'<del>$1</del>');
  t=t.replace(/(^|[^*\\w])\\*([^*\\n]+)\\*(?!\\w)/g,'$1<em>$2</em>');
  t=t.replace(/(^|\\s)(https?:\\/\\/[^\\s<]+)/g,function(_,pre,url){
    var trail="",clean=url;
    while(/[.,;:!?)\\]]$/.test(clean)){trail=clean.slice(-1)+trail;clean=clean.slice(0,-1)}
    if(!clean)return pre+url;
    return pre+'<a href="'+clean+'" target="_blank" rel="noopener noreferrer">'+clean+'</a>'+trail;
  });
  t=t.replace(/\\u0000L(\\d+)\\u0000/g,function(_,i){return links[Number(i)]||""});
  t=t.replace(/\\u0000C(\\d+)\\u0000/g,function(_,i){return codes[Number(i)]||""});
  return t;
}
function isTableRow(line){return /^\\|.*\\|$/.test(line.trim())}
function isTableSep(line){return /^\\|[\\s:|\\-]+\\|$/.test(line.trim())&&line.indexOf("-")>=0}
function splitCells(line){return line.trim().replace(/^\\|/,"").replace(/\\|$/,"").split("|").map(function(c){return c.trim()})}

function renderMdBlocks(chunk){
  if(!chunk)return "";
  var lines=chunk.replace(/\\r\\n/g,"\\n").split("\\n"),html="",i=0;
  while(i<lines.length){
    var line=lines[i],trim=line.trim();
    if(!trim){i++;continue}
    if(/^(-{3,}|\\*{3,}|_{3,})$/.test(trim)){html+="<hr>";i++;continue}
    var hm=line.match(/^(#{1,4})\\s+(.*)$/);
    if(hm){html+="<h"+hm[1].length+">"+inlineMd(hm[2])+"</h"+hm[1].length+">";i++;continue}
    // Table
    if(isTableRow(line)&&i+1<lines.length&&isTableSep(lines[i+1])){
      var heads=splitCells(line);i+=2;
      var tbl='<div class="tblWrap"><table><thead><tr>'+heads.map(function(c){return "<th>"+inlineMd(c)+"</th>"}).join("")+'</tr></thead><tbody>';
      while(i<lines.length&&isTableRow(lines[i])){
        var cells=splitCells(lines[i]);
        tbl+="<tr>"+cells.map(function(c){return "<td>"+inlineMd(c)+"</td>"}).join("")+"</tr>";i++;
      }
      html+=tbl+"</tbody></table></div>";continue;
    }
    // Blockquote
    if(/^>\\s?/.test(line)){
      var qLines=[];
      while(i<lines.length&&/^>\\s?/.test(lines[i])){qLines.push(lines[i].replace(/^>\\s?/,""));i++}
      html+="<blockquote>"+qLines.map(inlineMd).join("<br>")+"</blockquote>";continue;
    }
    // Unordered list
    if(/^\\s*[-*•]\\s+/.test(line)){
      html+="<ul>";
      while(i<lines.length&&/^\\s*[-*•]\\s+/.test(lines[i])){html+="<li>"+inlineMd(lines[i].replace(/^\\s*[-*•]\\s+/,""))+"</li>";i++}
      html+="</ul>";continue;
    }
    // Ordered list
    if(/^\\s*\\d+[.)]\\s+/.test(line)){
      html+="<ol>";
      while(i<lines.length&&/^\\s*\\d+[.)]\\s+/.test(lines[i])){html+="<li>"+inlineMd(lines[i].replace(/^\\s*\\d+[.)]\\s+/,""))+"</li>";i++}
      html+="</ol>";continue;
    }
    // Paragraph (combine consecutive plain lines)
    var pLines=[line];i++;
    while(i<lines.length){
      var nx=lines[i],nt=nx.trim();
      if(!nt||/^(#{1,4}\\s|>\\s?|[-*•]\\s|\\d+[.)]\\s|(-{3,}|\\*{3,}|_{3,})$)/.test(nt)||isTableRow(nx))break;
      pLines.push(nx);i++;
    }
    html+="<p>"+pLines.map(inlineMd).join("<br>")+"</p>";
  }
  return html;
}
function renderRich(text){
  text=String(text||"").replace(/\\r\\n/g,"\\n");
  var thinks=[];
  text=text.replace(/<think>([\\s\\S]*?)<\\/think>/gi,function(_,inner){
    thinks.push('<details class="thinkBox"><summary>Quá trình suy nghĩ</summary><div class="thinkContent">'+renderMdBlocks(inner.trim())+'</div></details>');
    return "\\n\\u0000T"+(thinks.length-1)+"\\u0000\\n";
  });
  // Handle unclosed fenced code block gracefully
  var fenceCount=(text.match(/\`\`\`/g)||[]).length;
  if(fenceCount%2===1)text+="\\n\`\`\`";
  var parts=[],re=/\`\`\`([a-zA-Z0-9_+-]*)[ \\t]*\\n?([\\s\\S]*?)\`\`\`/g,last=0,m;
  while((m=re.exec(text))){
    parts.push(renderMdBlocks(text.slice(last,m.index)));
    var lang=(m[1]||"text").toLowerCase(),code=m[2].replace(/\\n$/,"");
    if(lang==="thinking"||lang==="thought"){
      parts.push('<details class="thinkBox"><summary>Quá trình suy nghĩ</summary><div class="thinkContent">'+renderMdBlocks(code.trim())+'</div></details>');
    }else if(lang==="canvas"||lang==="html"||lang==="htm"){
      var artTitle=detectArtifactTitle(code,lang),artLines=code.split("\\n").length,artKey=encodeURIComponent(String(code||"").slice(0,60));
      parts.push('<div class="canvasCard" data-canvas="'+encodeURIComponent(code)+'" data-lang="'+esc(lang)+'" data-title="'+esc(artTitle)+'" data-cvkey="'+esc(artKey)+'">'
        +'<div class="ccIcon"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="3"/><line x1="3" y1="9" x2="21" y2="9"/><line x1="9" y1="21" x2="9" y2="9"/></svg></div>'
        +'<div class="ccMeta"><b>'+esc(artTitle)+'</b><small>'+esc(lang.toUpperCase())+' · '+artLines+' dòng · Xem trước trực tiếp</small></div>'
        +'<button type="button" class="ccOpen">Mở Canvas</button>'
      +'</div>');
    }else{
      var canRun=isPreviewableLang(lang);
      parts.push('<div class="codeblock"><div class="codehead"><span>'+esc(lang)+'</span><div class="chBtns">'
        +(canRun?'<button type="button" class="runBtn" data-canvas="'+encodeURIComponent(code)+'" data-lang="'+esc(lang)+'">▶ Xem trước</button>':"")
        +'<button type="button" data-canvas-code="'+encodeURIComponent(code)+'" data-lang="'+esc(lang)+'">Canvas</button>'
        +'<button type="button" data-copy="'+encodeURIComponent(code)+'">Copy</button>'
        +'</div></div><pre><code>'+highlightCode(code)+'</code></pre></div>');
    }
    last=re.lastIndex;
  }
  parts.push(renderMdBlocks(text.slice(last)));
  var outHtml=parts.join("").replace(/\\u0000T(\\d+)\\u0000/g,function(_,i){return thinks[Number(i)]||""});
  return '<div class="rich">'+outHtml+'</div>';
}

/* Preview & Copy */
function openPreview(title,html,text){
  $("previewTitle").textContent=title;previewCopyText=text||html||"";
  if(html!==null){$("previewFrame").style.display="block";$("previewText").style.display="none";$("previewFrame").srcdoc=html}
  else{$("previewFrame").style.display="none";$("previewText").style.display="block";$("previewText").textContent=text||""}
  $("previewModal").classList.add("show");
}
function copyText(t,btn){
  function done(){if(btn){var old=btn.textContent;btn.textContent="Đã copy";setTimeout(function(){btn.textContent=old},1300)}else toast("Đã sao chép")}
  if(navigator.clipboard&&navigator.clipboard.writeText)navigator.clipboard.writeText(t).then(done).catch(fallback);
  else fallback();
  function fallback(){var ta=document.createElement("textarea");ta.value=t;document.body.appendChild(ta);ta.select();try{document.execCommand("copy")}catch(e){}ta.remove();done()}
}
document.addEventListener("click",function(e){
  var ch=e.target.closest("[data-prompt]");
  if(ch&&peer){$("text").value=ch.dataset.prompt;syncComposer();$("composer").requestSubmit();return}
  var c=e.target.closest("[data-copy]");if(c){copyText(decodeURIComponent(c.dataset.copy),c);return}
  var cv=e.target.closest("[data-canvas]");if(cv){openCanvasPane(decodeURIComponent(cv.dataset.canvas),cv.dataset.lang||"html",cv.dataset.title||null,"preview",cv.dataset.cvkey||"");return}
  var cvc=e.target.closest("[data-canvas-code]");if(cvc){openCanvasPane(decodeURIComponent(cvc.dataset.canvasCode),cvc.dataset.lang||"text",null,"code");return}
  var dl=e.target.closest("[data-download-canvas]");
  if(dl){var code2=decodeURIComponent(dl.dataset.downloadCanvas),a=document.createElement("a");a.href=URL.createObjectURL(new Blob([code2],{type:"text/html"}));a.download="laiber-canvas.html";a.click();setTimeout(function(){URL.revokeObjectURL(a.href)},1000);return}
  var pv=e.target.closest("[data-preview-file]");if(pv){previewFile(pv.dataset.previewFile,pv.dataset.name,pv.dataset.mime);return}
  var act=e.target.closest("[data-act]");
  if(act){
    var row=act.closest(".msgRow"),txt=row?row.dataset.text||"":"";
    if(act.dataset.act==="copy")copyText(txt,act);
    else if(act.dataset.act==="doccanvas"){openCanvasPane(txt,"md",detectArtifactTitle(txt,"md"),"preview");return}
    else if(act.dataset.act==="retry"&&peer){$("text").value=txt;syncComposer();$("composer").requestSubmit()}
    else{replyTo=txt;$("replyText").textContent=txt.replace(/^>\\s*↩[^\\n]*\\n+/,"").slice(0,180);$("replyBar").classList.add("show");$("text").focus()}
    return;
  }
  var more=e.target.closest(".moreBtn");
  if(more){var w=more.previousElementSibling;w.classList.toggle("open");more.textContent=w.classList.contains("open")?"Thu gọn":"Xem thêm"}
  var em=e.target.closest("[data-emoji]");
  if(em){insertTemplate(em.dataset.emoji);$("toolsPopover").classList.remove("show")}
});
$("replyCancel").onclick=function(){replyTo=null;$("replyBar").classList.remove("show")};
$("previewClose").onclick=function(){$("previewModal").classList.remove("show");$("previewFrame").srcdoc=""};
$("previewCopy").onclick=function(){copyText(previewCopyText,this)};
async function previewFile(id,name,mime){
  try{
    var r=await fetch("/api/file?id="+id);if(!r.ok)throw new Error("Không mở được tệp");
    var text=await r.text();
    if(mime==="text/html"||/\\.html?$/i.test(name))openPreview(name,text,text);
    else openPreview(name,null,text.slice(0,300000));
  }catch(e){toast(e.message)}
}
function attachmentHtml(m){
  if(m.file_data){
    var src="data:"+(m.file_mime||"application/octet-stream")+";base64,"+m.file_data;
    return fileCardHtml(m.file_name,m.file_mime,m.file_size,src,null);
  }
  if(m.has_file&&m.id)return fileCardHtml(m.file_name,m.file_mime,m.file_size,"/api/file?id="+m.id,m.id);
  return "";
}
function fileCardHtml(name,mime,size,src,id){
  name=name||"file";mime=mime||"application/octet-stream";
  var media="";
  if(mime.indexOf("image/")===0)media='<img class="msgimg" src="'+src+'" alt="'+esc(name)+'" loading="lazy">';
  else if(mime.indexOf("video/")===0)media='<video controls preload="metadata" src="'+src+'"></video>';
  else if(mime.indexOf("audio/")===0)media='<audio controls preload="metadata" src="'+src+'"></audio>';
  else if(mime==="application/pdf")media='<iframe class="pdf" src="'+src+'" title="'+esc(name)+'"></iframe>';
  var canPreview=id&&(mime.indexOf("text/")===0||/json|javascript|xml|csv|markdown/.test(mime)||/\\.(txt|md|js|ts|py|html|css|json|csv|xml|log|sh|java|c|cpp|php)$/i.test(name));
  return media+'<div class="fileCard"><div class="fileIcon">'+fileIcon(name,mime)+'</div><div class="fileMeta"><b>'+esc(name)+'</b><small>'+fmtSize(size)+'</small></div>'
    +(canPreview?'<button type="button" class="sec" data-preview-file="'+id+'" data-name="'+esc(name)+'" data-mime="'+esc(mime)+'">Xem</button>':"")
    +'<a href="'+src+(id?"&download=1":"")+'" download="'+esc(name)+'">Tải</a></div>';
}

/* Date chips & bubble grouping — recomputed cleanly so zero duplicate or misordered chips */
function dayLabel(ts){
  var d=new Date(ts),n=new Date(),y=new Date(Date.now()-86400000);
  if(d.toDateString()===n.toDateString())return "Hôm nay";
  if(d.toDateString()===y.toDateString())return "Hôm qua";
  return d.toLocaleDateString("vi-VN",{day:"2-digit",month:"2-digit",year:"numeric"});
}
function refreshLayout(){
  var inner=$("msgsInner");if(!inner)return;
  Array.prototype.forEach.call(inner.querySelectorAll(".dateChip"),function(c){c.remove()});
  var rows=Array.prototype.slice.call(inner.querySelectorAll(".msgRow")).filter(function(r){return r.id!=="aiThinkingRow"});
  var prevDay="",prev=null;
  rows.forEach(function(row,idx){
    var at=Number(row.dataset.at)||Date.now();
    var day=new Date(at).toDateString();
    var next=rows[idx+1]||null;
    var nextDay=next?new Date(Number(next.dataset.at)||0).toDateString():"";
    var newDay=(day!==prevDay);
    if(newDay){
      var chip=document.createElement("div");
      chip.className="dateChip";chip.textContent=dayLabel(at);
      inner.insertBefore(chip,row);
    }
    var grouped=!newDay&&prev&&prev.dataset.sender===row.dataset.sender&&(at-Number(prev.dataset.at))<300000;
    var sameNext=next&&nextDay===day&&next.dataset.sender===row.dataset.sender&&(Number(next.dataset.at)-at)<300000;
    row.classList.toggle("grouped",!!grouped);
    row.classList.toggle("hasTail",!sameNext);
    row.classList.toggle("noTail",!!sameNext);
    prevDay=day;prev=row;
  });
}
function bindBubbleMedia(){Array.prototype.forEach.call(document.querySelectorAll(".bubble .msgimg"),function(im){im.onclick=function(){openLightbox(im.src)}})}
function scrollBottom(smooth){
  var box=$("msgs");
  if(!box)return;
  if(smooth&&box.scrollTo)box.scrollTo({top:box.scrollHeight,behavior:"smooth"});
  else box.scrollTop=box.scrollHeight;
}

function appendBubble(m,prepend){
  var mine=m.sender_id===me.id;
  var row=document.createElement("div");
  row.className="msgRow "+(mine?"mine":"theirs");
  if(m.id)row.dataset.id=m.id;
  if(m.client_id)row.dataset.clientId=m.client_id;
  var rawText=String(m.text||"");
  row.dataset.text=rawText;
  row.dataset.to=mine?m.receiver_id:m.sender_id;
  row.dataset.sender=m.sender_id;
  row.dataset.at=m.created_at;
  if(m.image_data){row.dataset.imageData=m.image_data;row.dataset.imageMime=m.image_mime||"image/jpeg";row.dataset.imageWidth=m.image_width||"";row.dataset.imageHeight=m.image_height||""}
  if(m.file_data){row.dataset.fileData=m.file_data;row.dataset.fileName=m.file_name||"file";row.dataset.fileMime=m.file_mime||"application/octet-stream";row.dataset.fileSize=m.file_size||""}

  // Extract reply quote cleanly
  var quoteHtml="",bodyText=rawText;
  var qm=rawText.match(/^>\\s*↩\\s*([^\\n]+)\\n+([\\s\\S]*)$/);
  if(qm){quoteHtml='<div class="replyQuote"><b>Trả lời</b>'+esc(qm[1])+'</div>';bodyText=qm[2]}

  var imgSrc=m.image_data?("data:"+(m.image_mime||"image/jpeg")+";base64,"+m.image_data):(m.has_image&&m.id?"/api/image?id="+m.id:"");
  var hasRichBlock=/\`\`\`|^\\|.*\\|$/m.test(bodyText);
  var caption=(bodyText&&bodyText!=="📷 Ảnh"&&!/^📎 /.test(bodyText))?renderRich(bodyText):"";
  if(caption&&bodyText.length>2500)caption='<div class="longWrap">'+caption+'</div><button type="button" class="moreBtn">Xem thêm</button>';

  var actions='<div class="msgActions">'
    +'<button type="button" data-act="reply">Trả lời</button>'
    +(rawText?'<button type="button" data-act="copy">Copy</button>':"")
    +(!mine&&peer&&isStaff(peer)&&rawText.length>120?'<button type="button" data-act="doccanvas">Canvas</button>':"")
    +(mine&&peer&&isStaff(peer)&&rawText?'<button type="button" data-act="retry">Hỏi lại</button>':"")
    +'</div>';

  var meta='<div class="bMeta"><span class="tm">'+fmtTime(m.created_at)+'</span></div>';
  row.innerHTML=actions+'<div class="bubble '+(mine?"mine":"theirs")+(hasRichBlock?" wide":"")+'">'
    +quoteHtml
    +(imgSrc?'<img class="msgimg" src="'+imgSrc+'" alt="Ảnh đã gửi" loading="lazy" decoding="async"'+(m.image_width&&m.image_height?' width="'+m.image_width+'" height="'+m.image_height+'" style="aspect-ratio:'+m.image_width+'/'+m.image_height+';width:min(300px,100%);height:auto"':"")+'>'+'<a class="imgDl" href="'+imgSrc+'" download="laiber-anh.png" aria-label="Tải ảnh xuống">⬇ Tải ảnh</a>':"")
    +attachmentHtml(m)
    +caption
    +meta
    +'</div>';

  var im=row.querySelector(".msgimg");if(im)im.onclick=function(){openLightbox(im.src)};
  if(mine){row.dataset.state=(m.read_at||(m.id&&m.id<=readUpTo))?"seen":"sent";statusText(row)}
  var inner=$("msgsInner"),thinking=$("aiThinkingRow");
  if(prepend){
    var firstRow=inner.querySelector(".msgRow");
    if(firstRow)inner.insertBefore(row,firstRow);else inner.appendChild(row);
  }else if(thinking){
    inner.insertBefore(row,thinking);
  }else{
    inner.appendChild(row);
  }
  return row;
}
function markSeen(){
  Array.prototype.forEach.call(document.querySelectorAll(".msgRow.mine"),function(row){
    if(row.dataset.id&&Number(row.dataset.id)<=readUpTo&&row.dataset.state!=="failed"){row.dataset.state="seen";statusText(row)}
  });
}

/* Load messages */
async function loadMessages(silent){
  if(!peer)return;
  var curPeerId=peer.id;
  try{
    var inner=$("msgsInner");
    var initial=!lastId&&!inner.querySelector(".msgRow");
    var tq=(isStaff(peer))?("&thread_id="+encodeURIComponent(activeThreadId)):"";
    var data=await api("/api/messages?with="+curPeerId+"&after="+lastId+"&limit="+(initial?70:100)+tq);
    if(!peer||peer.id!==curPeerId)return;
    if(initial){inner.innerHTML=""}
    if(data.has_more!==undefined)hasMore=!!data.has_more;
    if(data.messages.length&&!firstId)firstId=data.messages[0].id;
    if(initial&&hasMore){
      var older=document.createElement("button");older.type="button";older.className="loadOlder";older.id="loadOlder";
      older.textContent="↑ Xem tin nhắn cũ hơn";older.onclick=loadOlder;inner.insertBefore(older,inner.firstChild);
    }
    var box=$("msgs");
    var nearBottom=box.scrollHeight-box.scrollTop-box.clientHeight<180;
    var gotTheirs=false,added=false;
    data.messages.forEach(function(m){
      lastId=Math.max(lastId,m.id);
      if(m.sender_id!==me.id)gotTheirs=true;
      var dup=m.client_id&&inner.querySelector('[data-client-id="'+m.client_id+'"]');
      if(dup){dup.dataset.id=m.id;if(dup.dataset.state==="sending"||dup.dataset.state==="failed"){dup.dataset.state="sent";statusText(dup)}return}
      if(inner.querySelector('[data-id="'+m.id+'"]'))return;
      if(m.sender_id===curPeerId&&isStaff(peer)&&!/^⏳ Mình nhận rồi/.test(m.text||"")){showAiThinking(false);showPeerTyping(false)}
      removeAiWelcome();
      appendBubble(m);added=true;
    });
    if(data.read_up_to)readUpTo=Math.max(readUpTo,data.read_up_to);
    markSeen();
    if(added)refreshLayout();
    if(initial&&!data.messages.length&&isStaff(peer))renderAiWelcome();
    cacheCurrent();
    if(data.messages.length){
      if(nearBottom||!silent){scrollBottom(false);$("newMsgBtn").classList.remove("show","hasNew")}
      else if(gotTheirs){$("newMsgBtn").classList.add("show","hasNew")}
    }
    updatePeerStatus();
  }catch(e){}
}
async function loadOlder(){
  if(!peer||!hasMore||loadingOlder||!firstId)return;loadingOlder=true;
  var box=$("msgs"),inner=$("msgsInner"),oldH=box.scrollHeight,oldTop=box.scrollTop,btn=$("loadOlder");
  if(btn)btn.textContent="Đang tải…";
  try{
    var tq=(isStaff(peer))?("&thread_id="+encodeURIComponent(activeThreadId)):"";
    var data=await api("/api/messages?with="+peer.id+"&before="+firstId+"&limit=70"+tq);
    hasMore=!!data.has_more;
    var nodes=data.messages.filter(function(m){return !inner.querySelector('[data-id="'+m.id+'"]')});
    for(var i=nodes.length-1;i>=0;i--)appendBubble(nodes[i],true);
    if(nodes.length)firstId=nodes[0].id;
    refreshLayout();
    if(btn){if(hasMore){btn.textContent="↑ Xem tin nhắn cũ hơn";inner.insertBefore(btn,inner.firstChild)}else btn.remove()}
    box.scrollTop=oldTop+(box.scrollHeight-oldH);
    cacheCurrent();
  }catch(e){if(btn)btn.textContent="↑ Thử tải lại"}
  loadingOlder=false;
}
$("msgs").addEventListener("scroll",function(){
  var box=$("msgs");
  if(box.scrollTop<80)loadOlder();
  var dist=box.scrollHeight-box.scrollTop-box.clientHeight;
  if(dist<180){$("newMsgBtn").classList.remove("show","hasNew")}
  else{$("newMsgBtn").classList.add("show")}
});
$("newMsgBtn").onclick=function(){scrollBottom(true);$("newMsgBtn").classList.remove("show","hasNew")};

/* In-chat search */
$("chatSearchBtn").onclick=function(){$("chatSearch").classList.toggle("show");if($("chatSearch").classList.contains("show"))$("chatSearchInput").focus()};
$("chatSearchClose").onclick=function(){$("chatSearch").classList.remove("show");document.querySelectorAll(".bubble.hit").forEach(function(b){b.classList.remove("hit")})};
function doChatSearch(){
  var q=$("chatSearchInput").value.trim().toLowerCase();if(!q)return;
  var hits=Array.prototype.filter.call(document.querySelectorAll(".msgRow"),function(r){return (r.dataset.text||"").toLowerCase().includes(q)});
  document.querySelectorAll(".bubble.hit").forEach(function(b){b.classList.remove("hit")});
  if(!hits.length){toast("Không tìm thấy trong tin đã tải");return}
  var bub=hits[hits.length-1].querySelector(".bubble");
  if(bub){bub.classList.add("hit");bub.scrollIntoView({behavior:"smooth",block:"center"})}
  toast("Tìm thấy "+hits.length+" kết quả");
}
$("chatSearchGo").onclick=doChatSearch;
$("chatSearchInput").addEventListener("keydown",function(e){if(e.key==="Enter")doChatSearch()});

/* Sending queue */
function queueSend(row){
  if(row.dataset.state==="sending"&&row.dataset.queued)return;
  row.dataset.state="sending";row.dataset.queued="1";statusText(row);
  var toId=Number(row.dataset.to);
  var isAiPeer=peer&&peer.id===toId&&isStaff(peer);
  if(isAiPeer){showAiThinking(true);showPeerTyping(true)}
  sendQueue=sendQueue.then(async function(){
    row.dataset.queued="";
    try{
      var payload={to:toId,text:row.dataset.text,client_id:row.dataset.clientId};
      if(isAiPeer&&canvasModeOn&&payload.text.indexOf(String.fromCharCode(96,96,96))<0)payload.canvas_mode=true;
      if(isAiPeer)payload.model=aiModelName;
      if(isAiPeer&&activeThreadId&&activeThreadId!=="default")payload.thread_id=activeThreadId;
      if(row.dataset.imageData)payload.image={mime:row.dataset.imageMime,data:row.dataset.imageData,width:Number(row.dataset.imageWidth)||null,height:Number(row.dataset.imageHeight)||null};
      if(row.dataset.fileData)payload.attachment={name:row.dataset.fileName,mime:row.dataset.fileMime,data:row.dataset.fileData};
      var data=await api("/api/messages",{method:"POST",body:JSON.stringify(payload)});
      row.dataset.id=data.id;lastId=Math.max(lastId,data.id);
      row.dataset.state=data.id<=readUpTo?"seen":"sent";statusText(row);
      if(peer&&toId===peer.id)loadMessages(true);
      loadUsers(true);
    }catch(err){
      row.dataset.state="failed";statusText(row);
      if(isAiPeer){showAiThinking(false);showPeerTyping(false)}
      toast(err.message||"Không gửi được tin nhắn");
    }
  });
}

/* Composer */
$("text").addEventListener("keydown",function(e){if(e.key==="Enter"&&!e.shiftKey){e.preventDefault();$("composer").requestSubmit()}});
var mdPrevMuted=false;
if($("mdLiveHide"))$("mdLiveHide").onclick=function(){mdPrevMuted=true;$("mdLivePrev").classList.remove("show")};
function syncComposer(){
  var t=$("text");t.style.height="auto";t.style.height=Math.min(176,Math.max(40,t.scrollHeight))+"px";
  var cc=$("charCount");cc.textContent=t.value.length+"/20000";cc.classList.toggle("show",t.value.length>200);
  var val=t.value||"";
  var hasMd=/(^|\\n)#{1,4}\\s|\\*\\*[^*]+\\*\\*|~~[^~]+~~|\`[^\`]+\`|\\[[^\\]]+\\]\\(https?:\\/\\/|(^|\\n)\\s*[-*•]\\s+|(^|\\n)\\s*\\d+[.)]\\s+|\`\`\`/.test(val);
  var mp=$("mdLivePrev");
  if(!val.trim()){mdPrevMuted=false;if(mp)mp.classList.remove("show");return}
  if(mp&&hasMd&&!mdPrevMuted){
    $("mdLiveBody").innerHTML=renderRich(val);
    mp.classList.add("show");
  }else if(mp){mp.classList.remove("show")}
}
$("text").addEventListener("input",function(){
  saveDraft();syncComposer();
  var now=Date.now();
  if(peer&&!isStaff(peer)&&now-lastTypingSent>2200){lastTypingSent=now;api("/api/typing",{method:"POST",body:JSON.stringify({to:peer.id})}).catch(function(){})}
});
function insertTemplate(tpl){
  var t=$("text"),start=t.selectionStart||t.value.length;
  t.value=t.value.slice(0,start)+tpl+t.value.slice(t.selectionEnd||start);
  syncComposer();saveDraft();t.focus();
}
$("codeBtn").onclick=function(){insertTemplate("\\n\`\`\`js\\n// viết code ở đây\\nconsole.log('Laiber');\\n\`\`\`\\n");$("toolsPopover").classList.remove("show")};
$("canvasBtn").onclick=function(){insertTemplate("\\n\`\`\`canvas\\n<!doctype html>\\n<html lang=\\"vi\\">\\n<head>\\n<meta charset=\\"utf-8\\">\\n<title>Canvas Laiber</title>\\n<style>\\n  body{margin:0;min-height:100vh;display:grid;place-items:center;font-family:system-ui,sans-serif;background:#e8f3fd}\\n  h1{color:#2374d1}\\n</style>\\n</head>\\n<body>\\n  <h1>Canvas Laiber</h1>\\n</body>\\n</html>\\n\`\`\`\\n");$("toolsPopover").classList.remove("show")};
$("mdBtn").onclick=function(){insertTemplate("\\n## Tiêu đề\\n**Chữ đậm**, \`code\`, [liên kết](https://example.com)\\n- Mục 1\\n- Mục 2\\n");$("toolsPopover").classList.remove("show")};
$("text").addEventListener("focus",function(){setTimeout(function(){scrollBottom(false)},260)});

/* Lightbox */
function openLightbox(src){$("lightboxImg").src=src;$("lightbox").classList.add("show")}
$("lightboxClose").onclick=function(){$("lightbox").classList.remove("show");$("lightboxImg").src=""};
$("lightbox").addEventListener("click",function(e){if(e.target===$("lightbox"))$("lightboxClose").click()});
document.addEventListener("keydown",function(e){if(e.key==="Escape"){$("lightboxClose").click();$("previewClose").click();$("sideMenu").classList.remove("show");$("toolsPopover").classList.remove("show")}});

/* Attachments */
function renderPreview(){
  var tray=$("previewTray");tray.innerHTML="";
  tray.classList.toggle("show",pendingImages.length+pendingFiles.length>0);
  pendingFiles.forEach(function(f,idx){
    var item=document.createElement("div");item.className="previewItem filePrev";
    item.innerHTML="<b>"+fileIcon(f.name,f.mime)+" "+esc(f.name)+"</b><small>"+fmtSize(f.size)+'</small><button type="button" aria-label="Bỏ file">✕</button>';
    item.querySelector("button").onclick=function(){pendingFiles.splice(idx,1);renderPreview();$("text").focus()};
    tray.appendChild(item);
  });
  pendingImages.forEach(function(img,idx){
    var item=document.createElement("div");item.className="previewItem";
    item.innerHTML='<img alt="Ảnh sắp gửi"><button type="button" aria-label="Bỏ ảnh">✕</button>';
    item.querySelector("img").src="data:"+img.mime+";base64,"+img.data;
    item.querySelector("button").onclick=function(){pendingImages.splice(idx,1);renderPreview();$("text").focus()};
    tray.appendChild(item);
  });
}
function blobToBase64(blob){return new Promise(function(resolve,reject){var r=new FileReader();r.onload=function(){resolve(String(r.result).split(",")[1])};r.onerror=reject;r.readAsDataURL(blob)})}
async function prepareImage(file){
  if(!file||["image/jpeg","image/png","image/webp","image/gif"].indexOf(file.type)<0)throw new Error("Chỉ hỗ trợ ảnh JPG, PNG, WebP hoặc GIF");
  if(file.size>12*1024*1024)throw new Error("Ảnh gốc quá lớn (tối đa 12 MB)");
  if(file.type==="image/gif"){if(file.size>1500*1024)throw new Error("GIF quá lớn (tối đa 1,5 MB)");return{mime:file.type,data:await blobToBase64(file),width:null,height:null}}
  var bmp;try{bmp=await createImageBitmap(file)}catch(e){bmp=await new Promise(function(resolve,reject){var im=new Image();im.onload=function(){resolve(im)};im.onerror=reject;im.src=URL.createObjectURL(file)})}
  var scale=Math.min(1,1280/Math.max(bmp.width,bmp.height)),cw=Math.max(1,Math.round(bmp.width*scale)),ch=Math.max(1,Math.round(bmp.height*scale));
  var canvas=document.createElement("canvas"),blob=null;
  for(var round=0;round<3;round++){
    canvas.width=cw;canvas.height=ch;canvas.getContext("2d").drawImage(bmp,0,0,cw,ch);
    var quality=.82;blob=null;
    for(var i=0;i<5;i++){
      blob=await new Promise(function(r){canvas.toBlob(r,"image/webp",quality)});
      if(!blob||blob.type!=="image/webp")blob=await new Promise(function(r){canvas.toBlob(r,"image/jpeg",quality)});
      if(blob&&blob.size<=650*1024)break;quality-=.14;
    }
    if(blob&&blob.size<=650*1024)break;
    cw=Math.max(320,Math.round(cw*.75));ch=Math.max(240,Math.round(ch*.75));
  }
  if(!blob)throw new Error("Không nén được ảnh này");
  if(blob.size>1500*1024)throw new Error("Ảnh sau nén vẫn quá lớn");
  return{mime:blob.type,data:await blobToBase64(blob),width:cw,height:ch};
}
async function addImageFiles(files){
  if(!peer){toast("Chọn người nhận trước nhé");return}
  var list=Array.prototype.slice.call(files||[]);
  for(var i=0;i<list.length;i++){
    var f=list[i];if(!f)continue;
    if(pendingImages.length+pendingFiles.length>=6){toast("Gửi tối đa 6 tệp mỗi lần");break}
    try{
      if(f.type&&["image/jpeg","image/png","image/webp","image/gif"].indexOf(f.type)>=0){pendingImages.push(await prepareImage(f))}
      else{
        if(f.size>8*1024*1024)throw new Error("Tệp "+f.name+" quá lớn (tối đa 8 MB)");
        if(!f.size)throw new Error("Tệp "+f.name+" trống");
        pendingFiles.push({name:f.name,mime:f.type||"application/octet-stream",size:f.size,data:await blobToBase64(f)});
      }
      renderPreview();
    }catch(e){toast(e.message)}
  }
  if(list.length)$("text").focus();
}
$("attachBtn").onclick=function(){$("imageInput").click()};
if($("popAttachBtn"))$("popAttachBtn").onclick=function(){$("toolsPopover").classList.remove("show");$("imageInput").click()};
$("imageInput").addEventListener("change",function(){addImageFiles(this.files);this.value=""});
$("text").addEventListener("paste",function(e){
  var items=(e.clipboardData&&e.clipboardData.items)||[],files=[];
  Array.prototype.forEach.call(items,function(it){if(it.kind==="file")files.push(it.getAsFile())});
  if(files.length){e.preventDefault();addImageFiles(files)}
});
var dragDepth=0;
["dragenter","dragover"].forEach(function(ev){$("main").addEventListener(ev,function(e){e.preventDefault();dragDepth++;$("main").classList.add("dragover")})});
$("main").addEventListener("dragleave",function(e){e.preventDefault();dragDepth=Math.max(0,dragDepth-1);if(!dragDepth)$("main").classList.remove("dragover")});
$("main").addEventListener("drop",function(e){e.preventDefault();dragDepth=0;$("main").classList.remove("dragover");addImageFiles(e.dataTransfer&&e.dataTransfer.files)});

$("composer").addEventListener("submit",function(e){
  e.preventDefault();
  var text=$("text").value.trim();if((!text&&!pendingImages.length&&!pendingFiles.length)||!peer)return;
  if(replyTo&&text){text="> ↩ "+replyTo.replace(/\\n/g," ").slice(0,240)+"\\n\\n"+text;replyTo=null;$("replyBar").classList.remove("show")}
  var now=Date.now(),signature=text+"|"+pendingImages.map(function(x){return x.data.slice(0,40)}).join(",")+"|"+pendingFiles.map(function(x){return x.name+x.size}).join(",");
  if(signature===lastSubmitText&&now-lastSubmitAt<900)return;
  lastSubmitText=signature;lastSubmitAt=now;
  $("text").value="";clearDraft();syncComposer();removeAiWelcome();
  var images=pendingImages.slice(),files=pendingFiles.slice();pendingImages=[];pendingFiles=[];renderPreview();
  var sentCaption=false;
  images.forEach(function(img,idx){
    var row=appendBubble({sender_id:me.id,receiver_id:peer.id,text:!sentCaption?text:"📷 Ảnh",created_at:now+idx,client_id:newClientId(),image_data:img.data,image_mime:img.mime,image_width:img.width,image_height:img.height});
    sentCaption=true;row.dataset.state="sending";statusText(row);queueSend(row);
  });
  files.forEach(function(f,idx){
    var row=appendBubble({sender_id:me.id,receiver_id:peer.id,text:!sentCaption?text:("📎 "+f.name),created_at:now+images.length+idx,client_id:newClientId(),file_data:f.data,file_name:f.name,file_mime:f.mime,file_size:f.size});
    sentCaption=true;row.dataset.state="sending";statusText(row);queueSend(row);
  });
  if(!images.length&&!files.length){
    var row=appendBubble({sender_id:me.id,receiver_id:peer.id,text:text,created_at:now,client_id:newClientId()});
    row.dataset.state="sending";statusText(row);queueSend(row);
  }
  refreshLayout();scrollBottom(true);$("text").focus();
});

/* Edge-swipe back on mobile */
var touchX=null;
document.addEventListener("touchstart",function(e){touchX=e.touches[0].clientX},{passive:true});
document.addEventListener("touchend",function(e){
  if(touchX!==null&&touchX<28&&e.changedTouches[0].clientX-touchX>85&&document.body.classList.contains("chatting"))$("backBtn").click();
  touchX=null;
},{passive:true});
if(window.visualViewport){
  var setVvh=function(){document.documentElement.style.setProperty("--vvh",window.visualViewport.height+"px")};
  window.visualViewport.addEventListener("resize",setVvh);setVvh();
}
/* Friends System UI */
var frTab="search",frData={incoming:[],outgoing:[],friends:[]},frTimer=null;
function updateFriendBadges(){
  var n=(frData.incoming||[]).length;
  var b=$("friendBadge"),d=$("frTabDot");
  if(b){b.textContent=n>9?"9+":String(n);b.classList.toggle("show",n>0)}
  if(d){d.textContent=n>9?"9+":String(n);d.classList.toggle("show",n>0)}
}
async function loadFriends(){
  try{
    var data=await api("/api/friends");
    frData={incoming:data.incoming||[],outgoing:data.outgoing||[],friends:data.friends||[]};
    updateFriendBadges();
    if($("friendsModal").classList.contains("show")&&frTab==="list")renderFriendList();
  }catch(e){}
}
function renderFriendAvatar(u){
  return '<div class="avatar sm" style="'+avatarStyle(u)+'">'+avatarInner(u)+(u.online?'<span class="dot"></span>':"")+'</div>';
}
function renderFriendList(){
  var box=$("frBody"),html="";
  if(frData.incoming.length){
    html+='<div class="frSecLabel">Lời mời nhận được ('+frData.incoming.length+')</div>';
    frData.incoming.forEach(function(u){
      html+='<div class="frRow">'+renderFriendAvatar(u)+'<div class="frInfo"><b>'+esc(u.display_name)+'</b><small>@'+esc(u.username)+'</small></div>'
        +'<div class="frActs"><button type="button" class="frAct" data-fr-accept="'+u.id+'">Chấp nhận</button><button type="button" class="frAct sec" data-fr-reject="'+u.id+'">Từ chối</button></div></div>';
    });
  }
  if(frData.outgoing.length){
    html+='<div class="frSecLabel">Đã gửi lời mời ('+frData.outgoing.length+')</div>';
    frData.outgoing.forEach(function(u){
      html+='<div class="frRow">'+renderFriendAvatar(u)+'<div class="frInfo"><b>'+esc(u.display_name)+'</b><small>@'+esc(u.username)+'</small></div>'
        +'<div class="frActs"><button type="button" class="frAct sec" data-fr-reject="'+u.id+'">Huỷ</button></div></div>';
    });
  }
  if(frData.friends.length){
    html+='<div class="frSecLabel">Bạn bè ('+frData.friends.length+')</div>';
    frData.friends.forEach(function(u){
      html+='<div class="frRow">'+renderFriendAvatar(u)+'<div class="frInfo"><b>'+esc(u.display_name)+'</b><small>@'+esc(u.username)+(u.online?" · đang hoạt động":"")+'</small></div>'
        +'<div class="frActs"><button type="button" class="frAct" data-fr-chat="'+u.id+'">Nhắn</button><button type="button" class="frAct danger" data-fr-unfriend="'+u.id+'">Huỷ kết bạn</button></div></div>';
    });
  }
  if(!html)html='<div class="frEmpty">Chưa có bạn bè hay lời mời nào.<br>Chuyển sang tab <b>Tìm bạn</b> để kết bạn nhé!</div>';
  box.innerHTML=html;
}
async function runFriendSearch(){
  var q=$("frSearchInput").value.trim(),box=$("frBody");
  if(q.replace(/^@+/,"").length<2){box.innerHTML='<div class="frEmpty">Nhập ít nhất 2 ký tự (@username hoặc tên hiển thị).</div>';return}
  box.innerHTML='<div class="frEmpty">Đang tìm…</div>';
  try{
    var data=await api("/api/friends/search?q="+encodeURIComponent(q));
    var list=data.users||[];
    if(!list.length){box.innerHTML='<div class="frEmpty">Không tìm thấy người dùng phù hợp.</div>';return}
    box.innerHTML=list.map(function(u){
      var act="";
      if(u.rel==="friend")act='<button type="button" class="frAct" data-fr-chat="'+u.id+'">Nhắn tin</button>';
      else if(u.rel==="outgoing")act='<button type="button" class="frAct sec" data-fr-reject="'+u.id+'">Huỷ lời mời</button>';
      else if(u.rel==="incoming")act='<button type="button" class="frAct" data-fr-accept="'+u.id+'">Chấp nhận</button>';
      else act='<button type="button" class="frAct" data-fr-add="'+u.id+'">Kết bạn</button>';
      return '<div class="frRow">'+renderFriendAvatar(u)+'<div class="frInfo"><b>'+esc(u.display_name)+'</b><small>@'+esc(u.username)+(u.online?" · đang hoạt động":"")+'</small></div><div class="frActs">'+act+'</div></div>';
    }).join("");
  }catch(e){box.innerHTML='<div class="frEmpty">'+esc(e.message)+'</div>'}
}
function setFrTab(tab){
  frTab=tab;
  Array.prototype.forEach.call(document.querySelectorAll(".frTab"),function(b){b.classList.toggle("on",b.dataset.frtab===tab)});
  $("frSearchBox").style.display=tab==="search"?"block":"none";
  if(tab==="search")runFriendSearch();
  else{loadFriends();renderFriendList()}
}
$("friendsBtn").onclick=function(){$("friendsModal").classList.add("show");setFrTab(frData.incoming.length?"list":"search");if(frTab==="search")setTimeout(function(){$("frSearchInput").focus()},50)};
$("friendsClose").onclick=function(){$("friendsModal").classList.remove("show")};
$("friendsModal").addEventListener("click",function(e){if(e.target===$("friendsModal"))$("friendsClose").click()});
Array.prototype.forEach.call(document.querySelectorAll(".frTab"),function(b){b.onclick=function(){setFrTab(b.dataset.frtab)}});
$("frSearchInput").addEventListener("input",function(){clearTimeout(frTimer);frTimer=setTimeout(runFriendSearch,250)});
$("frBody").addEventListener("click",async function(e){
  var add=e.target.closest("[data-fr-add]");
  if(add){
    add.disabled=true;
    try{var r=await api("/api/friends/request",{method:"POST",body:JSON.stringify({user_id:Number(add.dataset.frAdd)})});toast(r.status==="accepted"?"Đã trở thành bạn bè!":"Đã gửi lời mời kết bạn");await loadFriends();await loadUsers(true);if(frTab==="search")runFriendSearch()}
    catch(err){toast(err.message);add.disabled=false}
    return;
  }
  var acc=e.target.closest("[data-fr-accept]");
  if(acc){
    acc.disabled=true;
    try{await api("/api/friends/accept",{method:"POST",body:JSON.stringify({user_id:Number(acc.dataset.frAccept)})});toast("Đã chấp nhận kết bạn!");await loadFriends();await loadUsers(true);if(frTab==="search")runFriendSearch()}
    catch(err){toast(err.message);acc.disabled=false}
    return;
  }
  var rej=e.target.closest("[data-fr-reject]");
  if(rej){
    rej.disabled=true;
    try{await api("/api/friends/reject",{method:"POST",body:JSON.stringify({user_id:Number(rej.dataset.frReject)})});toast("Đã xoá lời mời");await loadFriends();if(frTab==="search")runFriendSearch()}
    catch(err){toast(err.message);rej.disabled=false}
    return;
  }
  var unf=e.target.closest("[data-fr-unfriend]");
  if(unf){
    unf.disabled=true;
    try{await api("/api/friends?user_id="+encodeURIComponent(unf.dataset.frUnfriend),{method:"DELETE"});toast("Đã huỷ kết bạn");await loadFriends();await loadUsers(true)}
    catch(err){toast(err.message);unf.disabled=false}
    return;
  }
  var ch=e.target.closest("[data-fr-chat]");
  if(ch){
    var uid=Number(ch.dataset.frChat);
    $("friendsModal").classList.remove("show");
    await loadUsers(true);
    var u=usersCache.find(function(x){return x.id===uid});
    if(u)openChat(u);
  }
});
document.addEventListener("keydown",function(e){if(e.key==="Escape")$("friendsClose").click()});

(async function(){try{var data=await api("/api/me");enterApp(data.user)}catch(e){}})();
</script>
<style>#imgJobs{display:none;flex-direction:column;gap:6px;padding:6px 10px 0;max-width:820px;width:100%;margin:0 auto;box-sizing:border-box}#imgJobs.has{display:flex}.imgJob{display:flex;align-items:center;gap:8px;background:#fff;border:1.5px dashed #7cc4f5;border-radius:14px;padding:6px 8px 6px 12px;box-shadow:0 4px 14px rgba(14,90,160,.12);font:13.5px/1.35 system-ui,sans-serif;color:#123;min-height:52px;box-sizing:border-box}.imgJob .ijMain{flex:1;min-width:0}.imgJob b{color:#0b6fc2;font-size:13.5px}.imgJob .pr{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;color:#345;cursor:pointer}.imgJob.open .pr{white-space:normal;display:-webkit-box;-webkit-line-clamp:4;-webkit-box-orient:vertical}.imgJob button{min-height:40px;min-width:40px;border:0;border-radius:999px;padding:6px 12px;background:#e8f3fd;color:#0b6fc2;font-weight:700;cursor:pointer;font-size:13px;flex:none}.imgJob .dots span{display:inline-block;width:6px;height:6px;border-radius:50%;background:#38a3e8;margin-left:3px;animation:imgDot 1s infinite}.imgJob .dots span:nth-child(2){animation-delay:.15s}.imgJob .dots span:nth-child(3){animation-delay:.3s}@keyframes imgDot{0%,100%{transform:translateY(0);opacity:.4}50%{transform:translateY(-4px);opacity:1}}@media(prefers-reduced-motion:reduce){.imgJob .dots span{animation:none}}@media(max-width:640px){#imgJobs{padding:6px 8px 0}.imgJob button{padding:6px 10px}}</style>
<div id="imgJobs" aria-live="polite"></div>
<script>(function(){var box=document.getElementById('imgJobs');if(!box)return;var dock=document.querySelector('.composerDock');if(dock&&dock.parentNode)dock.parentNode.insertBefore(box,dock);var prompts={};function esc(t){var d=document.createElement('div');d.textContent=t||'';return d.innerHTML}function dismissed(){try{return JSON.parse(localStorage.getItem('imgJobDismissed')||'[]')}catch(e){return[]}}function label(j){if(j.status==='queued')return 'Đang chờ #'+(j.position||1)+(j.ahead?' ('+j.ahead+' job phía trước)':'')+(j.eta_label?', '+j.eta_label:'');if(j.status==='processing')return 'Đang tạo ảnh…';if(j.status==='done')return 'Xong ✓';if(j.status==='failed')return 'Lỗi tạo ảnh — prompt vẫn được giữ';if(j.status==='cancelled')return 'Đã hủy';return j.status}async function load(){try{var r=await fetch('/api/image-jobs');if(!r.ok){box.innerHTML='';box.classList.remove('has');return}var d=await r.json();var dis=dismissed();var pid=Number(document.body.dataset.peerId||0);var jobs=(d.jobs||[]).filter(function(j){return j&&(!pid||!j.staff_id||j.staff_id===pid)&&j.status!=='done'&&j.status!=='cancelled'&&dis.indexOf(j.message_id)<0}).sort(function(a,b){return (a.created_at||0)-(b.created_at||0)}).slice(0,3);prompts={};jobs.forEach(function(j){prompts[j.message_id]=j.prompt||''});box.classList.toggle('has',jobs.length>0);box.innerHTML=jobs.map(function(j){return '<div class="imgJob" data-job="'+j.message_id+'"><div class="ijMain"><b>🎨 '+esc(label(j))+'</b>'+(j.status==='processing'||j.status==='queued'?'<span class="dots"><span></span><span></span><span></span></span>':'')+'<div class="pr" title="Bấm để xem chi tiết">'+esc(j.prompt)+'</div></div>'+(j.status==='queued'?'<button type="button" data-img-cancel="'+j.message_id+'">Hủy</button>':'')+(j.status==='failed'?'<button type="button" data-img-retry="'+j.message_id+'">Thử lại</button><button type="button" data-img-edit="'+j.message_id+'">Sửa prompt</button><button type="button" data-img-dismiss="'+j.message_id+'" aria-label="Ẩn">✕</button>':'')+'</div>'}).join('')}catch(e){}}function fillComposer(text,send){var inp=document.getElementById('text');if(!inp)return;inp.focus();inp.value=text;inp.dispatchEvent(new Event('input',{bubbles:true}));if(send){var f=document.getElementById('composer');if(f)f.dispatchEvent(new Event('submit',{bubbles:true,cancelable:true}))}}box.addEventListener('click',async function(e){var pr=e.target.closest('.pr');if(pr){pr.closest('.imgJob').classList.toggle('open');return}var c=e.target.closest('[data-img-cancel]');if(c){c.disabled=true;await fetch('/api/image-jobs/cancel',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({message_id:Number(c.dataset.imgCancel)})}).catch(function(){});load();return}var rt=e.target.closest('[data-img-retry]');if(rt){fillComposer(prompts[rt.dataset.imgRetry]||'',true);setTimeout(load,1200);return}var ed=e.target.closest('[data-img-edit]');if(ed){fillComposer(prompts[ed.dataset.imgEdit]||'',false);return}var dm=e.target.closest('[data-img-dismiss]');if(dm){var dis=dismissed();dis.push(Number(dm.dataset.imgDismiss));try{localStorage.setItem('imgJobDismissed',JSON.stringify(dis.slice(-50)))}catch(err){}load();return}});window.__imgJobsReload=load;load();setInterval(load,4000);})();</script>
</script>
</body>
</html>`;

let aiTablesReady=false;
async function ensureAiTables(env){
  if(aiTablesReady)return;
  await env.DB.batch([
    env.DB.prepare("CREATE TABLE IF NOT EXISTS ai_threads (id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, title TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_ai_threads_user ON ai_threads(user_id, updated_at DESC)"),
    env.DB.prepare("CREATE TABLE IF NOT EXISTS ai_thread_map (message_id INTEGER PRIMARY KEY, thread_id TEXT NOT NULL)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_ai_tmap_thread ON ai_thread_map(thread_id, message_id)")
  ]);
  aiTablesReady=true;
}
function validThreadId(v){
  const s=String(v||"").trim();
  if(!s||s==="default")return null;
  return /^[a-zA-Z0-9_-]{6,64}$/.test(s)?s:null;
}
function cleanThreadTitle(text){
  const s=String(text||"").replace(/^>\s*↩[^\n]*\n+/,"").replace(/```[\s\S]*?```/g,"[Code]").replace(/[#*_`>~]+/g,"").replace(/\s+/g," ").trim();
  return (s||"Cuộc trò chuyện mới").slice(0,48);
}
async function mapMessageThread(env,messageId,threadId,userId,titleHint){
  if(!threadId||!messageId)return;
  await ensureAiTables(env);
  const now=Date.now();
  await env.DB.prepare("INSERT OR REPLACE INTO ai_thread_map(message_id,thread_id) VALUES(?,?)").bind(messageId,threadId).run();
  if(titleHint){
    await env.DB.prepare("UPDATE ai_threads SET updated_at=?, title=CASE WHEN title='Cuộc trò chuyện mới' THEN ? ELSE title END WHERE id=? AND user_id=?")
      .bind(now,cleanThreadTitle(titleHint),threadId,userId).run();
  }else{
    await env.DB.prepare("UPDATE ai_threads SET updated_at=? WHERE id=? AND user_id=?").bind(now,threadId,userId).run();
  }
}

function staffUsernames(env) {
  const set = new Set(["staff1", "laiberstaff1", "laiberstaff2"]);
  for (const v of [env && env.STAFF_USERNAME, env && env.STAFF_USERNAMES]) {
    for (const part of String(v || "").split(",")) {
      const u = part.trim().toLowerCase();
      if (u) set.add(u);
    }
  }
  return [...set];
}
function isStaffUsername(username, env) {
  const u = String(username || "").trim().toLowerCase();
  return !!u && staffUsernames(env).includes(u);
}
async function staffIds(env) {
  const names = staffUsernames(env);
  const rows = await env.DB.prepare(
    "SELECT id FROM users WHERE LOWER(username) IN (" + names.map(() => "?").join(",") + ")"
  ).bind(...names).all();
  return (rows.results || []).map(r => r.id);
}
async function sharedStaffId(env) {
  // Một tài khoản/hộp thư staff chung duy nhất khách thấy (LAI = laiberstaff1).
  // Mỗi staff giữ credential/token riêng, server chia luồng bằng worker_id.
  const row = await env.DB.prepare(
    "SELECT id FROM users WHERE LOWER(username) IN ('laiberstaff1','staff1') ORDER BY CASE LOWER(username) WHEN 'laiberstaff1' THEN 0 ELSE 1 END LIMIT 1"
  ).first().catch(() => null);
  if (row) return row.id;
  const ids = await staffIds(env);
  return ids.length ? ids[0] : null;
}
let socialTablesReady = false;
async function ensureSocialTables(env) {
  if (socialTablesReady) return;
  await env.DB.batch([
    env.DB.prepare("CREATE TABLE IF NOT EXISTS friendships (user_a INTEGER NOT NULL, user_b INTEGER NOT NULL, status TEXT NOT NULL, requester_id INTEGER NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY (user_a, user_b))"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_friendships_a ON friendships(user_a, status)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_friendships_b ON friendships(user_b, status)"),
    env.DB.prepare("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE username='laiber')"),
    env.DB.prepare("DELETE FROM users WHERE username='laiber'"),
    env.DB.prepare("UPDATE users SET display_name='LAI' WHERE LOWER(username) IN ('staff1','laiberstaff1')")
  ]);
  socialTablesReady = true;
}
function friendPair(a, b) {
  const x = Number(a), y = Number(b);
  return x < y ? [x, y] : [y, x];
}
async function canChat(env, userA, userB) {
  if (!userA || !userB) return false;
  if (isStaffUsername(userA.username, env) || isStaffUsername(userB.username, env)) return true;
  await ensureSocialTables(env);
  const [a, b] = friendPair(userA.id, userB.id);
  const row = await env.DB.prepare("SELECT 1 AS ok FROM friendships WHERE user_a=? AND user_b=? AND status='accepted'").bind(a, b).first();
  return !!row;
}

async function loadBotHistory(env, botId, customerId, beforeMessageId, limit = 12, threadId = null) {
  try {
    await ensureAiTables(env);
    let rows;
    if (threadId && threadId !== "default") {
      rows = await env.DB.prepare(
        `SELECT m.sender_id, m.text FROM messages m
         JOIN ai_thread_map tm ON tm.message_id = m.id
         WHERE tm.thread_id = ?
           AND ((m.sender_id=? AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=?))
           AND m.id < ?
         ORDER BY m.id DESC LIMIT ?`
      ).bind(threadId, customerId, botId, botId, customerId, beforeMessageId, limit).all();
    } else {
      rows = await env.DB.prepare(
        `SELECT m.sender_id, m.text FROM messages m
         LEFT JOIN ai_thread_map tm ON tm.message_id = m.id
         WHERE tm.message_id IS NULL
           AND ((m.sender_id=? AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=?))
           AND m.id < ?
         ORDER BY m.id DESC LIMIT ?`
      ).bind(customerId, botId, botId, customerId, beforeMessageId, limit).all();
    }
    return (rows.results || [])
      .reverse()
      .filter(r => r.text && !/^⏳ Mình nhận rồi, việc này cần xử lý kỹ hơn/.test(r.text))
      .map(r => ({ role: r.sender_id === botId ? "model" : "user", text: String(r.text).slice(0, 4000) }));
  } catch (e) {
    return [];
  }
}

async function loadMessageImageBase64(env, messageId) {
  try {
    const row = await env.DB.prepare("SELECT mime, data FROM message_images WHERE message_id=?").bind(messageId).first();
    if (!row || !row.data) return null;
    const bytes = row.data instanceof ArrayBuffer
      ? new Uint8Array(row.data)
      : ArrayBuffer.isView(row.data)
        ? new Uint8Array(row.data.buffer, row.data.byteOffset, row.data.byteLength)
        : Array.isArray(row.data)
          ? Uint8Array.from(row.data)
          : Uint8Array.from(Object.values(row.data || {}));
    return { mime: row.mime || "image/jpeg", data: b64(bytes) };
  } catch (e) {
    return null;
  }
}

async function laiberReply(env, text, name, history = [], imageInfo = null) {
  const cleanText = String(text || "").trim();
  const t = cleanText.toLowerCase();
  // Chỗ gắn API thật: đặt secret GEMINI_API_KEY cho Worker laiber-chat là bot dùng Gemini đa lượt + đọc ảnh.
  if (env.GEMINI_API_KEY) {
    const contents = [];
    for (const h of history) {
      if (!h || !h.text) continue;
      if (contents.length && contents[contents.length - 1].role === h.role) {
        contents[contents.length - 1].parts[0].text += "\n" + h.text;
      } else {
        contents.push({ role: h.role, parts: [{ text: h.text }] });
      }
    }
    const userParts = [{ text: cleanText || "Hãy mô tả ảnh này giúp mình." }];
    if (imageInfo && imageInfo.data && imageInfo.mime) {
      userParts.push({ inlineData: { mimeType: imageInfo.mime, data: imageInfo.data } });
    }
    if (contents.length && contents[contents.length - 1].role === "user") {
      contents[contents.length - 1].parts.push(...userParts);
    } else {
      contents.push({ role: "user", parts: userParts });
    }
    // Gemini expects first turn to be user
    while (contents.length && contents[0].role !== "user") contents.shift();

    const sysText = [
      "Bạn là Laiber, trợ lý AI thông minh, thân thiện và tự nhiên trên Laiber Chat.",
      "Người bạn đang trò chuyện tên là: " + (name || "bạn") + ".",
      "Luôn trả lời bằng tiếng Việt rõ ràng, mạch lạc, đúng trọng tâm (trừ khi người dùng yêu cầu ngôn ngữ khác).",
      "Trình bày câu trả lời đẹp bằng Markdown khi phù hợp: dùng tiêu đề (##), danh sách gạch đầu dòng/đánh số, bảng biểu, chữ **đậm**, và khối code có ghi rõ ngôn ngữ (```js, ```python, ...).",
      "Nếu người dùng muốn tạo giao diện HTML/CSS/JS để xem thử trực tiếp, dùng khối ```canvas hoặc ```html hoàn chỉnh."
    ].join(" ");

    const payload = JSON.stringify({
      systemInstruction: { parts: [{ text: sysText }] },
      contents,
      generationConfig: { temperature: 0.7, maxOutputTokens: 4096 }
    });

    for (const model of ["gemini-2.5-flash", "gemini-2.0-flash"]) {
      try {
        const r = await fetch("https://generativelanguage.googleapis.com/v1beta/models/" + model + ":generateContent?key=" + encodeURIComponent(env.GEMINI_API_KEY), {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: payload
        });
        if (!r.ok) continue;
        const d = await r.json();
        const cand = d && d.candidates && d.candidates[0];
        const parts = cand && cand.content && Array.isArray(cand.content.parts) ? cand.content.parts : [];
        const out = parts.map(p => p.text || "").join("").trim();
        if (out) return out.slice(0, 16000);
      } catch (e) {}
    }
  }
  if (/^(hi|hello|chào|chao|alo|ê|hey)\b/.test(t)) {
    return "Chào **" + name + "**! Mình là **Laiber**, trợ lý AI trên Laiber Chat.\n\nMình có thể giúp bạn:\n- Trò chuyện, giải đáp nhanh câu hỏi cơ bản\n- Tính toán biểu thức nhanh (vd: `125 * 48`)\n- Xem ngày giờ Việt Nam hiện tại\n\nBạn đang cần mình hỗ trợ gì nào?";
  }
  if (t.includes("bạn là ai") || t.includes("ban la ai") || t.includes("giới thiệu")) {
    return "Mình là **Laiber** — trợ lý AI tích hợp trong **Laiber Chat** (không phải người thật).\n\nKhi Worker được gắn `GEMINI_API_KEY`, mình sẽ trò chuyện đa lượt, đọc hiểu hình ảnh, viết code và giải thích chuyên sâu như một AI đầy đủ.";
  }
  if (t.includes("mấy giờ") || t.includes("may gio") || t.includes("hôm nay ngày")) {
    const now = new Date();
    const timeStr = now.toLocaleTimeString("vi-VN", { timeZone: "Asia/Saigon", hour: "2-digit", minute: "2-digit" });
    const dateStr = now.toLocaleDateString("vi-VN", { timeZone: "Asia/Saigon", weekday: "long", day: "2-digit", month: "2-digit", year: "numeric" });
    return "Bây giờ là **" + timeStr + "**, " + dateStr + " *(giờ Việt Nam)*.";
  }
  if (t.includes("cảm ơn") || t.includes("cam on") || t.includes("thanks")) {
    return "Không có gì đâu **" + name + "**! Cần gì cứ nhắn mình nhé 😊";
  }
  if (t.includes("tạm biệt") || t.includes("tam biet") || t.includes("bye")) {
    return "Tạm biệt **" + name + "**, chúc bạn một ngày thật vui vẻ và hiệu quả 👋";
  }
  const m = t.match(/(-?\d+(?:\.\d+)?)\s*([+\-*/x×:])\s*(-?\d+(?:\.\d+)?)/);
  if (m) {
    const a = parseFloat(m[1]), op = m[2], b = parseFloat(m[3]);
    const v = op === "+" ? a + b : op === "-" ? a - b : (op === "/" || op === ":") ? (b ? a / b : NaN) : a * b;
    if (isFinite(v)) {
      const disp = Number.isInteger(v) ? String(v) : String(Math.round(v * 1e6) / 1e6);
      return "Kết quả của phép tính:\n\n`" + a + " " + op + " " + b + "` = **" + disp + "**";
    }
  }
  if (/\b(tạo web|tao web|viết html|viet html|tạo game|tao game|giao diện|giao dien|canvas|đồng hồ|dong ho|preview)\b/.test(t)) {
    return "Đây là **mẫu Canvas tương tác** để bạn xem thử trực tiếp ngay bên cạnh (chỉnh code hoặc bấm **Chạy lại** để test):\n\n```canvas\n<!doctype html>\n<html lang=\"vi\">\n<head>\n<meta charset=\"utf-8\">\n<style>\n  body{margin:0;min-height:100vh;display:grid;place-items:center;font-family:system-ui,sans-serif;background:linear-gradient(135deg,#e8f3fd,#dbeafe);color:#0f172a}\n  .card{background:#fff;padding:28px 32px;border-radius:20px;box-shadow:0 16px 40px rgba(37,99,235,.16);text-align:center;min-width:260px}\n  .time{font-size:40px;font-weight:700;letter-spacing:.04em;color:#2563eb;font-variant-numeric:tabular-nums}\n  .date{color:#64748b;font-size:14px;margin:6px 0 18px}\n  button{border:0;background:#2563eb;color:#fff;padding:10px 18px;border-radius:999px;font-weight:600;cursor:pointer}\n  button:hover{background:#1d4ed8}\n  .cnt{margin-top:12px;font-size:14px;color:#334155}\n</style>\n</head>\n<body>\n  <div class=\"card\">\n    <div class=\"time\" id=\"clock\">--:--:--</div>\n    <div class=\"date\" id=\"date\"></div>\n    <button id=\"btn\">Bấm thử +1</button>\n    <div class=\"cnt\">Số lần bấm: <b id=\"n\">0</b></div>\n  </div>\n  <script>\n    let n=0;\n    const tick=()=>{const d=new Date();document.getElementById('clock').textContent=d.toLocaleTimeString('vi-VN');document.getElementById('date').textContent=d.toLocaleDateString('vi-VN',{weekday:'long',day:'2-digit',month:'2-digit',year:'numeric'});};\n    tick();setInterval(tick,1000);\n    document.getElementById('btn').onclick=()=>{n++;document.getElementById('n').textContent=n;console.log('Đã bấm lần',n);};\n  <\/script>\n</body>\n</html>\n```\n\n> Gắn secret `GEMINI_API_KEY` cho Worker là mình sẽ tự thiết kế và sinh web/game/app tuỳ ý theo đúng mô tả của bạn!";
  }
  if (/\b(code|html|canvas|ví dụ|example)\b/.test(t)) {
    return "Mình đang chạy ở **chế độ cơ bản** nên chưa tự sinh code tùy biến được. Tuy nhiên bạn có thể thử chèn khối code hoặc Canvas mẫu bằng nút **Công cụ (+)** ở thanh nhập tin nhắn.\n\nVí dụ:\n```js\nconst greeting = (name) => `Chào ${name}!`;\nconsole.log(greeting(\"" + name + "\"));\n```\n\n> Gắn secret `GEMINI_API_KEY` cho Worker là mình có thể viết, debug và giải thích code đầy đủ cho bạn!";
  }
  return "Mình đã nhận được tin nhắn của **" + name + "**:\n> " + cleanText.replace(/\n+/g, " ").slice(0, 180) + "\n\nHiện mình đang ở **chế độ trả lời cơ bản** trên Laiber Chat nên chỉ xử lý được chào hỏi, hỏi giờ và phép tính đơn giản. Khi quản trị viên gắn `GEMINI_API_KEY`, mình sẽ trò chuyện thông minh, nhớ ngữ cảnh và đọc ảnh đầy đủ.";
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;
    try {
      if (path === "/" || path === "/index.html") {
        const etag='"lc-'+HTML.length+'-20261228tele1"';
        if(request.headers.get("If-None-Match")===etag)return new Response(null,{status:304,headers:{"ETag":etag,"Cache-Control":"public, max-age=60, stale-while-revalidate=86400"}});
        return new Response(HTML, { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "public, max-age=60, stale-while-revalidate=86400", "ETag": etag } });
      }
      if (path === "/health") { let queue=null; try{await ensureQueue(env);const q=await env.DB.prepare("SELECT status,COUNT(*) AS c,MIN(created_at) AS oldest FROM support_jobs GROUP BY status").all();queue={};for(const r of q.results)queue[r.status]=r.c;queue.oldest_queued_wait_ms=queue.queued?Math.max(0,Date.now()-(q.results.find(r=>r.status==="queued")?.oldest||Date.now())):0;try{const iq=await env.DB.prepare("SELECT status,COUNT(*) AS c,MIN(created_at) AS oldest FROM support_jobs WHERE kind='image' GROUP BY status").all();queue.image={};for(const r of iq.results)queue.image[r.status]=r.c;queue.image.oldest_queued_wait_ms=queue.image.queued?Math.max(0,Date.now()-(iq.results.find(r=>r.status==='queued')?.oldest||Date.now())):0;queue.image.parallel_limit=imageParallelLimit(env);}catch(e){}}catch(e){} return json({ ok: true, service: "laiber-chat", realtime: !!env.REALTIME, queue, capacity:{target_concurrent_customers:1000,target_note:'1000 online/nhắn rải rác; 1000 khách cùng chờ staff rep bị giới hạn bởi tốc độ rep/model, hàng đợi xếp công bằng + 429 rõ ràng khi quá tải',...QUEUE_LIMITS} }); }

      if (path === "/api/register" && request.method === "POST") {
        const b = await body(request);
        const username = String(b.username || "").trim().toLowerCase();
        const password = String(b.password || "");
        const display = String(b.display_name || "").trim().slice(0, 40) || username;
        if (!/^[a-z0-9_]{3,24}$/.test(username)) return json({ error: "Tên đăng nhập 3–24 ký tự, chỉ a-z, 0-9, _" }, 400);
        if (password.length < 6 || password.length > 72) return json({ error: "Mật khẩu cần 6–72 ký tự" }, 400);
        if (reservedName(username, display)) return json({ error: "Tên này dành cho quản trị/trợ lý chính thức, chọn tên khác nhé" }, 400);
        const regKey = "reg|" + ipKey(request);
        if (await attemptBlocked(env, regKey, 20, 3600000)) return json({ error: "Tạo tài khoản quá nhiều lần, thử lại sau nhé" }, 429);
        await attemptHit(env, regKey, 3600000);
        const exists = await env.DB.prepare("SELECT id FROM users WHERE username=?").bind(username).first();
        if (exists) return json({ error: "Tên đăng nhập đã có người dùng" }, 409);
        const { salt, hash } = await hashPassword(password);
        const now = Date.now();
        const res = await env.DB.prepare(
          "INSERT INTO users(username,display_name,pass_salt,pass_hash,created_at,last_seen) VALUES(?,?,?,?,?,?)"
        ).bind(username, display, salt, hash, now, now).run();
        const id = res.meta.last_row_id;
        const token = await makeSession(env, id);
        return json({ user: { id, username, display_name: display } }, 200, { "Set-Cookie": sessionCookie(token) });
      }

      if (path === "/api/login" && request.method === "POST") {
        const b = await body(request);
        const username = String(b.username || "").trim().toLowerCase();
        const password = String(b.password || "");
        const loginKey = "login|" + ipKey(request) + "|" + username;
        const loginUserKey = "loginuser|" + username;
        if (await attemptBlocked(env, loginKey, 8, 15*60000) || await attemptBlocked(env, loginUserKey, 30, 15*60000)) return json({ error: "Đăng nhập sai quá nhiều lần, thử lại sau ít phút nhé" }, 429);
        const user = await env.DB.prepare("SELECT * FROM users WHERE username=?").bind(username).first();
        if (!user) {
          await hashPassword(password, "AAAAAAAAAAAAAAAAAAAAAA=="); // cân thời gian, không lộ tài khoản có tồn tại hay không
          await attemptHit(env, loginKey, 15*60000); await attemptHit(env, loginUserKey, 15*60000);
          return json({ error: "Sai tên đăng nhập hoặc mật khẩu" }, 401);
        }
        const { hash } = await hashPassword(password, user.pass_salt);
        if (!timingSafeEqual(hash, user.pass_hash)) {
          await attemptHit(env, loginKey, 15*60000); await attemptHit(env, loginUserKey, 15*60000);
          return json({ error: "Sai tên đăng nhập hoặc mật khẩu" }, 401);
        }
        await env.DB.prepare("DELETE FROM login_attempts WHERE k IN (?,?)").bind(loginKey, loginUserKey).run();
        await touch(env, user.id);
        const token = await makeSession(env, user.id);
        return json({ user: { id: user.id, username: user.username, display_name: user.display_name } }, 200, { "Set-Cookie": sessionCookie(token) });
      }


      if (path === "/api/staff/login" && request.method === "POST") {
        const b = await body(request);
        const username = String(b.username || "").trim().toLowerCase();
        const password = String(b.password || "");
        const loginKey = "login|" + ipKey(request) + "|" + username;
        const loginUserKey = "loginuser|" + username;
        if (await attemptBlocked(env, loginKey, 8, 15*60000) || await attemptBlocked(env, loginUserKey, 30, 15*60000)) return json({ error: "Đăng nhập sai quá nhiều lần" }, 429);
        const user = await env.DB.prepare("SELECT * FROM users WHERE username=?").bind(username).first();
        let ok=false;
        if(user&&isStaffUsername(user.username,env)){ const { hash } = await hashPassword(password, user.pass_salt); ok=timingSafeEqual(hash,user.pass_hash); }
        else if(user){ await hashPassword(password, user.pass_salt); }
        else await hashPassword(password, "AAAAAAAAAAAAAAAAAAAAAA==");
        if(!ok){ await attemptHit(env,loginKey,15*60000); await attemptHit(env,loginUserKey,15*60000); return json({error:"Sai tên đăng nhập hoặc mật khẩu"},401); }
        await env.DB.prepare("DELETE FROM login_attempts WHERE k IN (?,?)").bind(loginKey,loginUserKey).run();
        const token = await makeSession(env,user.id,365); await touch(env,user.id);
        return json({ok:true,token_type:"Bearer",access_token:token,expires_in:365*24*3600,user:{id:user.id,username:user.username,display_name:user.display_name}});
      }
      if (path === "/api/staff/ws") {
        const staff = await staffUser(request,env);
        if(!staff) return json({error:"Chưa xác thực staff"},401);
        if(request.headers.get("Upgrade")!=="websocket") return json({ok:true,ws:"wss://"+url.host+"/api/staff/ws",auth:"Authorization: Bearer <token>",events:["message","read","ping"],note:"Send {type:pong} on ping; reply via POST /api/staff/reply"},200);
        if(!env.REALTIME) return json({error:"Realtime chưa sẵn sàng, dùng long-poll"},503);
        const stub=env.REALTIME.get(env.REALTIME.idFromName("user:"+staff.id));
        return stub.fetch(request);
      }
      if (path.startsWith("/api/staff/")) {
        const staff = await staffUser(request,env);
        if(!staff) return json({error:"Chưa xác thực staff"},401);
        if(!(await staffRate(env,staff.id,600))) return json({error:"Quá nhiều yêu cầu, chờ một phút"},429);
        await touch(env,staff.id);
        if(path==="/api/staff/revoke"&&request.method==="POST"){
          const bt=bearerToken(request)||cookieToken(request);
          if(bt&&!(env.STAFF_API_TOKEN&&timingSafeEqual(bt,String(env.STAFF_API_TOKEN))))
            await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha256(bt)).run();
          return json({ok:true,revoked:true});
        }
        if((path==="/api/staff/unread"||path==="/api/staff/poll"||path==="/api/staff/history"||path==="/api/staff/unanswered")&&request.method==="GET"){
          await ensureImageTable(env);await ensureFileTables(env);
          const after=Math.max(0,parseInt(url.searchParams.get("after")||"0",10)||0);
          const limit=Math.min(100,Math.max(1,parseInt(url.searchParams.get("limit")||"50",10)||50));
          const wait=path.endsWith("/poll")?Math.min(55,Math.max(0,parseInt(url.searchParams.get("wait")||"25",10)||0)):0;
          const mode=path.endsWith("/unanswered")?"unanswered":(path.endsWith("/history")?"history":"all");
          const fromUsername=String(url.searchParams.get("from_username")||"").trim().toLowerCase();
          await ensureIndexes(env);
          // QUAN TRỌNG: poll/unread/history trả MỌI tin khách gửi tới staff có id>after,
          // BẤT KỂ đã xem (read_at) hay chưa. Trước đây lọc read_at IS NULL nên tin staff
          // đã mở trên web biến mất khỏi poll — staff API không bắt được để trả lời.
          // Muốn chỉ tin chưa được staff trả lời: dùng /api/staff/unanswered.
          const sIds=await staffIds(env); if(!sIds.includes(staff.id))sIds.push(staff.id);
          const sPh=sIds.map(()=>'?').join(',');
          const queryMsgs=()=>env.DB.prepare(`SELECT m.id,m.sender_id,m.receiver_id,m.text,m.created_at,m.read_at,m.client_id,
              u.username AS sender_username,u.display_name AS sender_display_name,
              CASE WHEN m.read_at IS NULL THEN 0 ELSE 1 END AS read,
              CASE WHEN EXISTS(SELECT 1 FROM messages r WHERE r.sender_id IN (${sPh}) AND r.receiver_id=m.sender_id AND r.id>m.id) THEN 1 ELSE 0 END AS answered,
              CASE WHEN i.message_id IS NULL THEN 0 ELSE 1 END AS has_image,i.mime AS image_mime,i.width AS image_width,i.height AS image_height,
              CASE WHEN f.message_id IS NULL THEN 0 ELSE 1 END AS has_file,f.name AS file_name,f.mime AS file_mime,f.size AS file_size
              FROM messages m JOIN users u ON u.id=m.sender_id LEFT JOIN message_images i ON i.message_id=m.id LEFT JOIN message_files f ON f.message_id=m.id
              WHERE m.receiver_id IN (${sPh}) AND m.id>?
                AND (?='' OR u.username=?)
                AND (?<>'unanswered' OR NOT EXISTS(SELECT 1 FROM messages r2 WHERE r2.sender_id IN (${sPh}) AND r2.receiver_id=m.sender_id AND r2.id>m.id))
              ORDER BY m.id ASC LIMIT ?`).bind(...sIds,...sIds,after,fromUsername,fromUsername,mode,...sIds,limit).all();
          let rows=await queryMsgs();
          if(!rows.results.length&&wait>0&&env.REALTIME){
            // Wait on the Durable Object signal instead of scanning D1 every 2s:
            // one D1 query before, one after wake-up. Near-zero free-tier reads.
            try{
              const stub=env.REALTIME.get(env.REALTIME.idFromName("user:"+staff.id));
              await stub.fetch("https://realtime/wait?ms="+(wait*1000));
            }catch(e){await new Promise(r=>setTimeout(r,Math.min(wait,5)*1000));}
            rows=await queryMsgs();
          }else if(!rows.results.length&&wait>0){
            await new Promise(r=>setTimeout(r,Math.min(wait,5)*1000));
            rows=await queryMsgs();
          }
          const msgs=rows.results.map(m=>({...m,unanswered:m.answered?0:1,image_url:m.has_image?"/api/image?id="+m.id:null,file_url:m.has_file?"/api/file?id="+m.id:null}));
          return json({ok:true,user:staff,mode,semantics:mode==="unanswered"?"Tin khách id>after chưa có tin staff trả lời sau đó (kể cả đã xem)":"Mọi tin khách id>after, kể cả đã xem (read=1) và đã trả lời (answered=1)",messages:msgs,next_after:msgs.length?msgs[msgs.length-1].id:after,poll_after_seconds:0,realtime:!!env.REALTIME,ws_path:"/api/staff/ws",media_auth:"GET image_url/file_url kèm header Authorization: Bearer <token> (chỉ người gửi/nhận xem được, người ngoài 404)"});
        }

        if(path==="/api/staff/queue"&&request.method==="GET"){
          await ensureQueue(env);await ensureImageTable(env);await ensureFileTables(env);
          const limit=Math.min(100,Math.max(1,parseInt(url.searchParams.get("limit")||"50",10)||50));
          const rows=await env.DB.prepare(`SELECT j.*,m.text,u.username AS customer_username,u.display_name AS customer_display_name,
            CASE WHEN i.message_id IS NULL THEN 0 ELSE 1 END AS has_image,
            CASE WHEN f.message_id IS NULL THEN 0 ELSE 1 END AS has_file,f.name AS file_name,f.mime AS file_mime,f.size AS file_size
            FROM support_jobs j JOIN messages m ON m.id=j.message_id JOIN users u ON u.id=j.customer_id
            LEFT JOIN message_images i ON i.message_id=j.message_id LEFT JOIN message_files f ON f.message_id=j.message_id
            WHERE j.status IN ('queued','processing')
            ORDER BY j.priority DESC,j.created_at ASC,j.message_id ASC LIMIT ?`).bind(limit).all();
          const now=Date.now();
          return json({ok:true,jobs:rows.results.map(j=>({...j,wait_ms:Math.max(0,now-j.created_at),image_url:j.has_image?"/api/image?id="+j.message_id:null,file_url:j.has_file?"/api/file?id="+j.message_id:null})),metrics:await queueMetrics(env,staff.id)});
        }
        if(path==="/api/staff/claim"&&request.method==="POST"){
          if(!(await staffRate(env,staff.id,300,"claim")))return json({error:"Claim quá nhanh, chờ một phút",retry_after_seconds:60},429);
          const b=await body(request);
          const workerId=/^[A-Za-z0-9_.:-]{1,80}$/.test(String(b.worker_id||""))?String(b.worker_id):"staff-"+staff.id;
          await ensureImageTable(env);await ensureFileTables(env);
          const jobs=await claimJobs(env,staff.id,workerId,b.limit,parseInt(b.message_id||"0",10)||0,b.kind);
          return json({ok:true,worker_id:workerId,jobs,claimed:jobs.length,lease_ms:QUEUE_LIMITS.leaseMs,
            note:"Khóa nguyên tử theo message_id; worker khác không claim trùng. Trả lời kèm reply_to_message_id + worker_id, hoặc gọi /complete."});
        }
        if((path==="/api/staff/complete"||path==="/api/staff/fail"||path==="/api/staff/heartbeat")&&request.method==="POST"){
          const b=await body(request);const messageId=parseInt(b.message_id||"0",10);
          const workerId=/^[A-Za-z0-9_.:-]{1,80}$/.test(String(b.worker_id||""))?String(b.worker_id):"staff-"+staff.id;
          if(!messageId)return json({error:"Thiếu message_id"},400);
          if(path.endsWith("/heartbeat")){
            await ensureQueue(env);const nowHb=Date.now();
            const r=await env.DB.prepare(`UPDATE support_jobs SET lease_until=MIN(?,claimed_at+?) WHERE message_id=? AND status='processing' AND claimed_by=? AND claimed_at>?`)
              .bind(nowHb+QUEUE_LIMITS.leaseMs,QUEUE_LIMITS.maxHoldMs,messageId,workerId,nowHb-QUEUE_LIMITS.maxHoldMs).run();
            return r.meta?.changes?json({ok:true,message_id:messageId,lease_ms:QUEUE_LIMITS.leaseMs,max_hold_ms:QUEUE_LIMITS.maxHoldMs}):json({error:"Job không thuộc worker này, đã hết khóa hoặc quá timeout tổng"},409);
          }
          const ok=await finishJob(env,staff.id,messageId,workerId,path.endsWith("/fail")?{message:b.error||"worker failed",reported:b.reported===true}:null);
          return ok?json({ok:true,message_id:messageId,status:path.endsWith("/fail")?(b.reported===true?"failed_reported_no_requeue":"requeued_or_failed"):"done",reported:b.reported===true}):json({error:"Job không thuộc worker này hoặc đã xong"},409);
        }
        if(path==="/api/staff/image-queue"&&request.method==="GET"){
          await ensureQueue(env);const limit=Math.min(200,Math.max(1,parseInt(url.searchParams.get("limit")||"100",10)||100));
          const rows=await env.DB.prepare(`SELECT j.message_id,j.customer_id,j.status,j.attempts,j.created_at,j.started_at,j.lease_until,m.text AS prompt,u.username AS customer_username FROM support_jobs j JOIN messages m ON m.id=j.message_id JOIN users u ON u.id=j.customer_id WHERE j.kind='image' AND j.status IN ('queued','processing') ORDER BY j.created_at ASC,j.message_id ASC LIMIT ?`).bind(limit).all();
          const jobs=[];for(const r of rows.results)jobs.push({...r,...(await imageJobInfo(env,r.message_id))});
          return json({ok:true,kind:'image',jobs,metrics:(await queueMetrics(env,staff.id)).image});
        }
        if(path==="/api/staff/typing"&&request.method==="POST"){
          const b=await body(request);
          let to=parseInt(b.to||b.receiver_id||"0",10);
          if(!to&&b.to_username){const p0=await env.DB.prepare("SELECT id FROM users WHERE username=?").bind(String(b.to_username).trim().toLowerCase()).first();to=p0?p0.id:0;}
          if(!to)return json({error:"Người nhận không hợp lệ"},400);
          const state=["typing","processing","writing_code","creating_image","off"].includes(String(b.state||""))?String(b.state):"processing";
          await ensureQueue(env);
          const open=await env.DB.prepare("SELECT staff_id FROM support_jobs WHERE customer_id=? AND status IN ('queued','processing') ORDER BY created_at DESC LIMIT 1").bind(to).first().catch(()=>null);
          const fromId=open?open.staff_id:staff.id;
          await notifyTyping(env,fromId,to,state);
          return json({ok:true,to,state,from_id:fromId});
        }
        if(path==="/api/staff/metrics"&&request.method==="GET"){
          return json({ok:true,metrics:await queueMetrics(env,staff.id)});
        }
        if(path==="/api/staff/reply"&&request.method==="POST"){
          const b=await body(request);
          let to=parseInt(b.to||b.receiver_id||"0",10);
          if(!to&&b.to_username){const peer0=await env.DB.prepare("SELECT id FROM users WHERE username=?").bind(String(b.to_username).trim().toLowerCase()).first();to=peer0?peer0.id:0;}
          let text=String(b.text||"").trim().slice(0,TEXT_MAX);
          if(!to||to===staff.id)return json({error:"Người nhận không hợp lệ"},400);
          let imageBytes=null,imageMime=null,imageWidth=null,imageHeight=null;
          if(b.image&&b.image.data){
            const raw=String(b.image.data).replace(/^data:image\/[a-z]+;base64,/i,"");
            if(!/^[A-Za-z0-9+/=]+$/.test(raw)||raw.length>Math.ceil(IMAGE_MAX_BYTES*4/3)+8)return json({error:"Ảnh quá lớn (tối đa 1,5 MB sau nén)"},413);
            try{imageBytes=unb64(raw);}catch{return json({error:"Ảnh không hợp lệ"},400);}
            if(!imageBytes.length||imageBytes.length>IMAGE_MAX_BYTES)return json({error:"Ảnh quá lớn (tối đa 1,5 MB sau nén)"},413);
            imageMime=detectImageMime(imageBytes); if(!imageMime)return json({error:"Chỉ gửi ảnh JPG, PNG, WebP hoặc GIF"},400);
            imageWidth=Number.isInteger(b.image.width)&&b.image.width>0&&b.image.width<=10000?b.image.width:null;
            imageHeight=Number.isInteger(b.image.height)&&b.image.height>0&&b.image.height<=10000?b.image.height:null;
            if(!text)text="📷 Ảnh";
          }
          let attachment=null;try{attachment=await parseAttachment(b.attachment);}catch(e){return json({error:e.message},e.status||400);}
          if(attachment&&!text)text="📎 "+attachment.name;
          if(!text)return json({error:"Tin nhắn trống"},400);
          const peer=await env.DB.prepare("SELECT id,username FROM users WHERE id=?").bind(to).first();
          if(!peer)return json({error:"Không tìm thấy người dùng"},404);
          const replyJobId=parseInt(b.reply_to_message_id||b.job_message_id||"0",10)||0;
          let senderId=(await sharedStaffId(env))||staff.id;
          const replyWorkerId=/^[A-Za-z0-9_.:-]{1,80}$/.test(String(b.worker_id||""))?String(b.worker_id):"staff-"+staff.id;
          if(replyJobId){
            await ensureQueue(env);
            const job=await env.DB.prepare("SELECT * FROM support_jobs WHERE message_id=?").bind(replyJobId).first();
            if(!job)return json({error:"Không tìm thấy job"},404);
            senderId=job.staff_id;
            if(job.customer_id!==to)return json({error:"Job không thuộc khách này"},400);
            if(job.status==="done")return json({ok:true,dedup:true,job_status:"done",message_id:replyJobId});
            if(job.status==="processing"&&job.claimed_by!==replyWorkerId&&job.lease_until>Date.now())
              return json({error:"Job đang được worker khác xử lý",claimed_by:job.claimed_by},409);
            if(job.status==="queued"||job.lease_until<=Date.now()){
              const claimed=await claimJobs(env,staff.id,replyWorkerId,1,replyJobId);
              if(!claimed.length)return json({error:"Job vừa được worker khác nhận"},409);
            }
          }
          const clientId=/^[A-Za-z0-9_-]{8,64}$/.test(String(b.client_id||""))?String(b.client_id):null;
          if(clientId){const dup=await env.DB.prepare("SELECT id,created_at FROM messages WHERE sender_id=? AND client_id=?").bind(senderId,clientId).first();if(dup)return json({ok:true,id:dup.id,created_at:dup.created_at,dedup:true});}
          const recent=await env.DB.prepare("SELECT COUNT(*) AS c FROM messages WHERE sender_id IN (?,?) AND created_at>?").bind(staff.id,senderId,Date.now()-60000).first();
          if(recent.c>=60)return json({error:"Gửi quá nhanh, chờ một chút"},429);
          const nowMs=Date.now(); let res;
          try{res=await env.DB.prepare("INSERT INTO messages(sender_id,receiver_id,text,created_at,client_id) VALUES(?,?,?,?,?)").bind(senderId,to,text,nowMs,clientId).run();}
          catch(e){if(clientId){const dup=await env.DB.prepare("SELECT id,created_at FROM messages WHERE sender_id=? AND client_id=?").bind(senderId,clientId).first();if(dup)return json({ok:true,id:dup.id,created_at:dup.created_at,dedup:true});}throw e;}
          if(imageBytes){await ensureImageTable(env);await env.DB.prepare("INSERT OR IGNORE INTO message_images(message_id,mime,data,width,height,size,created_at) VALUES(?,?,?,?,?,?,?)").bind(res.meta.last_row_id,imageMime,imageBytes,imageWidth,imageHeight,imageBytes.length,nowMs).run();}
          if(attachment)await storeFile(env,res.meta.last_row_id,attachment,nowMs);
          if(b.mark_read!==false){const sIds2=await staffIds(env);if(sIds2.length)await env.DB.prepare("UPDATE messages SET read_at=? WHERE sender_id=? AND receiver_id IN ("+sIds2.map(()=>'?').join(',')+") AND read_at IS NULL").bind(Date.now(),to,...sIds2).run();}
          let replyThreadId=null;
          try{
            await ensureAiTables(env);
            const lt=await env.DB.prepare("SELECT tm.thread_id FROM messages m JOIN ai_thread_map tm ON tm.message_id=m.id WHERE m.sender_id=? AND m.receiver_id=? ORDER BY m.id DESC LIMIT 1").bind(to,senderId).first();
            if(lt&&lt.thread_id){replyThreadId=lt.thread_id;await mapMessageThread(env,res.meta.last_row_id,replyThreadId,to,null);}
          }catch(e){}
          await notifyMessage(env,{id:res.meta.last_row_id,sender_id:senderId,receiver_id:to,text,created_at:nowMs,client_id:clientId,thread_id:replyThreadId,has_image:imageBytes?1:0,has_file:attachment?1:0,file_name:attachment?attachment.name:null,file_mime:attachment?attachment.mime:null,file_size:attachment?attachment.bytes.length:null});
          let jobDone=false;
          try{
            await ensureQueue(env);
            if(replyJobId)jobDone=await finishJob(env,staff.id,replyJobId,replyWorkerId);
            else{
              // Backward compatibility: a plain staff reply completes that customer's oldest open job.
              const open=await env.DB.prepare(`SELECT message_id,claimed_by FROM support_jobs WHERE customer_id=?
                AND status IN ('queued','processing') ORDER BY priority DESC,created_at ASC LIMIT 1`).bind(to).first();
              if(open)jobDone=await finishJob(env,staff.id,open.message_id,open.claimed_by||replyWorkerId);
            }
          }catch(e){}
          return json({ok:true,id:res.meta.last_row_id,created_at:nowMs,to,job_done:jobDone,image_url:imageBytes?"/api/image?id="+res.meta.last_row_id:null,file_url:attachment?"/api/file?id="+res.meta.last_row_id:null});
        }
        return json({error:"Không tìm thấy API staff"},404);
      }

      if (path === "/api/ws") {
        const wsUser = await currentUser(request, env);
        if(!wsUser) return json({error:"Chưa đăng nhập"},401);
        if(request.headers.get("Upgrade")!=="websocket") return json({ok:true,ws:"wss://"+url.host+"/api/ws"},200);
        if(!env.REALTIME) return json({error:"Realtime chưa sẵn sàng"},503);
        const stub=env.REALTIME.get(env.REALTIME.idFromName("user:"+wsUser.id));
        return stub.fetch(request);
      }
      // Ảnh/file: chấp nhận cả cookie web LẪN Bearer token staff (fy cấp quyền
      // staff hỗ trợ khách xem/gửi ảnh/file/PDF). Trước đây chỉ cookie nên staff
      // cầm token gọi image_url/file_url từ unanswered bị 401. Quyền xem vẫn bị
      // khoá ở handler bên dưới: chỉ người gửi hoặc người nhận của tin đó,
      // người ngoài (kể cả có token tài khoản khác) nhận 404, không lộ tồn tại.
      const isMedia = (path === "/api/image" || path === "/api/file") && request.method === "GET";
      const me = (isMedia && bearerToken(request)) ? await staffUser(request, env) : await currentUser(request, env);
      if (!me) return json({ error: "Chưa đăng nhập" }, 401);
      if (isMedia && bearerToken(request) && !(await staffRate(env, me.id, 600)))
        return json({ error: "Quá nhiều yêu cầu, chờ một phút" }, 429);
      await touch(env, me.id);

      if (path === "/api/me") return json({ user: { ...me, is_staff: isStaffUsername(me.username, env) } });

      if (path === "/api/logout" && request.method === "POST") {
        const token = cookieToken(request);
        if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha256(token)).run();
        return json({ ok: true }, 200, { "Set-Cookie": "lc_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0" });
      }

      if (path === "/api/users") {
        await ensureSocialTables(env);
        const now = Date.now();
        const meIsStaff = isStaffUsername(me.username, env);
        let rows;
        if (meIsStaff) {
          rows = await env.DB.prepare(`
            SELECT u.id,u.username,u.display_name,u.last_seen,
              (SELECT text FROM messages m WHERE (m.sender_id=u.id AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=u.id) ORDER BY m.id DESC LIMIT 1) AS last_text,
              (SELECT MAX(id) FROM messages m WHERE (m.sender_id=u.id AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=u.id)) AS last_msg_id,
              (SELECT MAX(created_at) FROM messages m WHERE (m.sender_id=u.id AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=u.id)) AS last_at,
              (SELECT COUNT(*) FROM messages m WHERE m.sender_id=u.id AND m.receiver_id=? AND m.read_at IS NULL) AS unread
            FROM users u WHERE u.id<>? AND u.username<>'laiber'
            ORDER BY COALESCE(last_msg_id,0) DESC, u.display_name ASC LIMIT 200
          `).bind(me.id, me.id, me.id, me.id, me.id, me.id, me.id, me.id).all();
        } else {
          rows = await env.DB.prepare(`
            SELECT u.id,u.username,u.display_name,u.last_seen,
              (SELECT text FROM messages m WHERE (m.sender_id=u.id AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=u.id) ORDER BY m.id DESC LIMIT 1) AS last_text,
              (SELECT MAX(id) FROM messages m WHERE (m.sender_id=u.id AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=u.id)) AS last_msg_id,
              (SELECT MAX(created_at) FROM messages m WHERE (m.sender_id=u.id AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=u.id)) AS last_at,
              (SELECT COUNT(*) FROM messages m WHERE m.sender_id=u.id AND m.receiver_id=? AND m.read_at IS NULL) AS unread,
              EXISTS(SELECT 1 FROM friendships f WHERE f.user_a=CASE WHEN u.id<? THEN u.id ELSE ? END AND f.user_b=CASE WHEN u.id<? THEN ? ELSE u.id END AND f.status='accepted') AS is_friend
            FROM users u WHERE u.id<>? AND u.username<>'laiber'
            ORDER BY COALESCE(last_msg_id,0) DESC, u.display_name ASC LIMIT 200
          `).bind(me.id, me.id, me.id, me.id, me.id, me.id, me.id, me.id, me.id, me.id, me.id, me.id).all();
        }
        const sharedId = meIsStaff ? null : await sharedStaffId(env);
        const list = (rows.results || [])
          .filter(u => meIsStaff || (isStaffUsername(u.username, env) ? u.id === sharedId : !!u.is_friend))
          .map(u => ({
            id: u.id,
            username: u.username,
            display_name: u.display_name,
            last_seen: u.last_seen,
            last_text: u.last_text,
            last_msg_id: u.last_msg_id,
            last_at: u.last_at,
            unread: u.unread,
            online: now - u.last_seen < 90000,
            is_staff: isStaffUsername(u.username, env)
          }))
          .sort((a, b) => ((b.is_staff ? 1 : 0) - (a.is_staff ? 1 : 0)) || ((b.last_msg_id || 0) - (a.last_msg_id || 0)) || String(a.display_name || "").localeCompare(String(b.display_name || "")));
        return json({ users: list });
      }

      if (path === "/api/friends" && request.method === "GET") {
        await ensureSocialTables(env);
        const now = Date.now();
        const rows = await env.DB.prepare(`
          SELECT f.user_a, f.user_b, f.status, f.requester_id, f.created_at, f.updated_at,
            u.id, u.username, u.display_name, u.last_seen
          FROM friendships f
          JOIN users u ON u.id = CASE WHEN f.user_a=? THEN f.user_b ELSE f.user_a END
          WHERE (f.user_a=? OR f.user_b=?) AND u.username<>'laiber'
          ORDER BY f.updated_at DESC LIMIT 200
        `).bind(me.id, me.id, me.id).all();
        const incoming = [], outgoing = [], friends = [];
        for (const r of (rows.results || [])) {
          const item = {
            id: r.id,
            username: r.username,
            display_name: r.display_name,
            online: now - r.last_seen < 90000,
            is_staff: isStaffUsername(r.username, env),
            created_at: r.created_at
          };
          if (r.status === "accepted") friends.push(item);
          else if (r.requester_id === me.id) outgoing.push(item);
          else incoming.push(item);
        }
        return json({ ok: true, incoming, outgoing, friends });
      }

      if (path === "/api/friends/search" && request.method === "GET") {
        await ensureSocialTables(env);
        const q = String(url.searchParams.get("q") || "").trim().toLowerCase().replace(/^@+/, "");
        if (q.length < 2) return json({ ok: true, users: [] });
        const like = "%" + q + "%";
        const now = Date.now();
        const rows = await env.DB.prepare(`
          SELECT u.id, u.username, u.display_name, u.last_seen,
            f.status AS f_status, f.requester_id AS f_req
          FROM users u
          LEFT JOIN friendships f ON f.user_a=CASE WHEN u.id<? THEN u.id ELSE ? END AND f.user_b=CASE WHEN u.id<? THEN ? ELSE u.id END
          WHERE u.id<>? AND u.username<>'laiber'
            AND (LOWER(u.username) LIKE ? OR LOWER(u.display_name) LIKE ?)
          ORDER BY u.display_name ASC LIMIT 15
        `).bind(me.id, me.id, me.id, me.id, me.id, like, like).all();
        const users = (rows.results || [])
          .filter(u => !isStaffUsername(u.username, env))
          .map(u => {
            let rel = "none";
            if (u.f_status === "accepted") rel = "friend";
            else if (u.f_status === "pending") rel = u.f_req === me.id ? "outgoing" : "incoming";
            return { id: u.id, username: u.username, display_name: u.display_name, online: now - u.last_seen < 90000, rel };
          });
        return json({ ok: true, users });
      }

      if (path === "/api/friends/request" && request.method === "POST") {
        await ensureSocialTables(env);
        const b = await body(request);
        let target = null;
        if (b.user_id) {
          target = await env.DB.prepare("SELECT id,username,display_name FROM users WHERE id=?").bind(parseInt(b.user_id, 10)).first();
        } else if (b.username) {
          const uname = String(b.username).trim().toLowerCase().replace(/^@+/, "");
          target = await env.DB.prepare("SELECT id,username,display_name FROM users WHERE LOWER(username)=?").bind(uname).first();
        }
        if (!target || target.username === "laiber") return json({ error: "Không tìm thấy người dùng" }, 404);
        if (target.id === me.id) return json({ error: "Không thể tự kết bạn với chính mình" }, 400);
        if (isStaffUsername(target.username, env)) return json({ error: "Tài khoản hỗ trợ không cần kết bạn, bạn có thể nhắn trực tiếp." }, 400);
        const [a, bId] = friendPair(me.id, target.id);
        const now = Date.now();
        const existing = await env.DB.prepare("SELECT status, requester_id FROM friendships WHERE user_a=? AND user_b=?").bind(a, bId).first();
        if (existing) {
          if (existing.status === "accepted") return json({ ok: true, status: "accepted" });
          if (existing.requester_id !== me.id) {
            await env.DB.prepare("UPDATE friendships SET status='accepted', updated_at=? WHERE user_a=? AND user_b=?").bind(now, a, bId).run();
            await notifyUser(env, target.id, { type: "friend_accepted", by_id: me.id, by_name: me.display_name }).catch(() => {});
            await notifyUser(env, me.id, { type: "friend_accepted", by_id: target.id, by_name: target.display_name }).catch(() => {});
            return json({ ok: true, status: "accepted" });
          }
          return json({ ok: true, status: "pending" });
        }
        await env.DB.prepare("INSERT INTO friendships(user_a,user_b,status,requester_id,created_at,updated_at) VALUES(?,?,'pending',?,?,?)")
          .bind(a, bId, me.id, now, now).run();
        await notifyUser(env, target.id, { type: "friend_request", from_id: me.id, from_name: me.display_name }).catch(() => {});
        return json({ ok: true, status: "pending" });
      }

      if (path === "/api/friends/accept" && request.method === "POST") {
        await ensureSocialTables(env);
        const b = await body(request);
        const uid = parseInt(b.user_id || "0", 10);
        if (!uid || uid === me.id) return json({ error: "Người dùng không hợp lệ" }, 400);
        const [a, bId] = friendPair(me.id, uid);
        const r = await env.DB.prepare("UPDATE friendships SET status='accepted', updated_at=? WHERE user_a=? AND user_b=? AND status='pending' AND requester_id<>?")
          .bind(Date.now(), a, bId, me.id).run();
        if (!r.meta?.changes) return json({ error: "Không tìm thấy lời mời kết bạn" }, 404);
        await notifyUser(env, uid, { type: "friend_accepted", by_id: me.id, by_name: me.display_name }).catch(() => {});
        return json({ ok: true, status: "accepted" });
      }

      if (path === "/api/friends/reject" && request.method === "POST") {
        await ensureSocialTables(env);
        const b = await body(request);
        const uid = parseInt(b.user_id || "0", 10);
        if (!uid || uid === me.id) return json({ error: "Người dùng không hợp lệ" }, 400);
        const [a, bId] = friendPair(me.id, uid);
        await env.DB.prepare("DELETE FROM friendships WHERE user_a=? AND user_b=? AND status='pending'").bind(a, bId).run();
        return json({ ok: true });
      }

      if (path === "/api/friends" && request.method === "DELETE") {
        await ensureSocialTables(env);
        const uid = parseInt(url.searchParams.get("user_id") || "0", 10);
        if (!uid || uid === me.id) return json({ error: "Người dùng không hợp lệ" }, 400);
        const [a, bId] = friendPair(me.id, uid);
        await env.DB.prepare("DELETE FROM friendships WHERE user_a=? AND user_b=? AND status='accepted'").bind(a, bId).run();
        return json({ ok: true });
      }

      if (path === "/api/image" && request.method === "GET") {
        await ensureImageTable(env);
        const mid = parseInt(url.searchParams.get("id") || "0", 10);
        if (!mid) return json({ error: "Thiếu ảnh" }, 400);
        const etag='"img-'+mid+'"';
        const meta = await env.DB.prepare("SELECT i.mime FROM message_images i JOIN messages m ON m.id=i.message_id WHERE i.message_id=? AND (m.sender_id=? OR m.receiver_id=?)").bind(mid, me.id, me.id).first();
        if (!meta) return json({ error: "Không tìm thấy ảnh" }, 404);
        if(request.headers.get("If-None-Match")===etag)return new Response(null,{status:304,headers:{"ETag":etag,"Cache-Control":"private, max-age=2592000, immutable"}});
        const row = await env.DB.prepare("SELECT i.mime,i.data FROM message_images i WHERE i.message_id=?").bind(mid).first();
        if (!row) return json({ error: "Không tìm thấy ảnh" }, 404);
        const bytes = row.data instanceof ArrayBuffer ? new Uint8Array(row.data)
          : ArrayBuffer.isView(row.data) ? new Uint8Array(row.data.buffer, row.data.byteOffset, row.data.byteLength)
          : Array.isArray(row.data) ? Uint8Array.from(row.data)
          : Uint8Array.from(Object.values(row.data || {}));
        return new Response(bytes, { headers: {"Content-Type": row.mime,"Content-Length": String(bytes.length),"Cache-Control":"private, max-age=2592000, immutable","ETag":"\"img-"+mid+"\"","X-Content-Type-Options":"nosniff","Content-Disposition":"inline"}});
      }
      if (path === "/api/file" && request.method === "GET") {
        await ensureFileTables(env);
        const mid=parseInt(url.searchParams.get("id")||"0",10);
        if(!mid)return json({error:"Thiếu file"},400);
        const meta=await env.DB.prepare("SELECT f.name,f.mime,f.size FROM message_files f JOIN messages m ON m.id=f.message_id WHERE f.message_id=? AND (m.sender_id=? OR m.receiver_id=?)").bind(mid,me.id,me.id).first();
        if(!meta)return json({error:"Không tìm thấy file"},404);
        const rows=await env.DB.prepare("SELECT data FROM message_file_chunks WHERE message_id=? ORDER BY idx ASC").bind(mid).all();
        const out=new Uint8Array(meta.size);let off=0;
        for(const row of rows.results){
          const bytes=row.data instanceof ArrayBuffer?new Uint8Array(row.data):ArrayBuffer.isView(row.data)?new Uint8Array(row.data.buffer,row.data.byteOffset,row.data.byteLength):Array.isArray(row.data)?Uint8Array.from(row.data):Uint8Array.from(Object.values(row.data||{}));
          out.set(bytes.subarray(0,Math.max(0,meta.size-off)),off);off+=bytes.length;
        }
        const inline=/^(image|video|audio)\//.test(meta.mime)||meta.mime==="application/pdf";
        const disp=(url.searchParams.get("download")==="1"||!inline)?"attachment":"inline";
        return new Response(out,{headers:{"Content-Type":meta.mime,"Content-Length":String(meta.size),"Cache-Control":"private, max-age=2592000, immutable","X-Content-Type-Options":"nosniff","Content-Security-Policy":"sandbox","Content-Disposition":disp+"; filename*=UTF-8''"+encodeURIComponent(meta.name)}});
      }
      if (path === "/api/typing" && request.method === "POST") {
        const b=await body(request);const to=parseInt(b.to,10);
        if(!to||to===me.id)return json({error:"Người nhận không hợp lệ"},400);
        const tp=await env.DB.prepare("SELECT id,username FROM users WHERE id=?").bind(to).first();
        if(!tp||tp.username==="laiber"||!(await canChat(env,me,tp)))return json({error:"Không thể gửi trạng thái"},403);
        await notifyUser(env,to,{type:"typing",from_id:me.id,at:Date.now()});
        return json({ok:true});
      }
      if (path === "/api/ai/threads" && request.method === "GET") {
        await ensureAiTables(env);
        const allUsers = await env.DB.prepare("SELECT id,username FROM users WHERE username<>'laiber'").all();
        const staffRow = (allUsers.results || []).find(u => isStaffUsername(u.username, env));
        const threads = await env.DB.prepare(
          `SELECT t.id, t.title, t.created_at, t.updated_at,
             (SELECT COUNT(*) FROM ai_thread_map tm WHERE tm.thread_id = t.id) AS msg_count
           FROM ai_threads t WHERE t.user_id=? ORDER BY t.updated_at DESC LIMIT 80`
        ).bind(me.id).all();
        let defaultCount = 0;
        if (staffRow) {
          const dc = await env.DB.prepare(
            `SELECT COUNT(*) AS c FROM messages m LEFT JOIN ai_thread_map tm ON tm.message_id=m.id
             WHERE tm.message_id IS NULL AND ((m.sender_id=? AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=?))`
          ).bind(me.id, staffRow.id, staffRow.id, me.id).first();
          defaultCount = dc ? dc.c : 0;
        }
        return json({ ok: true, threads: threads.results || [], default_count: defaultCount });
      }
      if (path === "/api/ai/threads" && request.method === "POST") {
        await ensureAiTables(env);
        const b = await body(request);
        const id = "t_" + Date.now().toString(36) + crypto.getRandomValues(new Uint32Array(1))[0].toString(36);
        const title = cleanThreadTitle(b.title || "Cuộc trò chuyện mới");
        const now = Date.now();
        await env.DB.prepare("INSERT INTO ai_threads(id,user_id,title,created_at,updated_at) VALUES(?,?,?,?,?)")
          .bind(id, me.id, title, now, now).run();
        return json({ ok: true, thread: { id, title, created_at: now, updated_at: now, msg_count: 0 } });
      }
      if (path === "/api/ai/threads" && request.method === "PATCH") {
        await ensureAiTables(env);
        const b = await body(request);
        const id = validThreadId(b.id);
        if (!id) return json({ error: "Thread không hợp lệ" }, 400);
        const title = cleanThreadTitle(b.title || "Cuộc trò chuyện mới");
        await env.DB.prepare("UPDATE ai_threads SET title=?, updated_at=? WHERE id=? AND user_id=?")
          .bind(title, Date.now(), id, me.id).run();
        return json({ ok: true, id, title });
      }
      if (path === "/api/ai/threads" && request.method === "DELETE") {
        await ensureAiTables(env);
        const id = validThreadId(url.searchParams.get("id"));
        if (!id) return json({ error: "Thread không hợp lệ" }, 400);
        const own = await env.DB.prepare("SELECT id FROM ai_threads WHERE id=? AND user_id=?").bind(id, me.id).first();
        if (!own) return json({ error: "Không tìm thấy cuộc trò chuyện" }, 404);
        await env.DB.prepare("DELETE FROM messages WHERE id IN (SELECT message_id FROM ai_thread_map WHERE thread_id=?)").bind(id).run();
        await env.DB.prepare("DELETE FROM ai_thread_map WHERE thread_id=?").bind(id).run();
        await env.DB.prepare("DELETE FROM ai_threads WHERE id=? AND user_id=?").bind(id, me.id).run();
        return json({ ok: true, id });
      }
      if (path === "/api/messages" && request.method === "GET") {
        const withId = parseInt(url.searchParams.get("with") || "0", 10);
        const after = Math.max(0,parseInt(url.searchParams.get("after") || "0", 10)||0);
        const before = Math.max(0,parseInt(url.searchParams.get("before") || "0", 10)||0);
        const limit = Math.min(100,Math.max(1,parseInt(url.searchParams.get("limit") || "70", 10)||70));
        const rawThread = url.searchParams.get("thread_id");
        if (!withId) return json({ error: "Thiếu người nhận" }, 400);
        const withPeer = await env.DB.prepare("SELECT id,username FROM users WHERE id=?").bind(withId).first();
        if (!withPeer || withPeer.username === "laiber" || !(await canChat(env, me, withPeer))) {
          return json({ error: "Cần kết bạn trước khi xem tin nhắn" }, 403);
        }
        await ensureImageTable(env);await ensureFileTables(env);await ensureIndexes(env);
        let threadJoin = "", threadWhere = "", threadBind = [];
        if (rawThread !== null && rawThread !== "") {
          await ensureAiTables(env);
          if (rawThread === "default") {
            threadJoin = " LEFT JOIN ai_thread_map tm ON tm.message_id=m.id";
            threadWhere = " AND tm.message_id IS NULL";
          } else {
            const tid = validThreadId(rawThread);
            if (!tid) return json({ error: "Thread không hợp lệ" }, 400);
            const own = await env.DB.prepare("SELECT id FROM ai_threads WHERE id=? AND user_id=?").bind(tid, me.id).first();
            if (!own) return json({ messages: [], read_up_to: 0, has_more: false, next_before: 0 });
            threadJoin = " JOIN ai_thread_map tm ON tm.message_id=m.id";
            threadWhere = " AND tm.thread_id=?";
            threadBind = [tid];
          }
        }
        const cols=`m.id,m.sender_id,m.receiver_id,m.text,m.created_at,m.read_at,m.client_id,
            CASE WHEN i.message_id IS NULL THEN 0 ELSE 1 END AS has_image,i.mime AS image_mime,i.width AS image_width,i.height AS image_height,
            CASE WHEN f.message_id IS NULL THEN 0 ELSE 1 END AS has_file,f.name AS file_name,f.mime AS file_mime,f.size AS file_size`;
        let rows,hasMore=false;
        if(before){
          rows=await env.DB.prepare(`SELECT ${cols} FROM messages m${threadJoin} LEFT JOIN message_images i ON i.message_id=m.id LEFT JOIN message_files f ON f.message_id=m.id
            WHERE ((m.sender_id=? AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=?))${threadWhere} AND m.id<?
            ORDER BY m.id DESC LIMIT ?`).bind(me.id,withId,withId,me.id,...threadBind,before,limit+1).all();
          hasMore=rows.results.length>limit;rows.results=rows.results.slice(0,limit).reverse();
        }else if(!after){
          // Mở chat: lấy 70 tin MỚI NHẤT trước (như Telegram), kéo lên mới tải cũ.
          rows=await env.DB.prepare(`SELECT ${cols} FROM messages m${threadJoin} LEFT JOIN message_images i ON i.message_id=m.id LEFT JOIN message_files f ON f.message_id=m.id
            WHERE ((m.sender_id=? AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=?))${threadWhere}
            ORDER BY m.id DESC LIMIT ?`).bind(me.id,withId,withId,me.id,...threadBind,limit+1).all();
          hasMore=rows.results.length>limit;rows.results=rows.results.slice(0,limit).reverse();
        }else{
          rows=await env.DB.prepare(`SELECT ${cols} FROM messages m${threadJoin} LEFT JOIN message_images i ON i.message_id=m.id LEFT JOIN message_files f ON f.message_id=m.id
            WHERE ((m.sender_id=? AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=?))${threadWhere} AND m.id>?
            ORDER BY m.id ASC LIMIT ?`).bind(me.id,withId,withId,me.id,...threadBind,after,limit).all();
        }
        const hadUnread=rows.results.some(m=>m.sender_id===withId&&!m.read_at);
        await env.DB.prepare("UPDATE messages SET read_at=? WHERE sender_id=? AND receiver_id=? AND read_at IS NULL")
          .bind(Date.now(), withId, me.id).run();
        if(hadUnread)await notifyUser(env,withId,{type:"read",with_id:me.id});
        const seen = await env.DB.prepare("SELECT MAX(id) AS up_to FROM messages WHERE sender_id=? AND receiver_id=? AND read_at IS NOT NULL")
          .bind(me.id, withId).first();
        return json({ messages: rows.results, read_up_to: seen && seen.up_to ? seen.up_to : 0, has_more:hasMore, next_before:rows.results.length?rows.results[0].id:0 });
      }

      if (path === "/api/image-jobs" && request.method === "GET") {
        await ensureQueue(env);
        const rows=await env.DB.prepare(`SELECT message_id FROM support_jobs WHERE kind='image' AND customer_id=? AND (status IN ('queued','processing') OR finished_at>?) ORDER BY created_at DESC LIMIT 20`).bind(me.id,Date.now()-86400000).all();
        const jobs=[];for(const r of rows.results)jobs.push(await imageJobInfo(env,r.message_id));
        return json({ok:true,jobs,limits:{per_customer_running:QUEUE_LIMITS.imagePerCustomerRunning,per_customer_waiting:QUEUE_LIMITS.imagePerCustomerWaiting,parallel:imageParallelLimit(env)}});
      }
      if (path === "/api/image-jobs/cancel" && request.method === "POST") {
        const b=await body(request);const mid=parseInt(b.message_id||"0",10);if(!mid)return json({error:"Thiếu message_id"},400);
        await ensureQueue(env);
        const r=await env.DB.prepare(`UPDATE support_jobs SET status='cancelled',finished_at=?,claimed_by=NULL,lease_until=NULL WHERE message_id=? AND customer_id=? AND kind='image' AND status='queued'`).bind(Date.now(),mid,me.id).run();
        if(!r.meta?.changes)return json({error:"Job ảnh không còn ở trạng thái chờ nên không hủy được"},409);
        notifyImageJob(env,mid).catch(()=>{});
        return json({ok:true,message_id:mid,status:'cancelled',note:'Đã hủy job ảnh đang chờ, các job còn lại vẫn giữ nguyên và vị trí đã cập nhật'});
      }
      if (path === "/api/messages" && request.method === "POST") {
        const b = await body(request);
        const to = parseInt(b.to, 10);
        let text = String(b.text || "").trim().slice(0, TEXT_MAX);
        if (!to || to === me.id) return json({ error: "Người nhận không hợp lệ" }, 400);
        let imageBytes=null,imageMime=null,imageWidth=null,imageHeight=null;
        if (b.image && b.image.data) {
          const raw = String(b.image.data);
          if (!/^[A-Za-z0-9+/=]+$/.test(raw) || raw.length > Math.ceil(IMAGE_MAX_BYTES*4/3)+8) return json({ error: "Ảnh quá lớn (tối đa 1,5 MB sau nén)" }, 413);
          try { imageBytes = unb64(raw); } catch { return json({ error: "Ảnh không hợp lệ" }, 400); }
          if (!imageBytes.length || imageBytes.length > IMAGE_MAX_BYTES) return json({ error: "Ảnh quá lớn (tối đa 1,5 MB sau nén)" }, 413);
          imageMime = detectImageMime(imageBytes);
          if (!imageMime) return json({ error: "Chỉ gửi ảnh JPG, PNG, WebP hoặc GIF" }, 400);
          imageWidth = Number.isInteger(b.image.width) && b.image.width>0 && b.image.width<=10000 ? b.image.width : null;
          imageHeight = Number.isInteger(b.image.height) && b.image.height>0 && b.image.height<=10000 ? b.image.height : null;
          if (!text) text = "📷 Ảnh";
        }
        let attachment=null;try{attachment=await parseAttachment(b.attachment);}catch(e){return json({error:e.message},e.status||400);}
        if(attachment&&!text)text="📎 "+attachment.name;
        if (!text) return json({ error: "Tin nhắn trống" }, 400);
        const peer = await env.DB.prepare("SELECT id,username FROM users WHERE id=?").bind(to).first();
        if (!peer || peer.username === "laiber") return json({ error: "Không tìm thấy người dùng" }, 404);
        if (!(await canChat(env, me, peer))) return json({ error: "Hai bạn chưa kết bạn. Hãy gửi lời mời kết bạn trước nhé." }, 403);
        const supportPeer = isStaffUsername(peer.username, env);
        if(supportPeer){
          const adm=await queueAdmission(env,me.id);
          if(!adm.ok)return json({error:adm.error,retry_after_seconds:adm.retry_after_seconds},429,{"Retry-After":String(adm.retry_after_seconds)});
          if(!isStaffUsername(me.username,env)&&isImageRequest(text)&&!imageBytes){
            const ia=await imageAdmission(env,me.id);
            if(!ia.ok)return json({error:ia.error,retry_after_seconds:ia.retry_after_seconds,image_queue:ia},429,{"Retry-After":String(ia.retry_after_seconds)});
            const ph=await sha256(text.toLowerCase().replace(/\s+/g,' ').trim());
            const dupImg=await env.DB.prepare(`SELECT message_id FROM support_jobs WHERE kind='image' AND customer_id=? AND prompt_hash=? AND status IN ('queued','processing') AND created_at>? ORDER BY created_at DESC LIMIT 1`).bind(me.id,ph,Date.now()-600000).first().catch(()=>null);
            if(dupImg)return json({ok:true,id:dupImg.message_id,dedup:true,dedup_image:true,note:'Yêu cầu ảnh giống hệt đang trong hàng đợi, mình dùng lại job cũ để tránh tạo trùng nhé',image_job:await imageJobInfo(env,dupImg.message_id)});
          }
        }
        const clientId = /^[A-Za-z0-9_-]{8,64}$/.test(String(b.client_id || "")) ? String(b.client_id) : null;
        if (clientId) {
          const dup = await env.DB.prepare("SELECT id,created_at FROM messages WHERE sender_id=? AND client_id=?").bind(me.id, clientId).first();
          if (dup) return json({ ok: true, id: dup.id, created_at: dup.created_at, dedup: true });
        }
        const recent = await env.DB.prepare(
          "SELECT COUNT(*) AS c FROM messages WHERE sender_id=? AND created_at>?"
        ).bind(me.id, Date.now() - 60000).first();
        if (recent.c >= 60) return json({ error: "Gửi quá nhanh, chờ một chút nhé" }, 429);
        const nowMs = Date.now();
        let res;
        try {
          res = await env.DB.prepare(
            "INSERT INTO messages(sender_id,receiver_id,text,created_at,client_id) VALUES(?,?,?,?,?)"
          ).bind(me.id, to, text, nowMs, clientId).run();
        } catch (e) {
          if (clientId) {
            const dup = await env.DB.prepare("SELECT id,created_at FROM messages WHERE sender_id=? AND client_id=?").bind(me.id, clientId).first();
            if (dup) return json({ ok: true, id: dup.id, created_at: dup.created_at, dedup: true });
          }
          throw e;
        }
        if (imageBytes) {
          await ensureImageTable(env);
          await env.DB.prepare("INSERT OR IGNORE INTO message_images(message_id,mime,data,width,height,size,created_at) VALUES(?,?,?,?,?,?,?)")
            .bind(res.meta.last_row_id, imageMime, imageBytes, imageWidth, imageHeight, imageBytes.length, nowMs).run();
        }
        if(attachment)await storeFile(env,res.meta.last_row_id,attachment,nowMs);
        let reqThreadId = (supportPeer && !isStaffUsername(me.username, env)) ? validThreadId(b.thread_id) : null;
        if (reqThreadId) {
          await ensureAiTables(env);
          const ownT = await env.DB.prepare("SELECT id FROM ai_threads WHERE id=? AND user_id=?").bind(reqThreadId, me.id).first();
          if (ownT) await mapMessageThread(env, res.meta.last_row_id, reqThreadId, me.id, text);
          else reqThreadId = null;
        } else if (isStaffUsername(me.username, env) && !isStaffUsername(peer.username, env)) {
          try {
            await ensureAiTables(env);
            const lt = await env.DB.prepare("SELECT tm.thread_id FROM messages m JOIN ai_thread_map tm ON tm.message_id=m.id WHERE m.sender_id=? AND m.receiver_id=? ORDER BY m.id DESC LIMIT 1").bind(to, me.id).first();
            if (lt && lt.thread_id) { reqThreadId = lt.thread_id; await mapMessageThread(env, res.meta.last_row_id, reqThreadId, to, null); }
          } catch (e) {}
        }
        await notifyMessage(env,{id:res.meta.last_row_id,sender_id:me.id,receiver_id:to,text,created_at:nowMs,client_id:clientId,thread_id:reqThreadId,has_image:imageBytes?1:0,has_file:attachment?1:0,file_name:attachment?attachment.name:null,file_mime:attachment?attachment.mime:null,file_size:attachment?attachment.bytes.length:null});
        let queueInfo=null;
        if(supportPeer&&!isStaffUsername(me.username, env)){
          queueInfo=await enqueueJob(env,res.meta.last_row_id,me.id,to,text,!!imageBytes,!!attachment,nowMs);
        }
        return json({ ok: true, id: res.meta.last_row_id, created_at: nowMs, queue:queueInfo });
      }

      return json({ error: "Không tìm thấy" }, 404);
    } catch (e) {
      return json({ error: "Lỗi máy chủ" }, 500);
    }
  }
};

// Realtime inbox: one Durable Object per user. Hibernatable WebSockets mean
// idle connections cost ~nothing; long-poll waiters wake on notify instead
// of scanning D1. No message content is stored in the DO.
export class RealtimeInbox {
  constructor(state, env) { this.state = state; this.env = env; this.waiters = new Set(); }
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/notify" && request.method === "POST") {
      const payload = await request.text();
      for (const ws of this.state.getWebSockets()) {
        try { ws.send(payload); } catch (e) {}
      }
      for (const resolve of this.waiters) resolve();
      this.waiters.clear();
      return new Response(JSON.stringify({ ok: true, sockets: this.state.getWebSockets().length }), { headers: { "Content-Type": "application/json" } });
    }
    if (url.pathname === "/wait") {
      const ms = Math.min(55000, Math.max(0, parseInt(url.searchParams.get("ms") || "25000", 10) || 0));
      await new Promise(resolve => {
        const timer = setTimeout(() => { this.waiters.delete(done); resolve(); }, ms);
        const done = () => { clearTimeout(timer); resolve(); };
        this.waiters.add(done);
      });
      return new Response(JSON.stringify({ ok: true }), { headers: { "Content-Type": "application/json" } });
    }
    if (request.headers.get("Upgrade") === "websocket") {
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.state.acceptWebSocket(server);
      try { server.send(JSON.stringify({ type: "ready", at: Date.now() })); } catch (e) {}
      return new Response(null, { status: 101, webSocket: client });
    }
    return new Response(JSON.stringify({ ok: true, sockets: this.state.getWebSockets().length }), { headers: { "Content-Type": "application/json" } });
  }
  async webSocketMessage(ws, message) {
    // Keepalive only; sending messages stays on the HTTP API (dedup/anti-spam there).
    try {
      const data = JSON.parse(String(message));
      if (data.type === "ping") ws.send(JSON.stringify({ type: "pong", at: Date.now() }));
    } catch (e) {}
  }
  async webSocketClose(ws) { try { ws.close(); } catch (e) {} }
  async webSocketError(ws) { try { ws.close(); } catch (e) {} }
}