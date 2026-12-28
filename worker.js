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
    if(row)return row;
  }
  return await currentUser(request,env);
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
  if(!force&&now-(touchCache.get(userId)||0)<20000)return;
  touchCache.set(userId,now);
  await env.DB.prepare("UPDATE users SET last_seen=? WHERE id=? AND last_seen<?").bind(now,userId,now-15000).run();
}
let msgColsReady=false;
async function ensureMsgCols(env){if(msgColsReady)return;msgColsReady=true;
 for(const col of ["edited_at INTEGER","deleted_at INTEGER"]){
  try{await env.DB.prepare("ALTER TABLE messages ADD COLUMN "+col).run();}catch(e){}
 }}
let indexesReady=false;
async function ensureIndexes(env){if(indexesReady)return;indexesReady=true;
  try{await env.DB.batch([
    env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_msg_receiver_unread ON messages(receiver_id,read_at,id)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_msg_receiver_id ON messages(receiver_id,id)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_msg_pair ON messages(sender_id,receiver_id,id)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_msg_sender_time ON messages(sender_id,created_at)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id,expires_at)")
  ]);}catch(e){indexesReady=false;}
}
async function notifyUser(env,userId,payload){
  if(!env.REALTIME||!userId)return;
  try{
    const stub=env.REALTIME.get(env.REALTIME.idFromName("user:"+userId));
    await stub.fetch("https://realtime/notify",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});
  }catch(e){}
}
function isSupportUsername(env,username){
  const u=String(username||"").toLowerCase();
  return u==="laiber"||u==="laiberstaff1"||u===String(env.STAFF_USERNAME||"").toLowerCase();
}
async function notifyTyping(env,fromId,toId,state){
  // Ba chấm bay bay phía khách: bật ngay khi khách gửi cho AI staff/@laiber,
  // giữ trong lúc xử lý, tắt khi rep xong (message tới nơi cũng tự tắt ở client).
  await notifyUser(env,toId,{type:"typing",from_id:fromId,state:state||"processing",at:Date.now()});
}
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
const QUEUE_LIMITS={perCustomerPending:20,globalPending:500,leaseMs:120000,claimBatch:20,botConcurrency:8};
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
]);queueReady=true;}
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
async function enqueueJob(env,messageId,customerId,staffId,text,hasImage,hasFile,nowMs){
 await ensureQueue(env);const c=classifyJob(text,hasImage,hasFile);
 await env.DB.prepare(`INSERT OR IGNORE INTO support_jobs(message_id,customer_id,staff_id,lane,priority,status,created_at)
  VALUES(?,?,?,?,?,'queued',?)`).bind(messageId,customerId,staffId,c.lane,c.priority,nowMs).run();
 const pos=await env.DB.prepare(`SELECT COUNT(*) AS c FROM support_jobs WHERE staff_id=? AND status='queued'
  AND (priority>? OR (priority=? AND message_id<=?))`).bind(staffId,c.priority,c.priority,messageId).first();
 return {...c,queue_position:pos?.c||1};
}
async function claimJobs(env,staffId,workerId,limit,messageId){
 await ensureQueue(env);const now=Date.now(),lease=now+QUEUE_LIMITS.leaseMs;
 limit=Math.min(QUEUE_LIMITS.claimBatch,Math.max(1,parseInt(limit||"1",10)||1));
 let candidates;
 if(messageId){
  candidates=[{message_id:messageId}];
 }else{
  // Fairness: oldest job of every customer first (rn=1), then their second, etc.
  const rows=await env.DB.prepare(`SELECT message_id FROM (
    SELECT j.message_id,j.priority,j.created_at,
      ROW_NUMBER() OVER (PARTITION BY j.customer_id ORDER BY j.priority DESC,j.created_at ASC,j.message_id ASC) AS rn
    FROM support_jobs j WHERE j.staff_id=? AND (j.status='queued' OR (j.status='processing' AND j.lease_until<?))
   ) ORDER BY rn ASC,priority DESC,created_at ASC,message_id ASC LIMIT ?`).bind(staffId,now,Math.min(100,limit*5)).all();
  candidates=rows.results;
 }
 const claimed=[];
 for(const c of candidates){
  if(claimed.length>=limit)break;
  const r=await env.DB.prepare(`UPDATE support_jobs SET status='processing',claimed_by=?,claimed_at=?,lease_until=?,
    started_at=COALESCE(started_at,?),attempts=attempts+1,last_error=NULL
    WHERE message_id=? AND staff_id=? AND (status='queued' OR (status='processing' AND lease_until<?))`)
   .bind(workerId,now,lease,now,c.message_id,staffId,now).run();
  if(r.meta?.changes){
   const job=await env.DB.prepare(`SELECT j.*,m.text,m.sender_id,m.receiver_id,m.created_at AS message_created_at,
     u.username AS customer_username,u.display_name AS customer_display_name,
     CASE WHEN i.message_id IS NULL THEN 0 ELSE 1 END AS has_image,
     CASE WHEN f.message_id IS NULL THEN 0 ELSE 1 END AS has_file,f.name AS file_name,f.mime AS file_mime,f.size AS file_size
     FROM support_jobs j JOIN messages m ON m.id=j.message_id JOIN users u ON u.id=j.customer_id
     LEFT JOIN message_images i ON i.message_id=j.message_id LEFT JOIN message_files f ON f.message_id=j.message_id
     WHERE j.message_id=?`).bind(c.message_id).first();
   if(job)claimed.push({...job,image_url:job.has_image?"/api/image?id="+job.message_id:null,file_url:job.has_file?"/api/file?id="+job.message_id:null,wait_ms:Math.max(0,now-job.created_at)});
  }
 }
 return claimed;
}
async function finishJob(env,staffId,messageId,workerId,error){
 await ensureQueue(env);const now=Date.now();
 if(error){
  const r=await env.DB.prepare(`UPDATE support_jobs SET status=CASE WHEN attempts>=3 THEN 'failed' ELSE 'queued' END,
   claimed_by=NULL,lease_until=NULL,last_error=?,finished_at=CASE WHEN attempts>=3 THEN ? ELSE NULL END
   WHERE message_id=? AND staff_id=? AND status='processing' AND claimed_by=?`)
   .bind(String(error).slice(0,300),now,messageId,staffId,workerId).run();
  return !!r.meta?.changes;
 }
 const r=await env.DB.prepare(`UPDATE support_jobs SET status='done',finished_at=?,lease_until=NULL,last_error=NULL
  WHERE message_id=? AND staff_id=? AND status IN ('queued','processing')
  AND (claimed_by IS NULL OR claimed_by=?)`).bind(now,messageId,staffId,workerId).run();
 return !!r.meta?.changes;
}
function percentile(sorted,q){if(!sorted.length)return null;return sorted[Math.min(sorted.length-1,Math.floor(q*sorted.length))];}
async function queueMetrics(env,staffId){
 await ensureQueue(env);const now=Date.now();
 if(metricsCache.data&&now-metricsCache.at<5000&&metricsCache.staffId===staffId)return metricsCache.data;
 const counts=await env.DB.prepare(`SELECT status,COUNT(*) AS c,MIN(created_at) AS oldest FROM support_jobs
  WHERE staff_id=? GROUP BY status`).bind(staffId).all();
 const by={};let oldestQueued=null;
 for(const r of counts.results){by[r.status]=r.c;if(r.status==="queued")oldestQueued=r.oldest;}
 const done=await env.DB.prepare(`SELECT created_at,started_at,finished_at,lane FROM support_jobs
  WHERE staff_id=? AND status='done' AND finished_at>? ORDER BY finished_at DESC LIMIT 500`).bind(staffId,now-3600000).all();
 const waits=[],procs=[];
 for(const r of done.results){if(r.started_at)waits.push(Math.max(0,r.started_at-r.created_at));if(r.started_at&&r.finished_at)procs.push(Math.max(0,r.finished_at-r.started_at));}
 waits.sort((a,b)=>a-b);procs.sort((a,b)=>a-b);
 const data={at:now,counts:by,queued:by.queued||0,processing:by.processing||0,done:by.done||0,failed:by.failed||0,
  oldest_queued_wait_ms:oldestQueued?Math.max(0,now-oldestQueued):0,
  last_hour:{completed:done.results.length,wait_p50_ms:percentile(waits,.5),wait_p95_ms:percentile(waits,.95),
   process_p50_ms:percentile(procs,.5),process_p95_ms:percentile(procs,.95)},
  limits:QUEUE_LIMITS};
 metricsCache={at:now,staffId,data};return data;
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
    await notifyTyping(env,botId,job.customer_id,"processing");
    const reply=job.has_file?"Mình nhận được file "+(job.file_name||"")+" 📎 Hiện mình chưa đọc nội dung file trong chế độ cơ bản, bạn mô tả thêm giúp mình nhé.":
      job.has_image&&job.text==="📷 Ảnh"?"Mình nhận được ảnh rồi 📷 Hiện mình chưa xem nội dung ảnh trong chế độ cơ bản, bạn mô tả thêm giúp mình nhé.":
      await laiberReply(env,job.text,job.customer_display_name);
    const clientId="job_"+job.message_id;
    const dup=await env.DB.prepare("SELECT id FROM messages WHERE sender_id=? AND client_id=?").bind(botId,clientId).first();
    let replyId=dup?.id;
    if(!replyId){
     const r=await env.DB.prepare("INSERT INTO messages(sender_id,receiver_id,text,created_at,client_id) VALUES(?,?,?,?,?)")
      .bind(botId,job.customer_id,reply,Date.now(),clientId).run();replyId=r.meta.last_row_id;
     await notifyMessage(env,{id:replyId,sender_id:botId,receiver_id:job.customer_id,text:reply,created_at:Date.now(),client_id:clientId,has_image:0});
    }
    await finishJob(env,botId,job.message_id,"laiber-bot");
    const left=await env.DB.prepare("SELECT COUNT(*) AS c FROM support_jobs WHERE staff_id=? AND customer_id=? AND status IN ('queued','processing')").bind(botId,job.customer_id).first().catch(()=>null);
    await notifyTyping(env,botId,job.customer_id,left&&left.c>0?"processing":"off");
   }catch(e){await finishJob(env,botId,job.message_id,"laiber-bot",e?.message||"bot error").catch(()=>{});}
   finally{botActive--;drainBotQueue(env,botId).catch(()=>{});}
  })();
 }
}

async function makeSession(env,userId){
  const raw=crypto.getRandomValues(new Uint8Array(32));
  const token=b64(raw).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
  const th=await sha256(token);
  const now=Date.now();
  await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,created_at,expires_at) VALUES(?,?,?,?)")
    .bind(th,userId,now,now+30*24*3600*1000).run();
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
  const ct=(request.headers.get("Content-Type")||"").toLowerCase();
  if(ct.includes("multipart/form-data")){
    try{
      const fd=await request.formData(),out={};
      for(const [k,v] of fd.entries()){
        if(v&&typeof v==="object"&&typeof v.arrayBuffer==="function"){
          if(v.size>FILE_MAX_BYTES)throw Object.assign(new Error("File quá lớn (tối đa 8 MB)"),{status:413});
          out._file={name:v.name||"file",mime:v.type||"application/octet-stream",bytes:new Uint8Array(await v.arrayBuffer())};
        }else out[k]=v;
      }
      return out;
    }catch(e){if(e.status)throw e;return {};}
  }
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
const EXT_MIME={py:"text/x-python",ts:"text/typescript",tsx:"text/typescript",jsx:"text/javascript",java:"text/x-java-source",c:"text/x-c",h:"text/x-c",cpp:"text/x-c++",cc:"text/x-c++",cs:"text/x-csharp",php:"application/x-httpd-php",rb:"text/x-ruby",go:"text/x-go",rs:"text/x-rust",sh:"application/x-sh",sql:"application/sql",rar:"application/vnd.rar","7z":"application/x-7z-compressed",tar:"application/x-tar",gz:"application/gzip",pdf:"application/pdf",png:"image/png",jpg:"image/jpeg",jpeg:"image/jpeg",webp:"image/webp",gif:"image/gif",mp4:"video/mp4",webm:"video/webm",mp3:"audio/mpeg",wav:"audio/wav",ogg:"audio/ogg",txt:"text/plain",md:"text/markdown",html:"text/html",htm:"text/html",css:"text/css",js:"text/javascript",json:"application/json",csv:"text/csv",xml:"application/xml",zip:"application/zip",doc:"application/msword",docx:"application/vnd.openxmlformats-officedocument.wordprocessingml.document",xls:"application/vnd.ms-excel",xlsx:"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",ppt:"application/vnd.ms-powerpoint",pptx:"application/vnd.openxmlformats-officedocument.presentationml.presentation"};
const MIME_EXT={"application/pdf":"pdf","image/png":"png","image/jpeg":"jpg","image/webp":"webp","image/gif":"gif","video/mp4":"mp4","audio/mpeg":"mp3","text/plain":"txt","text/markdown":"md","text/html":"html","application/json":"json","application/zip":"zip"};
function sniffFile(name,mime,bytes){
 // Staff/client sometimes send octet-stream or filename "file": trust magic bytes + extension.
 let m=cleanMime(mime),n=cleanFileName(name);
 const head=String.fromCharCode(...bytes.slice(0,5));
 if(head.startsWith("%PDF-"))m="application/pdf";
 else if(bytes.length>=4&&bytes[0]===0x50&&bytes[1]===0x4b&&((bytes[2]===3&&bytes[3]===4)||(bytes[2]===5&&bytes[3]===6)||(bytes[2]===7&&bytes[3]===8)))m="application/zip";
 else{const im=detectImageMime(bytes);if(im)m=im;}
 const ext=(n.match(/\.([a-z0-9]{1,8})$/i)||[])[1]?.toLowerCase();
 if((m==="application/octet-stream"||!mime)&&ext&&EXT_MIME[ext])m=EXT_MIME[ext];
 if(!ext&&MIME_EXT[m])n=(n==="file"?"laiber-file":n)+"."+MIME_EXT[m];
 return {name:n,mime:m};
}
async function parseAttachment(att){
 if(!att)return null;
 if(att.bytes){
   const bytes=att.bytes instanceof Uint8Array?att.bytes:new Uint8Array(att.bytes);
   if(!bytes.length||bytes.length>FILE_MAX_BYTES)throw Object.assign(new Error("File quá lớn (tối đa 8 MB)"),{status:413});
   const sf=sniffFile(att.name,att.mime,bytes);return {name:sf.name,mime:sf.mime,bytes};
 }
 const data=att.data||att.data_base64||att.content_base64||att.base64;
 if(!data)return null;
 const raw=String(data).replace(/^data:[^;]+;base64,/i,"").replace(/\s/g,"").replace(/-/g,"+").replace(/_/g,"/");
 if(!/^[A-Za-z0-9+/=]+$/.test(raw)||raw.length>Math.ceil(FILE_MAX_BYTES*4/3)+8)throw Object.assign(new Error("File quá lớn (tối đa 8 MB)"),{status:413});
 let bytes;try{bytes=unb64(raw);}catch{throw Object.assign(new Error("File không hợp lệ"),{status:400});}
 if(!bytes.length||bytes.length>FILE_MAX_BYTES)throw Object.assign(new Error("File quá lớn (tối đa 8 MB)"),{status:413});
 const sf=sniffFile(att.name,att.mime,bytes);return {name:sf.name,mime:sf.mime,bytes};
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
<html lang="vi" data-theme="light"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no,viewport-fit=cover">
<title>Laiber Chat</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
:root{--blue:#1d4ed8;--sky:#dbeafe;--ink:#0f1e33;--mut:#3f546e;--line:#a8c8ec}
body{font-family:"Be Vietnam Pro",system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans",sans-serif;background:#f4faff;background-image:radial-gradient(#bae6fd 1.2px,transparent 1.3px);background-size:22px 22px;color:var(--ink);height:var(--vvh,100dvh);overflow:hidden}
button{font:inherit;cursor:pointer;border:0}
input{font:inherit}
#auth{height:100%;display:flex;align-items:center;justify-content:center;padding:16px}
.card{background:#fff;border:3px dashed #38bdf8;border-radius:24px;padding:28px 24px;width:min(400px,100%);box-shadow:0 18px 50px rgba(37,99,235,.16);text-align:center}
.logo{font-size:44px}
h1{font-size:30px;margin:4px 0 2px}
.sub{color:var(--mut);margin-bottom:18px;font-size:14px}
.tabs{display:flex;background:var(--sky);border-radius:14px;padding:4px;margin-bottom:14px}
.tabs button{flex:1;padding:11px;border-radius:11px;background:transparent;font-weight:700;color:#2c4a6e;min-height:48px}
.tabs button.on{background:#fff;color:var(--blue);box-shadow:0 2px 8px rgba(0,0,0,.08)}
.field{width:100%;padding:14px;border:2px solid #7fb3e8;color:var(--ink);background:#fff;border-radius:14px;margin-bottom:10px;outline:none}
.field:focus{border-color:var(--blue)}
.big{width:100%;padding:15px;border-radius:14px;background:var(--blue);color:#fff;font-weight:800;font-size:16px;min-height:54px;position:relative;z-index:2;touch-action:manipulation;-webkit-tap-highlight-color:transparent}
.big:active{transform:scale(.98)}
.err{color:#b91c1c;font-weight:600;font-size:14px;min-height:20px;margin:6px 0}
.note{color:var(--mut);font-size:12px;margin-top:12px;line-height:1.5}
#app{display:none;height:100%}
.layout{display:flex;height:100%;max-width:1100px;margin:0 auto;background:#fff;border-left:3px dashed #bae6fd;border-right:3px dashed #bae6fd}
.side{width:320px;border-right:1px solid var(--line);display:flex;flex-direction:column;flex-shrink:0}
.me{padding:14px 16px;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:10px}
.avatar img{width:100%;height:100%;object-fit:cover;border-radius:50%}.avatar{width:44px;height:44px;border-radius:50%;background:linear-gradient(135deg,#60a5fa,#2563eb);color:#fff;display:flex;align-items:center;justify-content:center;font-weight:800;font-size:18px;flex-shrink:0;position:relative}
.dot{position:absolute;right:0;bottom:0;width:12px;height:12px;border-radius:50%;background:#22c55e;border:2px solid #fff}
.dot.off{background:#fff;border:2px solid #475569}
.me b{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.logout{background:var(--sky);color:var(--blue);font-weight:700;padding:10px 14px;border-radius:12px;min-height:44px}
.repoLink{display:inline-flex;align-items:center;gap:6px;color:var(--blue);font-weight:800;text-decoration:none;border:2px dashed #7fb3e8;background:#fff;border-radius:999px;padding:8px 12px;min-height:40px}
.repoLink:hover{background:var(--sky)}.repoRow{display:flex;justify-content:center;margin-top:14px}.sideRepo{padding:10px 12px;border-top:2px dashed #bae6fd;background:#f0f8ff}.sideRepo .repoLink{width:100%;justify-content:center;box-sizing:border-box}
.search{padding:10px 12px}
.search input{width:100%;padding:12px;border:2px solid #7fb3e8;color:var(--ink);background:#fff;border-radius:14px;outline:none}
.users{flex:1;overflow-y:auto}
.user{display:flex;gap:10px;align-items:center;width:100%;padding:12px 16px;background:#fff;text-align:left;border-bottom:1px solid #f1f5f9;min-height:68px}
.user:hover,.user.on{background:var(--sky)}
.user .info{flex:1;min-width:0}
.user .name{font-weight:700;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.user .last{color:var(--mut);font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.badge{background:#b91c1c;color:#fff;font-size:12px;font-weight:800;border-radius:999px;min-height:24px;display:flex;align-items:center;justify-content:center;padding:2px 9px;white-space:nowrap;border:2px solid #7f1d1d}
.empty{padding:24px;color:var(--mut);text-align:center;line-height:1.6}
.main{flex:1;display:flex;flex-direction:column;min-width:0}
.head{padding:10px 16px;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:10px;min-height:65px}
.back{display:none;background:var(--sky);color:var(--blue);font-weight:800;width:44px;height:44px;border-radius:12px;font-size:18px}
.head .st{color:#2c4a6e;font-size:13px;font-weight:600}
.msgs{flex:1;min-height:0;overflow-y:auto;overflow-x:hidden;padding:16px;display:flex;flex-direction:column;gap:8px;background:linear-gradient(180deg,#f8fbff,#fff)}
.bubble{max-width:75%;padding:11px 14px;border-radius:18px;line-height:1.45;word-break:break-word;white-space:pre-wrap}
.bubble.mine{align-self:flex-end;background:var(--blue);color:#fff;border-bottom-right-radius:6px}
.bubble.theirs{align-self:flex-start;background:#eaf4ff;color:var(--ink);border:2px dashed #0284c7;border-bottom-left-radius:6px}
.bubble time{display:block;font-size:11px;opacity:.92;margin-top:3px;text-align:right}
.bubble .who{display:block;font-size:11px;font-weight:800;letter-spacing:.02em;margin-bottom:2px;opacity:.95}
.bubble .status{display:block;font-size:12px;font-weight:700;margin-top:4px;text-align:right}
.bubble .retry{margin-top:6px;background:#fff;color:#b91c1c;border:2px solid #b91c1c;border-radius:999px;padding:7px 14px;font-weight:800;min-height:40px}
.newmsg{display:none;align-self:center;margin:6px auto;background:#0f1e33;color:#fff;font-weight:800;border-radius:999px;padding:10px 18px;min-height:44px;box-shadow:0 6px 18px rgba(15,30,51,.25)}
.newmsg.show{display:block}
.big:disabled,.send:disabled,.logout:disabled{opacity:.55;cursor:wait}
.composer{display:flex;gap:8px;padding:10px 12px calc(10px + env(safe-area-inset-bottom));border-top:2px solid var(--line);position:sticky;bottom:0;background:#fff;flex-shrink:0;z-index:5}
.composer textarea{flex:1;padding:13px 16px;border:2px dashed #0284c7;color:var(--ink);background:#fff;border-radius:22px;outline:none;min-width:0;font:inherit;resize:none;max-height:110px}
.composer textarea:focus{border-color:var(--blue)}
.attach{background:var(--sky);color:var(--blue);font-size:22px;width:50px;min-height:50px;border-radius:50%;flex-shrink:0}
.previewTray{display:none;gap:8px;padding:8px 12px;border-top:2px solid var(--line);background:#f0f8ff;overflow-x:auto;flex-shrink:0}
.previewTray.show{display:flex}.previewItem{position:relative;flex-shrink:0}
.previewItem img{width:76px;height:76px;object-fit:cover;border-radius:14px;border:3px dashed #38bdf8;display:block}
.previewItem button{position:absolute;top:-6px;right:-6px;width:28px;height:28px;border-radius:50%;background:#b91c1c;color:#fff;font-weight:900}
.bubble .msgimg{display:block;max-width:min(320px,100%);max-height:360px;width:auto;height:auto;border-radius:14px;margin:4px 0;cursor:zoom-in;background:#dbeafe}
.dropHint{display:none;position:absolute;inset:8px;border:4px dashed #0284c7;border-radius:24px;background:rgba(219,234,254,.92);z-index:20;align-items:center;justify-content:center;font-weight:900;color:var(--blue);font-size:20px;text-align:center;padding:20px;pointer-events:none}
.main{position:relative}.main.dragover .dropHint{display:flex}
.lightbox{display:none;position:fixed;inset:0;background:rgba(3,12,28,.94);z-index:99;align-items:center;justify-content:center;padding:18px}
.lightbox.show{display:flex}.lightbox img{max-width:100%;max-height:92dvh;border-radius:16px}
.lightbox button{position:absolute;top:14px;right:14px;width:48px;height:48px;border-radius:50%;background:#fff;color:#0f1e33;font-size:22px;font-weight:900}
.send{background:var(--blue);color:#fff;font-weight:800;padding:0 22px;border-radius:999px;min-height:50px}
.placeholder{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;color:var(--mut);gap:8px;padding:20px;text-align:center}

.bubble{max-width:min(820px,88%);min-width:0}
.bubble .rich{white-space:normal;overflow-wrap:anywhere}
.bubble .rich p{margin:0 0 8px}.bubble .rich p:last-child{margin-bottom:0}
.bubble .rich h1,.bubble .rich h2,.bubble .rich h3{font-size:18px;margin:8px 0 6px}
.bubble .rich ul,.bubble .rich ol{margin:4px 0 8px 20px}
.bubble .rich blockquote{border-left:4px solid #38bdf8;padding:2px 10px;margin:6px 0;background:rgba(186,230,253,.35);border-radius:8px}
.bubble .rich a{color:inherit;font-weight:700;text-decoration:underline}
.bubble code.inline{background:rgba(15,30,51,.14);padding:1px 6px;border-radius:7px;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.92em}
.codeblock{margin:8px 0;border:2px dashed #38bdf8;border-radius:16px;overflow:hidden;background:#0b1b33;color:#e0f2fe;text-align:left}
.codehead{display:flex;align-items:center;gap:8px;padding:7px 10px;background:#12325e;font-size:12px;font-weight:800}
.codehead span{flex:1;text-transform:uppercase;letter-spacing:.06em}
.codehead button,.canvasBtn{background:#fff;color:#1d4ed8;border-radius:999px;padding:6px 12px;font-weight:800;min-height:34px}
.codeblock pre{overflow:auto;max-height:420px;padding:12px;font:13px/1.55 ui-monospace,Menlo,Consolas,monospace;white-space:pre}
.tok-k{color:#7dd3fc;font-weight:700}.tok-s{color:#fde68a}.tok-n{color:#f9a8d4}.tok-c{color:#94a3b8;font-style:italic}
.canvasCard{margin:8px 0;padding:12px;border:3px dashed #0284c7;border-radius:18px;background:linear-gradient(180deg,#fff,#e0f2fe);color:var(--ink)}
.canvasCard b{display:block;margin-bottom:8px}
.fileCard{display:flex;gap:10px;align-items:center;margin:6px 0;padding:10px;border:2px dashed #38bdf8;border-radius:16px;background:rgba(255,255,255,.92);color:var(--ink);min-width:0;max-width:100%}
.fileIcon{font-size:30px}.fileMeta{flex:1;min-width:0}.fileMeta b{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.fileMeta small{color:var(--mut)}
.fileCard a,.fileCard button{background:var(--blue);color:#fff;text-decoration:none;font-weight:800;border-radius:999px;padding:9px 13px;min-height:42px;display:inline-flex;align-items:center}
.bubble video,.bubble audio{max-width:min(460px,100%);width:100%;border-radius:14px;margin:6px 0;background:#0b1b33}
.bubble iframe.pdf{width:100%;max-width:560px;height:320px;border:2px dashed #38bdf8;border-radius:14px;background:#fff}
.tools{display:flex;gap:6px;padding:7px 12px 0;background:#fff;flex-wrap:wrap}
.tools button{background:var(--sky);color:var(--blue);font-weight:800;border-radius:999px;padding:8px 12px;min-height:40px;border:2px dashed #7fb3e8}
.charCount{margin-left:auto;color:var(--mut);font-size:12px;align-self:center}
.composer textarea{max-height:190px;line-height:1.45}
.previewItem.filePrev{width:190px;min-height:76px;background:#fff;border:3px dashed #38bdf8;border-radius:14px;padding:9px 28px 9px 10px;font-size:13px;overflow-wrap:anywhere}
.previewItem.filePrev small{display:block;color:var(--mut)}
.modal{display:none;position:fixed;inset:0;background:rgba(3,12,28,.88);z-index:100;padding:14px}
.modal.show{display:flex;flex-direction:column}
.modalBar{display:flex;gap:8px;align-items:center;color:#fff;margin-bottom:10px}.modalBar b{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.modalBar button{background:#fff;color:var(--blue);font-weight:900;border-radius:999px;padding:9px 14px;min-height:44px}
.modal iframe{flex:1;width:100%;border:0;border-radius:18px;background:#fff}
.modal pre{flex:1;overflow:auto;background:#0b1b33;color:#e0f2fe;border-radius:18px;padding:16px;white-space:pre-wrap;overflow-wrap:anywhere}
.longWrap{max-height:520px;overflow:hidden;position:relative}.longWrap.open{max-height:none}
.moreBtn{margin-top:6px;background:#fff;color:var(--blue);border:2px dashed #0284c7;border-radius:999px;padding:7px 13px;font-weight:800;min-height:40px}

/* Telegram-inspired original UX: fast list, grouped bubbles, date chips, felt puppet kept */
.layout{max-width:1180px}.side{width:340px;background:linear-gradient(180deg,#fff,#f0f8ff)}
.user{position:relative;transition:background .15s}.user .time{font-size:11px;color:var(--mut);white-space:nowrap}
.user .pin{font-size:12px}.badge{min-width:24px}
.msgs{gap:3px;scroll-behavior:smooth;overscroll-behavior:contain}
.bubble{content-visibility:auto;contain-intrinsic-size:auto 72px;box-shadow:0 2px 8px rgba(37,99,235,.07);animation:pop .16s ease-out}
@keyframes pop{from{opacity:.35;transform:translateY(5px)}to{opacity:1;transform:none}}
.bubble.grouped{margin-top:-1px}.bubble.grouped .who{display:none}
.bubble.mine.grouped{border-top-right-radius:8px}.bubble.theirs.grouped{border-top-left-radius:8px}
.dateChip{align-self:center;background:#dbeafe;color:#1e3a5f;border:2px dashed #7fb3e8;border-radius:999px;padding:5px 13px;font-size:12px;font-weight:800;margin:10px 0 6px;position:sticky;top:2px;z-index:2}
.unreadChip{align-self:stretch;text-align:center;color:#b91c1c;font-size:12px;font-weight:900;margin:8px 0}.unreadChip:before,.unreadChip:after{content:"";display:inline-block;vertical-align:middle;width:28%;height:2px;background:#fca5a5;margin:0 8px}
.msgActions{display:flex;gap:5px;justify-content:flex-end;margin-top:5px;opacity:.28;transition:opacity .15s}
.bubble:hover .msgActions,.bubble:focus-within .msgActions{opacity:1}
.msgActions button{background:rgba(255,255,255,.9);color:var(--blue);border:1px dashed #7fb3e8;border-radius:999px;padding:4px 9px;font-size:11px;font-weight:800;min-height:30px}
.connPill{margin-left:auto;background:#dcfce7;color:#166534;border:2px dashed #22c55e;border-radius:999px;padding:6px 11px;font-size:12px;font-weight:900;white-space:nowrap}
.connPill.off{background:#fee2e2;color:#991b1b;border-color:#ef4444}
.headTools{display:flex;gap:6px;margin-left:auto}.headTools button{background:var(--sky);color:var(--blue);font-weight:900;border-radius:12px;min-width:44px;min-height:44px;padding:0 10px}
.chatSearch{display:none;gap:7px;padding:8px 12px;background:#f0f8ff;border-bottom:2px dashed #bae6fd}
.chatSearch.show{display:flex}.chatSearch input{flex:1;min-width:0;padding:11px;border:2px dashed #7fb3e8;border-radius:13px}
.chatSearch button{background:var(--blue);color:#fff;border-radius:12px;padding:0 14px;font-weight:800;min-height:44px}
.bubble.hit{outline:4px solid #facc15;outline-offset:2px}
.replyBar{display:none;gap:9px;align-items:center;padding:8px 12px;background:#eff6ff;border-top:2px dashed #7fb3e8;color:var(--ink)}
.replyBar.show{display:flex}.replyBar div{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:13px}
.replyBar button{background:#fff;color:#b91c1c;border-radius:999px;width:38px;height:38px;font-weight:900}
.skel{margin:12px;height:68px;border-radius:18px;background:linear-gradient(90deg,#e0f2fe,#fff,#e0f2fe);background-size:200% 100%;animation:sk 1.1s infinite}
@keyframes sk{to{background-position:-200% 0}}
.loadOlder{align-self:center;background:#fff;color:var(--blue);border:2px dashed #38bdf8;border-radius:999px;padding:9px 16px;font-weight:900;min-height:42px}
.typingDots:after{content:"";animation:dots 1.2s steps(4) infinite}@keyframes dots{0%{content:""}25%{content:"."}50%{content:".."}75%{content:"..."}}
.emojiRow{display:flex;gap:2px}.emojiRow button{font-size:19px;padding:6px 7px;min-height:40px}
.toast{position:fixed;left:50%;bottom:calc(18px + env(safe-area-inset-bottom));transform:translate(-50%,80px);background:#0f1e33;color:#fff;border:2px dashed #38bdf8;border-radius:999px;padding:11px 18px;font-weight:800;z-index:120;transition:transform .22s;max-width:92vw;text-align:center}
.toast.show{transform:translate(-50%,0)}
.canvasCard{box-shadow:inset 0 0 0 2px #fff}.canvasCard small{display:block;color:var(--mut);margin:3px 0 9px;line-height:1.45}
.canvasActions{display:flex;gap:7px;flex-wrap:wrap}.canvasActions button{flex:1;min-width:118px}
.rich table{border-collapse:collapse;margin:8px 0;display:block;overflow-x:auto;max-width:100%}
.rich th,.rich td{border:1px solid var(--line);padding:6px 10px;text-align:left;white-space:nowrap}
.rich th{background:rgba(56,189,248,.18)}
.formula{display:block;margin:8px 0;padding:10px 14px;background:rgba(56,189,248,.14);border:2px dashed #38bdf8;border-radius:12px;font-family:ui-monospace,Menlo,Consolas,monospace;overflow-x:auto;white-space:nowrap}
.formula.inlineF{display:inline;padding:1px 7px;margin:0;border-width:1px}
.suggestRow{display:none;gap:7px;padding:8px 12px 2px;background:#fff;overflow-x:auto;flex-shrink:0}
.suggestRow.show{display:flex}
.suggestRow button{white-space:nowrap;background:#eff6ff;color:var(--blue);border:2px dashed #7fb3e8;border-radius:999px;padding:9px 14px;font-weight:800;min-height:42px}
.typingBubble{align-self:flex-start;background:#eaf4ff;border:2px dashed #0284c7;border-radius:18px;border-bottom-left-radius:6px;padding:11px 16px;font-weight:700;color:var(--ink);display:flex;gap:9px;align-items:center;box-shadow:0 4px 14px rgba(2,132,199,.18)}
.typingBubble .dots{display:inline-flex;gap:4px;align-items:center;padding:2px 0}
.typingBubble .dots i{display:inline-block;width:9px;height:9px;border-radius:50%;background:#0284c7;animation:tbounce .9s ease-in-out infinite}
.typingBubble .dots i:nth-child(2){animation-delay:.15s;background:#0ea5e9}.typingBubble .dots i:nth-child(3){animation-delay:.3s;background:#38bdf8}
@keyframes tbounce{0%,100%{opacity:.35;transform:translateY(2px) scale(.85)}40%{opacity:1;transform:translateY(-6px) scale(1.15)}70%{opacity:.8;transform:translateY(-1px) scale(1)}}
.streamBar{display:none;gap:8px;align-items:center;padding:7px 12px;background:#fff7ed;border-top:2px dashed #fdba74;font-weight:800;color:#9a3412}
.streamBar.show{display:flex}.streamBar button{margin-left:auto;background:#fff;color:#b91c1c;border:2px solid #b91c1c;border-radius:999px;padding:7px 14px;font-weight:900;min-height:40px}
.pinnedBar{display:none;gap:8px;align-items:center;padding:8px 12px;background:#fefce8;border-bottom:2px dashed #facc15;font-size:13px;font-weight:700}
.pinnedBar.show{display:flex}.pinnedBar div{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;cursor:pointer}
.pinnedBar button{background:#fff;border-radius:999px;width:36px;height:36px;font-weight:900;color:#b91c1c}
.themeBtn{background:var(--sky);color:var(--blue);font-weight:900;border-radius:12px;min-width:44px;min-height:44px;padding:0 10px}
html[data-theme="dark"]{--blue:#60a5fa;--sky:#1e3a5f;--ink:#e8f2ff;--mut:#a9c3e2;--line:#2b4a73}
html[data-theme="dark"] body{background:#0a1626;background-image:radial-gradient(#1e3a5f 1.2px,transparent 1.3px)}
html[data-theme="dark"] .card,html[data-theme="dark"] .layout,html[data-theme="dark"] .side,html[data-theme="dark"] .composer,html[data-theme="dark"] .tools,html[data-theme="dark"] .suggestRow,html[data-theme="dark"] .streamBar{background:#0f2138;color:var(--ink)}
html[data-theme="dark"] .msgs{background:linear-gradient(180deg,#0a1626,#0f2138)}
html[data-theme="dark"] .user,html[data-theme="dark"] .field,html[data-theme="dark"] .search input,html[data-theme="dark"] .composer textarea,html[data-theme="dark"] .chatSearch input{background:#132a47;color:var(--ink)}
html[data-theme="dark"] .bubble.theirs,html[data-theme="dark"] .typingBubble{background:#16304f;color:var(--ink)}
html[data-theme="dark"] .bubble.mine{background:#2563eb}
html[data-theme="dark"] .canvasCard,html[data-theme="dark"] .fileCard{background:#16304f;color:var(--ink)}
html[data-theme="dark"] .head .st{color:var(--mut)}
@media(max-width:700px){.msgActions{opacity:.85}.bubble{max-width:92%}.tools{overflow-x:auto;flex-wrap:nowrap}.tools button{white-space:nowrap}}
@media(max-width:700px){
 .side{width:100%}
 .main{display:none}
 body.chatting .side{display:none}
 body.chatting .main{display:flex}
 .back{display:block}
 .bubble{max-width:85%}
}
</style></head><body>
<div id="auth"><div class="card">
<div class="logo">💬</div><h1>Laiber Chat</h1>
<div class="sub">Tạo tài khoản rồi nhắn tin với bạn bè</div>
<div class="tabs"><button type="button" id="tabLogin" class="on">Đăng nhập</button><button type="button" id="tabReg">Đăng ký</button></div>
<input id="displayName" class="field" placeholder="Tên hiển thị (vd: fy)" maxlength="40" style="display:none" autocomplete="name">
<input id="username" class="field" placeholder="Tên đăng nhập (a-z, 0-9, _)" maxlength="24" autocomplete="username" autocapitalize="none">
<input id="password" class="field" type="password" placeholder="Mật khẩu (ít nhất 6 ký tự)" maxlength="72" autocomplete="current-password">
<div class="err" id="authErr"></div>
<button type="button" class="big" id="authBtn">Đăng nhập</button>
<div class="note">Mật khẩu được mã hoá một chiều (PBKDF2) trước khi lưu.<br>Đừng dùng mật khẩu của tài khoản quan trọng khác.</div>
<div class="repoRow"><button type="button" class="themeBtn" data-theme-toggle aria-label="Đổi giao diện sáng/tối">🌙 Tối</button></div><div class="repoRow"><a class="repoLink" href="https://github.com/vuongnhatm-boop/Laiber-Chat" target="_blank" rel="noopener noreferrer">⌘ Mã nguồn GitHub</a></div>
</div></div>

<div id="app"><div class="layout">
<aside class="side">
 <div class="me"><div class="avatar" id="myAvatar">?</div><b id="myName"></b><button type="button" class="themeBtn" data-theme-toggle aria-label="Đổi giao diện sáng/tối">🌙</button><button class="logout" id="logoutBtn">Đăng xuất</button></div>
 <div class="search"><input id="search" placeholder="Tìm người dùng…"></div>
 <div class="users" id="users"></div>
 <div class="sideRepo"><a class="repoLink" href="https://github.com/vuongnhatm-boop/Laiber-Chat" target="_blank" rel="noopener noreferrer">⌘ Mã nguồn GitHub</a></div>
</aside>
<section class="main" id="main">
 <div class="dropHint" id="dropHint">Thả file vào đây để gửi 📎</div><div class="placeholder" id="placeholder"><div style="font-size:52px">🐭</div><b>Chọn một người để bắt đầu nhắn</b><span>Chạm vào một người trong danh sách để nhắn. Nhắn với @laiber (trợ lý AI) để được trả lời tự động. Chỉ nhắn với người bạn quen, đừng gửi mật khẩu hay thông tin riêng tư.</span></div>
 <div id="chatView" style="display:none;flex-direction:column;height:100%">
  <div class="head"><button class="back" id="backBtn">←</button><div class="avatar" id="peerAvatar">?</div>
   <div style="min-width:0"><b id="peerName"></b><div class="st" id="peerStatus"></div></div><span class="connPill" id="connPill">● Realtime</span><div class="headTools"><button type="button" id="chatSearchBtn" title="Tìm trong cuộc trò chuyện" aria-label="Tìm trong cuộc trò chuyện">🔎</button></div></div><div class="chatSearch" id="chatSearch"><input id="chatSearchInput" placeholder="Tìm chữ trong tin đã tải…"><button type="button" id="chatSearchGo">Tìm</button></div>
  <div class="pinnedBar" id="pinnedBar"><span>📌</span><div id="pinnedText"></div><button type="button" id="pinnedClear" aria-label="Bỏ ghim tin">✕</button></div><div class="msgs" id="msgs"></div><button class="newmsg" id="newMsgBtn" type="button">↓ Tin mới</button>
  <div class="replyBar" id="replyBar"><span>↩</span><div id="replyText"></div><button type="button" id="replyCancel" aria-label="Huỷ trả lời">✕</button></div><div class="previewTray" id="previewTray" aria-label="Ảnh sắp gửi"></div>
  <div class="suggestRow" id="suggestRow"></div><div class="streamBar" id="streamBar"><span>✨ Laiber đang trả lời…</span><button type="button" id="streamStop">■ Dừng</button></div><div class="tools"><button type="button" id="codeBtn">&lt;/&gt; Code</button><button type="button" id="canvasBtn">🎨 Canvas</button><button type="button" id="mdBtn">✨ Markdown</button><span class="emojiRow"><button type="button" data-emoji="😊">😊</button><button type="button" data-emoji="❤️">❤️</button><button type="button" data-emoji="👍">👍</button><button type="button" data-emoji="😂">😂</button><button type="button" data-emoji="🔥">🔥</button></span><span class="charCount" id="charCount">0/20000</span></div>
  <form class="composer" id="composer"><button class="attach" id="micBtn" type="button" aria-label="Nhập bằng giọng nói" title="Nhập bằng giọng nói">🎤</button><button class="attach" id="attachBtn" type="button" aria-label="Đính kèm file" title="Đính kèm file HTML, ZIP, code… (tối đa 8 MB/file)">📎</button><input id="imageInput" type="file" multiple hidden accept="*/*"><textarea id="text" placeholder="Nhắn tin dài, dán ảnh/file Ctrl+V… Enter gửi, Shift+Enter xuống dòng" maxlength="20000" rows="1"></textarea><button class="send" id="sendBtn" type="submit" aria-label="Gửi tin nhắn">Gửi ➤</button></form>
 </div>
</section>
</div></div>
<div class="toast" id="toast" role="status"></div><div class="modal" id="previewModal" role="dialog" aria-label="Xem trước"><div class="modalBar"><b id="previewTitle">Xem trước</b><button type="button" id="previewCopy">Copy</button><button type="button" id="previewClose">Đóng ✕</button></div><iframe id="previewFrame" sandbox="" title="Xem trước an toàn"></iframe><pre id="previewText" style="display:none"></pre></div>
<div class="lightbox" id="lightbox" role="dialog" aria-label="Xem ảnh lớn"><button id="lightboxClose" type="button" aria-label="Đóng ảnh">✕</button><img id="lightboxImg" alt="Ảnh trong cuộc trò chuyện"></div>
<script>
var mode="login",me=null,peer=null,lastId=0,pollTimer=null,usersCache=[],readUpTo=0,sendQueue=Promise.resolve(),lastSubmitText="",lastSubmitAt=0,authBusy=false,pendingImages=[],pendingFiles=[],previewCopyText="",ws=null,wsOpen=false,wsRetry=0,wsTimer=null,usersTimer=null,chatCache={},firstId=0,hasMore=false,loadingOlder=false,replyTo=null,typingTimer=0,lastTypingSent=0,typingShownAt=0,typingState="processing",awaitingSupportReply=false,usersLoadTimer=null,pinned={};try{pinned=JSON.parse(localStorage.getItem("lc_pinned")||"{}")}catch(e){}
function $(id){return document.getElementById(id)}
function esc(s){return String(s).replace(/[&<>"']/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]})}
function initials(n){return (n||"?").trim().charAt(0).toUpperCase()}
var LAIBER_AVATAR="data:image/webp;base64,UklGRqQOAABXRUJQVlA4IJgOAACwOwCdASqgAKAAPm0wlEakIyIhKzOrUIANiWYA0yIcXV6Nfefyk9q6zP23fpDE9rGTP1Nfo/2A/1h6WPmK/bv9tPeh9Kv9h9SX+q9Th6GfS7fur6VWqoS8+MP6TpNvWXtly1Yk3ZH/H82O+XgHfkX86/1+/bgC+q//L8PfU4yAOCSoAfyv/B+hb9Xegb6a/Zn4Dv51/d+s9+2Ps4ft001L5Fd9uaVs6RxSmeu3EJDm96OdWdclYLE+equ68j1m3qNNlon+t+tzYm0GuveUGBpHjtDX14WV5BOqoP2ZOfexJ9nnlkRRE9S3ObqHbcAyl/0P86CZMMQ0IXh9psC116oPEHC0zi1YP2/zTZLjPz6aMyAeXqZKNmimTv2hZg762Xijf5jn+x/4Oq5u2Xep/N87kX2OEHYbr1WBazeTRDW2fACaNkkX5ps8ZHtm0ZGytIWCdoaRff4uedj48apCSzz9Ucp9x/m5Clg0AYSEAiVxxJAewGl3ujGxX2iqU3jbhIyDnKz9XTigCKy489Qb1ZoaO6EQkDE+Vz1MHdN0so6ExfBtr2VfmbxL0baKQBjbtug9IcuW8oARKn4pukBnugbt0+4xboJ0koYFDfcITtkyrTgTiqqeZUYkhlD5dkvPmpPxv/wJvaAA/v4UtVgzzKkDquCVfjJoC5bKXzxkebk/CdGu6iftSeRk9DfSSjQBo4Udy5dv1tEFSHOtRfaVd6HTJaIdezmrP98aBRGUG+J9QNa3w5AUyvz1pX0UW9cgtADAKu+p2zLnqnhhP5+x6MXsFRkeArUvJPEnuill/wwbuoKiv+HPI/pmr7fOJ+bvn1oM277uCqiTXOxSsVou+joASZ4AuhoVZK3FYy6WjXpF2k7+G1DGflrA7aAgy0rt31CB3DXd5LOwd8WJB1Eb2J2dAg58G4/HegimryTAKxBR5KsYvi6MQGqK5XYKRborDoSL5cVy8QEu/8AMnYc9FJTlETcjSVkwIGN1LTfBGz9Y8p714ge/8bPcjgXuLVcOHWF5GIoukTFHd7PTidFHEzcERF6W019O0IdaF5DCnNl03Ghdy17IyRUPeC1GhgclDHvw+4Z4CUZd78tJEAqNSoE2+oPDwxBfkrxKK10tV6sasSAHa5gyaMqXEhFM/D9t45dSEbH0jhxIOEZrNdnWdo1noGh8zN7sUPCHHru5w/Uzj1O0pscWSJMr8uJvOAfTbO5zYs59TmeeSpJgdbEPKKU08UGT4Gt5pdW+jwCqZwcCkWSiIcnsRdMG1Mt1wM6RllHYvg+flqDbe5fCtpH3q2ZJsrfAdZ5schyK0lgcK1f0CrPTykyuGuQt5E33i3oA+wwdfy9qRpxe0mSfSP/F25SWLqlMO+kEMtkHEXjC7z1dRyfZ38nan1BPtU1EIwtvLiRoiNnuGT3+IbxJnR6v7kyPjA7HP3VkDR8t4jJCmAT98R4pGnB67ZxXHT47oxy6cvoSx6VjSVHM/OUTlPWo+Gv7UEDVMft4Q6jG118OH8bSsq1gwgydKhateJ7ISvMDfXD9BTURvsWjphl1PdrZXosm5f53c6KwjPXJkb7kQM1fkaMFv5FD3VFQ/JclTzQ5Ykt89l9qq5WtouSsc7oxv0zf0IsmvvEh3woeTmFyslYXg2iPUVh+r+ox0a9H+c2beHL+uOvQU044JNAAh1fPVC/tG5bINq/4I22Y3dbZDxhXpLjC19zlBTyeAqtj75BfkTCqgXV30ssfDmF53LihxW8iLHiUuiTwCBWTOM2BKVy1REsYZ/gUSWXg8N5uE/8y++Q28fbMrYU8duqCWQvUDDDhK70jUGW5d91VPB3ldojwvmxqjOItBbW6/M9+tOGrUaj0rFUoVTBPudrH5cVpE+TEsvxOxoZg/tNmcVbbC1JJGIPbjluPVWVnmMlvGZ+VTVE85R3NVf2VP16A8I6Ek9Q7PhXuw3m4NrKfSQEv3YsBWbhnk2wBuH9DmAtEp1Eo8Lq/VohPlabc3d3Gch4L35A+f9evpEsTzUsOUKjaC/73Kk3MeAXXCOexTgFJdmgGSfOjm4CNgCvB2zLHckgWgsFNyjYC+w7bAOOlpSXfhPLloMwMpHiTFLDnBEbM8bQfCnt4o8bWipA6GAZ8k4FOAo1zkhqzkcSepDRaDPmBjFFBnlhZSWoPEZy1kZiOosTn5JAXvbp2QroIhYQWMDfGrr6TPGgOb1fl/nr6tfMOmhb6rZIY/nsvWLsLLMvYHard0hmRIVNZtrVYIJSn7u/zm5KYeS8aCRubZ34QNnqbDTSR36i7th4/9r1BiK4++Lt+acG4/G7/9JMw/ndrYcX2MftGHW7H984EbuCDF9E7fUNtvhRocPzLt7xT//z/RUyPYZHVRb5frMW0jy8b6dAPo/Gy1/YUSUatdWYz6WUtfLp+cgOVpTzxk7KUYvf/z/mNXjGrq8UsUOTERA6gFkIWGSHsDJOPIW63PuhqE5uUyQwAKFK1eUrXmgF11LXvz4yY+JpgfCshkMNvyOnITIS0V18zuVmcxZL1QT1QenJzO6pK0CuzcbqcpCC+c198O7rOneVrh79h5g/EUJQJxhCvjX4/YjjfwxTwvzT2fPj7KiO6UEFhHEpxJk4ooukuFXlDlL/Wix2o1bNunmHits90t1arIu5RATVEfJNmed7mdtb9QoALKaPGU0dm/yEKlSidI3fk7IuKli2N9j65kHI+NpHz0S9/QogABO7LY9GEvmQJsoqn2e8FBMuXg8b0szK4RkJAoYcTE8bBRorr9O8FVvlZnSz/nDEy8lO3jGxmweCvYj3XQ9EPBxK0cK9/MqcsP3i0KzBOmjvka/9paMRY1sHCztYq1qMR4RRm2Y0j2zhsCMgA1alGGF2oVxljlb9fgMfYkSt0tMvEetSaevCNhJ9h7RgxX5cN3h0aHcdzY3O17NzjL2aQ9aRIUdkqjvBJ90Hcll1Uu5x0sg6M1iXdiQhLscPcSu1tFl2/UjztZfiySaaI8qzMySfWE55ErnOOguElOzlMty1+CALwPiMAXrlvyh46p82L4tQeqtVDn+Yts7o9MYevYsyWgVB/60XVt9oR8HdFg5q8MTe9JpN2cgFqX8Brq4eUqjo8WDFTrKa8dZKePlYVfOyDBpCXTeWLBnM0w5fN1pGQRIliUq5nB03VL9+cao9TuK1dFMY6W0XfuRmYD+VJI3BJAEcYiH0q9USV4ANN42RottBZbsv00iabEWU2jL9IWEKNj8kIBQ1lPpMcr8A7nJgh++zTAGYKEW6T3XsOQWKZ8kHfuw5e1HB2tGQr8hSe8PmXaNDouMLtFE1LG/9UEHqxx0uuov+xC3FOkXTz0F6lhw9fS3jpjqFVePxQyYPodVht6PDcaYSPdmnCuBEcDCw7gu3NqShqumvWAEu6CLdIldLvS4YaxMh95E3Vf3AF4VE+hRizGePCrHMkHc/Qk6U9imdXgVDTUQOw0VoHyBrZS4tn98i9C8tVC7iGhHK5eQvSHEQl7dfjdEquFB5Mne7QSCe8jlR7z3dGhZmGbYzXz+5q7deGBZY04Ff5/29Aeg5fDOVJY0NjYn3b+erb36/ddivnl1Q/vMicO+bng+hq5lojDvKVDgtMJD1vE4uMlgdytPOz+QnJNVjjaYzOGiPwCjSQftUVVD71RKBUg8kqapuE4hjWYrnLtqer7Bzpg73/wCuzNm7hTfTSmApBPfKsxN6zjzytHnkLRFBa8HRsHKQns3uLvvTugnHunPHCc6Sk6toknYFQz3vkNaMsc5TWtTs/md621206u3OkDc6Ft9e7u92/ThVa6kM/ePAULE9ae2DG1YMIVkzBI21XyoWyzkCmF/z3crYV/IrwAKa+4WOg7CCGDUhkEUs9xT5FrpT7dED/2q38CTTw5zcBEB5GpzChgoMzK32YgVema99TBcnJjfAbCWcKGzMJBuq/idB/WUbGf8PEVKJsHF8zBB61BUnh4wUrzj00DHO+7OdMRP1EjsPB/j79PE+WCJ5JM4wRQVh+CZaYol/C2f/mQhtKCRSicr7b5dvWlcPndJdmURfpH6CPc9ilUj5x0fANZCee1IrzuGAyxG83D3Qs21meXZREjxayAjhUKm3fOHKCKKGrUhECAvrnhgK9MK/rvmWeEd5w2nfjQvkEn9lvUrL8oMnhvXdOdJbh8DseTLdsLWKdZqAEX8X+Xr6eZTzPUhL/6LO7Q7WdMXeyx57XUjObPu6RyedlXS59eICPbpTQs1uJo5cUIUZhzLsBxMNRPR6TkkVUPzKPCSbUvcSGhu2VFY4rOxTGDlmVq26VZ02oLZIlG421CoYWbICuTBzysYDOSz+PDdKpDbXfLu4FtiQoT0Ki8GL4uxDj+1NlGCFP8uQSETwg92Jvl72Oqa3uLxdMs5RU1Vfm/LaU88xQku+22ny5VRLgab9Kb5cAiAjRJmNgDY9uQajxvdrxMb2/+akjfekF5wvl6Q6av53ia2BNioghsqYqzKJU2+2oZlD/fsNJhdclV52nbnONX2TnLmZvUtraeMF5um2feBUpid2WDjvMxLsnl7fvXcux71YvBcoS37JiZOzVMNAD2MGPRMRJwjrs9EUJg8ltQUKm60GleOnQq76ZhzSF0MCinvRkpT4YFUVAVzkyDWukEsq3UPBATJkKkzFT7wmkEuIFOUtjkD5XYDuc7MYBUyQdR5iNuVQF2x626FW/P6cvoxtUwq87g+9YrRTLbcjEhPCkUv+dBn0ykKWwz5h/oz7LCq33yvZHRJg979erNwyJ4mUCReRvmvn4hCxW1wW+wvybX+QukprHX/It5lMgC0n/pnge8d6VDe5o12gWk4g3XXrZnXP7fsCXW0Y8HXeEgDrA9+C2NVJN/T+Mu4DtE+oXgRrVzo9Y4FaeFLoltxd5ywCVLPWvpmtncGND+nvNwMohj19Ocs/n+3XQvpnv5txWNnDHdhP+sHnT9N4uDJ39qhGGDw26LgD8bR4/SP4Ihn0AAAAA";
function avatarInner(u){return u.username==="laiber"?'<img src="'+LAIBER_AVATAR+'" alt="Laiber">':esc(initials(u.display_name))}
function setAvatar(el,u){el.innerHTML=avatarInner(u)}
function fmtTime(ts){var d=new Date(ts);return d.toLocaleTimeString("vi-VN",{hour:"2-digit",minute:"2-digit"})}

function toast(msg){var t=$("toast");if(!t)return;t.textContent=msg;t.classList.add("show");clearTimeout(t._h);t._h=setTimeout(function(){t.classList.remove("show")},2600)}
function setConn(){var p=$("connPill");if(!p)return;var on=navigator.onLine&&wsOpen;p.textContent=on?"● Realtime":(navigator.onLine?"◐ Đang nối lại":"○ Ngoại tuyến");p.classList.toggle("off",!on)}
window.addEventListener("online",function(){setConn();loadUsers(true);if(peer)loadMessages(true);if(!wsOpen)connectWs()});
window.addEventListener("offline",setConn);
// Răn đe xem nguồn/DevTools ở mức giao diện: KHÔNG tuyệt đối, trình duyệt/mạng vẫn xem được mã phía client.
document.addEventListener("keydown",function(e){
 var k=(e.key||"").toLowerCase();
 if(e.key==="F12"||((e.ctrlKey||e.metaKey)&&k==="u")||((e.ctrlKey||e.metaKey)&&e.shiftKey&&["i","j","c"].indexOf(k)>=0)){
  e.preventDefault();toast("Đã chặn phím tắt xem nguồn ở mức răn đe — không phải bảo mật tuyệt đối nhé");return false;
 }
});
document.addEventListener("contextmenu",function(e){
 if(e.target.closest("textarea,input,.codeblock,.canvasCard,.modal,pre,a"))return;
 e.preventDefault();toast("Menu chuột phải được hạn chế ở mức răn đe; vẫn copy được trong code/canvas nhé");
});
async function api(path,opts){
 var r,ctl=(typeof AbortController!=="undefined")?new AbortController():null,timer=null;
 if(ctl)timer=setTimeout(function(){ctl.abort()},120000);
 var isForm=(typeof FormData!=="undefined"&&opts&&opts.body instanceof FormData);try{r=await fetch(path,Object.assign(isForm?{}:{headers:{"Content-Type":"application/json"}},opts||{},ctl?{signal:ctl.signal}:{}))}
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
 if(authBusy)return;authBusy=true;$("authBtn").disabled=true;$("authBtn").textContent=mode==="register"?"Đang tạo tài khoản…":"Đang đăng nhập…";
 $("authErr").textContent="";
 var payload={username:$("username").value.trim(),password:$("password").value,display_name:$("displayName").value.trim()};
 try{
  var data=await api("/api/"+mode,{method:"POST",body:JSON.stringify(payload)});
  enterApp(data.user);
 }catch(e){$("authErr").textContent=e.message}
 finally{authBusy=false;$("authBtn").disabled=false;$("authBtn").textContent=mode==="register"?"Tạo tài khoản":"Đăng nhập"}
};
$("password").addEventListener("keydown",function(e){if(e.key==="Enter")$("authBtn").click()});
function enterApp(user){
 me=user;
 $("auth").style.display="none";$("app").style.display="block";
 $("myName").textContent=user.display_name+" (@"+user.username+")";
 setAvatar($("myAvatar"),user);
 $("users").innerHTML='<div class="skel"></div><div class="skel"></div><div class="skel"></div>';loadUsers();
 connectWs();setConn();
 schedulePoll();
}
function schedulePoll(){
 clearInterval(pollTimer);
 // WebSocket is primary; polling is only a safety net. Hidden tab: almost no requests.
 var delay=document.hidden?60000:(wsOpen?30000:3000);
 pollTimer=setInterval(function(){if(document.hidden)return;loadUsers(true);if(peer)loadMessages(true)},delay);
}
document.addEventListener("visibilitychange",function(){schedulePoll();if(!document.hidden){loadUsers(true);if(peer)loadMessages(true);if(!wsOpen)connectWs()}});
function connectWs(){
 if(!me||wsOpen||(ws&&(ws.readyState===0||ws.readyState===1)))return;
 try{
  var proto=location.protocol==="https:"?"wss:":"ws:";
  ws=new WebSocket(proto+"//"+location.host+"/api/ws");
 }catch(e){scheduleWsRetry();return}
 ws.onopen=function(){wsOpen=true;wsRetry=0;schedulePoll();setConn();loadUsers(true);if(peer)loadMessages(true)};
 ws.onmessage=async function(ev){
  var data=null;try{data=JSON.parse(ev.data)}catch(e){return}
  if(data.type==="ping"){try{ws.send(JSON.stringify({type:"pong"}))}catch(e){}return}

  if(data.type==="typing"&&peer&&data.from_id===peer.id){
   var lbl={typing:"đang nhập",processing:"đang xử lý",writing_code:"đang viết code",creating_image:"đang tạo ảnh",off:""}[data.state||"typing"];
   if(data.state==="off"){finishTyping();return}
   if(lbl)$("peerStatus").innerHTML=lbl+'<span class="typingDots"></span>';
   if(isSupportPeer())awaitingSupportReply=true;
   showTypingBubble(data.state||"typing");
   return;
  }
  if(data.type==="message_update"&&peer){lastId=0;$("msgs").innerHTML="";loadMessages(false);return}
  if(data.type==="message"||data.type==="read"){
   clearTimeout(usersLoadTimer);usersLoadTimer=setTimeout(function(){loadUsers(true)},450);
   var m=data.message||{};
   if(data.type==="message"&&peer&&(m.sender_id===peer.id||m.receiver_id===peer.id)&&m.id){
    var box=$("msgs"),near=box.scrollHeight-box.scrollTop-box.clientHeight<180;
    var dup=(m.client_id&&box.querySelector('[data-client-id="'+m.client_id+'"]'))||box.querySelector('[data-id="'+m.id+'"]');
    if(m.sender_id===peer.id){
     // Rep thật đã tới: giữ ba chấm tối thiểu ~750ms cho khách kịp thấy rồi tắt.
     await waitTypingMin();
     if(/^⏳/.test(m.text||"")&&isSupportPeer()){awaitingSupportReply=true}
     else finishTyping();
    }
    if(!dup){var nb=appendBubble(m);if(m.sender_id===peer.id)streamReveal(nb);lastId=Math.max(lastId,m.id);if(near)box.scrollTop=box.scrollHeight;else if(m.sender_id!==me.id)$("newMsgBtn").classList.add("show")}
    else if(dup.dataset.state==="sending"){dup.dataset.id=m.id;dup.dataset.state="sent";statusText(dup)}
    if(awaitingSupportReply&&isSupportPeer())showTypingBubble(typingState);
    cacheCurrent();
    // Đồng bộ read/attachment metadata nhẹ ở nền, không chặn hiển thị realtime.
    setTimeout(function(){loadMessages(true)},700);
   }else if(peer&&data.type==="read")loadMessages(true);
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
 if($("logoutBtn").disabled)return;$("logoutBtn").disabled=true;me=null;try{if(ws)ws.close()}catch(e){}
 await api("/api/logout",{method:"POST",body:"{}"}).catch(function(){});
 location.reload();
};
async function loadUsers(silent){
 try{
  var data=await api("/api/users");
  usersCache=data.users;renderUsers();
 }catch(e){if(!silent)$("users").innerHTML='<div class="empty">'+esc(e.message)+'</div>'}
}
function renderUsers(){
 var q=$("search").value.trim().toLowerCase();
 var list=usersCache.filter(function(u){return !q||u.display_name.toLowerCase().includes(q)||u.username.toLowerCase().includes(q)}).sort(function(a,b){return ((pinned[b.id]?1:0)-(pinned[a.id]?1:0))||((b.last_msg_id||0)-(a.last_msg_id||0))});
 if(!list.length){$("users").innerHTML='<div class="empty">Chưa có người dùng nào khác.<br>Rủ bạn bè tạo tài khoản nhé!</div>';return}
 $("users").innerHTML=list.map(function(u){
  return '<button class="user'+(peer&&peer.id===u.id?" on":"")+'" data-id="'+u.id+'">'
   +'<div class="avatar">'+avatarInner(u)+'<span class="dot'+(u.online?"":" off")+'"></span></div>'
   +'<div class="info"><div class="name">'+esc(u.display_name)+(u.username==="laiber"?' 🤖 Trợ lý AI':'')+'</div>'
   +'<div class="last">'+(u.last_text?esc(u.last_text):"@"+esc(u.username))+(u.username==="laiber"?" · 🤖 trả lời tự động":(u.online?" · ● Đang hoạt động":" · ○ Ngoại tuyến"))+'</div></div>'
   +(pinned[u.id]?'<span class="pin" title="Đã ghim">📌</span>':"")+(u.last_at?'<span class="time">'+fmtTime(u.last_at)+'</span>':"")+(u.unread?'<span class="badge" aria-label="'+u.unread+' tin chưa đọc">✉ '+u.unread+' chưa đọc</span>':"")
   +'</button>';
 }).join("");
 Array.prototype.forEach.call(document.querySelectorAll(".user"),function(el){
  el.onclick=function(){
   var u=usersCache.find(function(x){return x.id==el.dataset.id});
   if(u)openChat(u);
  };
  el.ondblclick=function(ev){ev.preventDefault();var id=el.dataset.id;pinned[id]=!pinned[id];try{localStorage.setItem("lc_pinned",JSON.stringify(pinned))}catch(e){}renderUsers();toast(pinned[id]?"Đã ghim cuộc trò chuyện 📌":"Đã bỏ ghim")};
 });
}
$("search").addEventListener("input",renderUsers);
function cacheCurrent(){if(!peer)return;chatCache[peer.id]={html:$("msgs").innerHTML,lastId:lastId,firstId:firstId,hasMore:hasMore,readUpTo:readUpTo,scroll:$("msgs").scrollTop}}
function openChat(u){
 if(peer&&peer.id!==u.id)cacheCurrent();
 peer=u;lastId=0;firstId=0;hasMore=false;readUpTo=0;replyTo=null;$("replyBar").classList.remove("show");pendingImages=[];pendingFiles=[];renderPreview();
 document.body.classList.add("chatting");
 $("placeholder").style.display="none";
 $("chatView").style.display="flex";
 $("peerName").textContent=u.display_name+" (@"+u.username+")";
 setAvatar($("peerAvatar"),u);
 updatePeerStatus();
 var cached=chatCache[u.id];
 awaitingSupportReply=false;typingShownAt=0;clearTimeout(typingTimer);
 $("msgs").innerHTML=cached?cached.html:'<div class="skel"></div><div class="skel"></div>';$("newMsgBtn").classList.remove("show");
 removeTypingBubble();
 if(cached&&isSupportPeer()){var bubbles=$("msgs").querySelectorAll(".bubble");var lastB=bubbles[bubbles.length-1];
  if(lastB&&Number(lastB.dataset.sender)===me.id&&Date.now()-Number(lastB.dataset.at||0)<7200000){awaitingSupportReply=true;showTypingBubble("processing")}}
 if(cached){lastId=cached.lastId;firstId=cached.firstId;hasMore=cached.hasMore;readUpTo=cached.readUpTo;bindBubbleMedia();requestAnimationFrame(function(){$("msgs").scrollTop=$("msgs").scrollHeight})}
 setConn();
 try{$("text").value=localStorage.getItem(draftKey())||""}catch(e){$("text").value=""}
 renderUsers();syncComposer();renderSuggestions();showPinned();
 loadMessages(false).then(function(){if(!cached)$("text").focus()});
}
function updatePeerStatus(){
 if(!peer)return;
 var fresh=usersCache.find(function(u){return u.id===peer.id});
 if(fresh)peer.online=fresh.online;
 $("peerStatus").textContent=peer.username==="laiber"?"🤖 Trợ lý AI · trả lời tự động":(peer.online?"● Đang hoạt động":"○ Ngoại tuyến");
}
$("backBtn").onclick=function(){document.body.classList.remove("chatting");peer=null;pendingImages=[];pendingFiles=[];renderPreview();renderUsers()};
function statusText(div){
 var st=div.querySelector(".status");if(!st)return;
 var state=div.dataset.state;
 if(state==="sending")st.textContent="◐ Đang gửi…";
 else if(state==="failed")st.innerHTML="⚠ Chưa gửi được ";
 else if(state==="seen")st.textContent="✓✓ Đã xem";
 else st.textContent="✓ Đã gửi";
 if(state==="failed"&&!st.querySelector(".retry")){
  var b=document.createElement("button");b.type="button";b.className="retry";b.textContent="↻ Thử lại";
  b.onclick=function(){queueSend(div)};st.appendChild(b);
 }
}

function fmtSize(n){n=Number(n)||0;if(n<1024)return n+" B";if(n<1048576)return (n/1024).toFixed(1)+" KB";return (n/1048576).toFixed(2)+" MB"}
function fileIcon(name,mime){mime=mime||"";name=(name||"").toLowerCase();
 if(mime.indexOf("image/")===0)return "🖼️";if(mime.indexOf("video/")===0)return "🎬";if(mime.indexOf("audio/")===0)return "🎵";
 if(mime==="application/pdf"||name.endsWith(".pdf"))return "📕";if(/\\.(zip|rar|7z|tar|gz)$/.test(name))return "🗜️";
 if(/\\.(doc|docx|odt|rtf)$/.test(name))return "📘";if(/\\.(xls|xlsx|csv|ods)$/.test(name))return "📗";if(/\\.(ppt|pptx|odp)$/.test(name))return "📙";
 if(/\\.(js|ts|py|html|css|json|java|c|cpp|cs|php|rb|go|rs|sh|md)$/.test(name))return "💻";return "📄"}
function highlightCode(code){
 var out=esc(code);
 return out.replace(/(\\/\\/[^\\n]*|#[^\\n]*|\\/\\*[\\s\\S]*?\\*\\/)|(&quot;(?:[^&]|&(?!quot;))*?&quot;|&#39;(?:[^&]|&(?!#39;))*?&#39;)|\\b(const|let|var|function|return|if|else|for|while|class|import|from|export|new|await|async|def|print|public|static|void|int|true|false|null|None|True|False)\\b|\\b(\\d+(?:\\.\\d+)?)\\b/g,function(m,c,str,k,n){
  if(c)return '<span class="tok-c">'+c+'</span>';
  if(str)return '<span class="tok-s">'+str+'</span>';
  if(k)return '<span class="tok-k">'+k+'</span>';
  return '<span class="tok-n">'+n+'</span>';
 });
}
function inlineMd(t){
 t=esc(t);
 t=t.replace(/\`([^\`]+)\`/g,'<code class="inline">$1</code>');
 t=t.replace(/\\$([^$\\\\n]+)\\$/g,'<span class="formula inlineF">$1</span>');
 t=t.replace(/\\*\\*([^*]+)\\*\\*/g,'<strong>$1</strong>');
 t=t.replace(/(^|[^*])\\*([^*\\n]+)\\*/g,'$1<em>$2</em>');
 t=t.replace(/\\[([^\\]]+)\\]\\((https?:\\/\\/[^\\s)]+)\\)/g,'<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>');
 t=t.replace(/(^|\\s)(https?:\\/\\/[^\\s<]+)/g,'$1<a href="$2" target="_blank" rel="noopener noreferrer">$2</a>');
 return t;
}
function renderRich(text){
 text=String(text||"");
 var parts=[],re=/\`\`\`([a-zA-Z0-9_+-]*)\\n?([\\s\\S]*?)\`\`\`/g,last=0,m;
 function mdBlock(chunk){
  if(!chunk)return "";
  var lines=chunk.split("\\n"),html="",inList=false;
  for(var li2=0;li2<lines.length;li2++){var line=lines[li2];
   var tbl=line.trim().startsWith("|")&&li2+1<lines.length&&/^\\|[\\s:|-]+\\|$/.test(lines[li2+1].trim());
   if(tbl){
    if(inList){html+="</ul>";inList=false}
    var cells=function(r){return r.trim().replace(/^\\||\\|$/g,"").split("|").map(function(c){return c.trim()})};
    html+="<table><thead><tr>"+cells(line).map(function(c){return "<th>"+inlineMd(c)+"</th>"}).join("")+"</tr></thead><tbody>";
    li2+=2;
    while(li2<lines.length&&lines[li2].trim().startsWith("|")){html+="<tr>"+cells(lines[li2]).map(function(c){return "<td>"+inlineMd(c)+"</td>"}).join("")+"</tr>";li2++}
    li2--;html+="</tbody></table>";continue;
   }
   var fm=line.trim().match(/^\\$\\$([\\s\\S]+)\\$\\$$/);
   if(fm){if(inList){html+="</ul>";inList=false}html+='<span class="formula">'+esc(fm[1])+"</span>";continue}
   var h=line.match(/^(#{1,3})\\s+(.*)$/),li=line.match(/^\\s*[-*]\\s+(.*)$/),ol=line.match(/^\\s*\\d+[.)]\\s+(.*)$/),q=line.match(/^>\\s?(.*)$/);
   if(li||ol){if(!inList){html+="<ul>";inList=true}html+="<li>"+inlineMd((li||ol)[1])+"</li>";continue}
   if(inList){html+="</ul>";inList=false}
   if(!line.trim())continue;
   if(h)html+="<h"+h[1].length+">"+inlineMd(h[2])+"</h"+h[1].length+">";
   else if(q)html+="<blockquote>"+inlineMd(q[1])+"</blockquote>";
   else html+="<p>"+inlineMd(line)+"</p>";
  }
  if(inList)html+="</ul>";
  return html;
 }
 while((m=re.exec(text))){
  parts.push(mdBlock(text.slice(last,m.index)));
  var lang=(m[1]||"text").toLowerCase(),code=m[2].replace(/\\n$/,"");
  if(lang==="canvas"||lang==="html"){
   parts.push('<div class="canvasCard"><b>🎨 Canvas — khung hiển thị nội dung/code</b><small>Bấm Mở để xem kết quả an toàn trong khung riêng. Copy code để dán sang nơi khác; Copy nội dung để lấy nguyên văn.</small><div class="canvasActions"><button type="button" class="canvasBtn" data-canvas="'+encodeURIComponent(code)+'">▶ Mở canvas</button><button type="button" class="canvasBtn" data-copy="'+encodeURIComponent(code)+'">⧉ Copy code</button><button type="button" class="canvasBtn" data-download-canvas="'+encodeURIComponent(code)+'">⬇ Tải HTML</button></div></div>');
  }else{
   parts.push('<div class="codeblock"><div class="codehead"><span>'+esc(lang)+'</span><button type="button" data-copy="'+encodeURIComponent(code)+'">⧉ Copy</button><button type="button" data-download-code="'+encodeURIComponent(code)+'" data-lang="'+esc(lang)+'">⬇ Tải file</button></div><pre><code>'+highlightCode(code)+'</code></pre></div>');
  }
  last=re.lastIndex;
 }
 parts.push(mdBlock(text.slice(last)));
 return '<div class="rich">'+parts.join("")+'</div>';
}
function openPreview(title,html,text,allowScripts){
 $("previewTitle").textContent=title;previewCopyText=text||html||"";
 if(html!==null){$("previewFrame").style.display="block";$("previewText").style.display="none";$("previewFrame").setAttribute("sandbox",allowScripts?"allow-scripts":"");$("previewFrame").srcdoc=html;}
 else{$("previewFrame").style.display="none";$("previewText").style.display="block";$("previewText").textContent=text||"";}
 $("previewModal").classList.add("show");
}
function copyText(t,btn){
 function done(){if(btn){var old=btn.textContent;btn.textContent="Đã copy ✓";setTimeout(function(){btn.textContent=old},1400)}}
 if(navigator.clipboard&&navigator.clipboard.writeText)navigator.clipboard.writeText(t).then(done).catch(function(){fallback()});
 else fallback();
 function fallback(){var ta=document.createElement("textarea");ta.value=t;document.body.appendChild(ta);ta.select();try{document.execCommand("copy")}catch(e){}ta.remove();done()}
}
document.addEventListener("click",function(e){
 var c=e.target.closest("[data-copy]");if(c){copyText(decodeURIComponent(c.dataset.copy),c);return}
 var cv=e.target.closest("[data-canvas]");if(cv){var code=decodeURIComponent(cv.dataset.canvas);openPreview("🎨 Canvas",code,code,true);return}

 var dl=e.target.closest("[data-download-canvas]");
 if(dl){var code2=decodeURIComponent(dl.dataset.downloadCanvas),a=document.createElement("a");a.href=URL.createObjectURL(new Blob([code2],{type:"text/html"}));a.download="laiber-canvas.html";a.click();setTimeout(function(){URL.revokeObjectURL(a.href)},1000);return}
 var dc=e.target.closest("[data-download-code]");
 if(dc){var extMap={js:"js",javascript:"js",ts:"ts",py:"py",python:"py",html:"html",css:"css",json:"json",java:"java",c:"c",cpp:"cpp",php:"php",sh:"sh",md:"md",sql:"sql",text:"txt"};var a2=document.createElement("a");a2.href=URL.createObjectURL(new Blob([decodeURIComponent(dc.dataset.downloadCode)],{type:"text/plain"}));a2.download="laiber-code."+(extMap[dc.dataset.lang]||"txt");a2.click();setTimeout(function(){URL.revokeObjectURL(a2.href)},1000);return}
 var pv=e.target.closest("[data-preview-file]");if(pv){previewFile(pv.dataset.previewFile,pv.dataset.name,pv.dataset.mime);return}

 var act=e.target.closest("[data-act]");
 if(act){var bub=act.closest(".bubble"),txt=bub?bub.dataset.text||"":"";
  var a=act.dataset.act;
  if(a==="copy")copyText(txt,act);
  else if(a==="read"){try{speechSynthesis.cancel();var u=new SpeechSynthesisUtterance(txt.replace(/[#>*\`]/g,"").slice(0,1200));u.lang="vi-VN";speechSynthesis.speak(u)}catch(e){toast("Máy này chưa hỗ trợ đọc giọng nói")}}
  else if(a==="pin"){pinMessage(bub,txt)}
  else if(a==="edit"){var nt=prompt("Sửa tin nhắn:",txt);if(nt&&nt.trim()&&nt.trim()!==txt){api("/api/messages",{method:"PATCH",body:JSON.stringify({id:Number(bub.dataset.id),text:nt.trim()})}).then(function(){bub.dataset.text=nt.trim();toast("Đã sửa tin ✓");lastId=0;$("msgs").innerHTML="";loadMessages(false)}).catch(function(e){toast(e.message)})}}
  else if(a==="delete"){if(confirm("Thu hồi tin này?")){api("/api/messages",{method:"DELETE",body:JSON.stringify({id:Number(bub.dataset.id)})}).then(function(){toast("Đã thu hồi ✓");lastId=0;$("msgs").innerHTML="";loadMessages(false)}).catch(function(e){toast(e.message)})}}
  else if(a==="regen"){var mineBubbles=document.querySelectorAll(".bubble.mine");var lastMine=mineBubbles[mineBubbles.length-1];if(lastMine&&lastMine.dataset.text){$("text").value=lastMine.dataset.text;syncComposer();$("composer").requestSubmit()}else toast("Chưa có câu hỏi để tạo lại")}
  else{replyTo=txt;$("replyText").textContent="Trả lời: "+txt.slice(0,180);$("replyBar").classList.add("show");$("text").focus()}
  return}
 var more=e.target.closest(".moreBtn");if(more){var w=more.previousElementSibling;w.classList.toggle("open");more.textContent=w.classList.contains("open")?"Thu gọn":"Xem thêm";}
});
$("replyCancel").onclick=function(){replyTo=null;$("replyBar").classList.remove("show")};
$("previewClose").onclick=function(){$("previewModal").classList.remove("show");$("previewFrame").srcdoc="";};
$("previewCopy").onclick=function(){copyText(previewCopyText,this)};
async function previewFile(id,name,mime){
 try{
  var r=await fetch("/api/file?id="+id);if(!r.ok)throw new Error("Không mở được file");
  var text=await r.text();
  if(mime==="text/html"||/\\.html?$/i.test(name))openPreview(name+" — xem an toàn, script tắt",text,text,false);
  else openPreview(name,null,text.slice(0,300000));
 }catch(e){alert(e.message)}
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
 return media+'<div class="fileCard"><div class="fileIcon">'+fileIcon(name,mime)+'</div><div class="fileMeta"><b>'+esc(name)+'</b><small>'+esc(mime)+" · "+fmtSize(size)+'</small></div>'
  +(canPreview?'<button type="button" data-preview-file="'+id+'" data-name="'+esc(name)+'" data-mime="'+esc(mime)+'">Xem</button>':"")
  +'<a href="'+src+(id?"&download=1":"")+'" download="'+esc(name)+'">Tải ↓</a></div>';
}

function dayLabel(ts){var d=new Date(ts),n=new Date(),y=new Date(Date.now()-86400000);
 if(d.toDateString()===n.toDateString())return "Hôm nay";
 if(d.toDateString()===y.toDateString())return "Hôm qua";
 return d.toLocaleDateString("vi-VN",{weekday:"short",day:"2-digit",month:"2-digit",year:"numeric"})}
function bindBubbleMedia(){Array.prototype.forEach.call(document.querySelectorAll(".bubble .msgimg"),function(im){im.onclick=function(){openLightbox(im.src)}})}
function appendBubble(m,prepend){
 var mine=m.sender_id===me.id;
 var div=document.createElement("div");
 div.className="bubble "+(mine?"mine":"theirs");
 if(m.id)div.dataset.id=m.id;
 if(m.client_id)div.dataset.clientId=m.client_id;
 div.dataset.text=m.text||"";div.dataset.to=mine?m.receiver_id:m.sender_id;
 if(m.image_data){div.dataset.imageData=m.image_data;div.dataset.imageMime=m.image_mime||"image/jpeg";div.dataset.imageWidth=m.image_width||"";div.dataset.imageHeight=m.image_height||""}
 if(m.file_data){div.dataset.fileData=m.file_data;div.dataset.fileName=m.file_name||"file";div.dataset.fileMime=m.file_mime||"application/octet-stream";div.dataset.fileSize=m.file_size||""}
 var who=mine?"Bạn":(peer?peer.display_name:"Bạn bè");
 div.dataset.sender=m.sender_id;div.dataset.at=m.created_at;
 var imgSrc=m.image_data?("data:"+(m.image_mime||"image/jpeg")+";base64,"+m.image_data):(m.has_image&&m.id?"/api/image?id="+m.id:"");
 var caption=(m.text&&m.text!=="📷 Ảnh"&&!/^📎 /.test(m.text))?renderRich(m.text):"";
 if(caption&&String(m.text).length>1600)caption='<div class="longWrap">'+caption+'</div><button type="button" class="moreBtn">Xem thêm</button>';

 var isAi=peer&&peer.username==="laiber"&&!mine;
 var actions=m.deleted_at?"":'<div class="msgActions"><button type="button" data-act="reply">↩ Trả lời</button><button type="button" data-act="copy">Copy</button><button type="button" data-act="read">🔊 Đọc</button><button type="button" data-act="pin">📌 Ghim</button>'+(mine&&m.id?'<button type="button" data-act="edit">✏️ Sửa</button><button type="button" data-act="delete">🗑 Thu hồi</button>':"")+(isAi?'<button type="button" data-act="regen">↻ Tạo lại</button>':"")+'</div>';
 div.innerHTML='<span class="who">'+esc(who)+(m.edited_at?' · đã sửa':"")+(m.deleted_at?' · đã thu hồi':"")+'</span>'+(imgSrc?'<img class="msgimg" src="'+imgSrc+'" alt="Ảnh đã gửi" loading="lazy" decoding="async"'+(m.image_width&&m.image_height?' style="aspect-ratio:'+m.image_width+'/'+m.image_height+'"':"")+'>':"")+attachmentHtml(m)+caption+"<time>"+fmtTime(m.created_at)+"</time>"+(mine?'<span class="status"></span>':"")+actions;
 var im=div.querySelector(".msgimg");if(im)im.onclick=function(){openLightbox(im.src)};
 if(mine){div.dataset.state=(m.read_at||(m.id&&m.id<=readUpTo))?"seen":"sent";statusText(div)}
 var box=$("msgs");
 if(prepend){
  var firstBubble=box.querySelector(".bubble");
  if(firstBubble)box.insertBefore(div,firstBubble);else box.appendChild(div);
 }else{
  var prev=box.querySelector(".bubble:last-of-type");
  var prevDay=prev?new Date(Number(prev.dataset.at)).toDateString():"";
  if(!prev||prevDay!==new Date(m.created_at).toDateString()){
   var chip=document.createElement("div");chip.className="dateChip";chip.textContent=dayLabel(m.created_at);box.appendChild(chip);
  }else if(prev&&Number(prev.dataset.sender)===m.sender_id&&m.created_at-Number(prev.dataset.at)<300000){
   div.classList.add("grouped");
  }
  box.appendChild(div);
 }
 return div;
}
function markSeen(){
 Array.prototype.forEach.call(document.querySelectorAll(".bubble.mine"),function(div){
  if(div.dataset.id&&Number(div.dataset.id)<=readUpTo&&div.dataset.state!=="failed"){div.dataset.state="seen";statusText(div)}
 });
}

function applyTheme(t){document.documentElement.setAttribute("data-theme",t);try{localStorage.setItem("lc_theme",t)}catch(e){}
 Array.prototype.forEach.call(document.querySelectorAll("[data-theme-toggle]"),function(b){b.textContent=t==="dark"?"☀️ Sáng":"🌙 Tối"})}
(function(){var t="light";try{t=localStorage.getItem("lc_theme")||(matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light")}catch(e){}applyTheme(t);
 document.addEventListener("click",function(e){var b=e.target.closest("[data-theme-toggle]");if(b)applyTheme(document.documentElement.getAttribute("data-theme")==="dark"?"light":"dark")});})();
function pinMessage(bub,txt){
 try{localStorage.setItem("lc_pinned_msg_"+peer.id,JSON.stringify({id:bub.dataset.id||"",text:txt.slice(0,300)}))}catch(e){}
 showPinned();toast("Đã ghim tin 📌");}
function showPinned(){
 var bar=$("pinnedBar");if(!bar||!peer)return;var data=null;
 try{data=JSON.parse(localStorage.getItem("lc_pinned_msg_"+peer.id)||"null")}catch(e){}
 if(data&&data.text){$("pinnedText").textContent=data.text;bar.classList.add("show");
  $("pinnedText").onclick=function(){var el=data.id&&document.querySelector('[data-id="'+data.id+'"]');if(el){el.scrollIntoView({behavior:"smooth",block:"center"});el.classList.add("hit");setTimeout(function(){el.classList.remove("hit")},1600)}else toast("Tin ghim chưa được tải, kéo lên tải tin cũ nhé")};
 }else bar.classList.remove("show");}
var SUGGESTIONS=["Giải thích dễ hiểu giúp mình: ","Viết code mẫu cho mình: ","Tóm tắt ý chính của đoạn này: ","Cho mình ví dụ thực tế về ","So sánh giúp mình hai khái niệm: ","Mấy giờ rồi?"];
function renderSuggestions(){
 var row=$("suggestRow");if(!row)return;
 var show=peer&&(peer.username==="laiber"||peer.username==="laiberstaff1");
 row.classList.toggle("show",!!show);if(!show){row.innerHTML="";return}
 row.innerHTML=SUGGESTIONS.map(function(sg){return '<button type="button" data-suggest="'+esc(sg)+'">✨ '+esc(sg.trim())+'</button>'}).join("");
 Array.prototype.forEach.call(row.querySelectorAll("[data-suggest]"),function(b){b.onclick=function(){
  var v=b.dataset.suggest;
  if(/:\\s*$/.test(v)){$("text").value=v;syncComposer();$("text").focus()}
  else{$("text").value=v;syncComposer();$("composer").requestSubmit()}
 }});}
var streamTimer=null,streamFull="";
function stopStream(){if(streamTimer){clearInterval(streamTimer);streamTimer=null}$("streamBar").classList.remove("show");
 var el=document.querySelector(".bubble.streaming");if(el){el.classList.remove("streaming");var full=el.dataset.text||"";var cap=el.querySelector(".streamCap");if(cap)cap.innerHTML=renderRich(full)}}
function streamReveal(div){
 // Hiệu ứng chữ chạy như chatbot AI; nút Dừng hiện toàn bộ ngay.
 if(!peer||peer.username!=="laiber")return;
 var cap=div.querySelector(".rich");if(!cap)return;
 var full=div.dataset.text||"";if(full.length<40)return;
 cap.classList.add("streamCap");div.classList.add("streaming");
 $("streamBar").classList.add("show");
 var i=0,step=Math.max(2,Math.ceil(full.length/90));
 clearInterval(streamTimer);
 streamTimer=setInterval(function(){
  i+=step;cap.innerHTML=renderRich(full.slice(0,i))+'<span class="typingDots"></span>';
  var box=$("msgs");if(box.scrollHeight-box.scrollTop-box.clientHeight<220)box.scrollTop=box.scrollHeight;
  if(i>=full.length)stopStream();
 },28);}
function isSupportPeer(){return !!(peer&&(peer.username==="laiber"||peer.username==="laiberstaff1"||peer.username==="staff1"))}
function showTypingBubble(state){
 if(state==="off"){finishTyping();return}
 typingState=state||"processing";
 var labels={typing:"đang nhập",processing:"đang xử lý",writing_code:"đang viết code",creating_image:"đang tạo ảnh"};
 var div=$("typingBubble");
 if(!div){
  div=document.createElement("div");div.className="typingBubble";div.id="typingBubble";
  div.setAttribute("role","status");div.setAttribute("aria-live","polite");
  if(!typingShownAt)typingShownAt=Date.now();
 }
 div.innerHTML='<span>'+esc(peer?peer.display_name:"")+" "+(labels[typingState]||labels.processing)+'</span><span class="dots" aria-hidden="true"><i></i><i></i><i></i></span>';
 $("msgs").appendChild(div);
 var box=$("msgs");if(box.scrollHeight-box.scrollTop-box.clientHeight<260)box.scrollTop=box.scrollHeight;
 clearTimeout(typingTimer);
 // AI staff/@laiber: ba chấm giữ nguyên tới khi rep thật tới, không tự tắt sau 9s.
 if(!(isSupportPeer()&&awaitingSupportReply))
  typingTimer=setTimeout(function(){finishTyping()},9000);}
function removeTypingBubble(){var el=$("typingBubble");if(el)el.remove()}
function finishTyping(){awaitingSupportReply=false;typingShownAt=0;clearTimeout(typingTimer);removeTypingBubble();updatePeerStatus()}
function waitTypingMin(){
 var left=typingShownAt?750-(Date.now()-typingShownAt):0;
 return left>0?new Promise(function(r){setTimeout(r,left)}):Promise.resolve();}
async function loadMessages(silent){
 if(!peer)return;
 try{
  var initial=!lastId&&!$("msgs").querySelector(".bubble");
  var data=await api("/api/messages?with="+peer.id+"&after="+lastId+"&limit="+(initial?70:100));
  if(initial)$("msgs").innerHTML="";
  if(data.has_more!==undefined)hasMore=!!data.has_more;
  if(data.messages.length&&!firstId)firstId=data.messages[0].id;
  if(initial&&hasMore){var older=document.createElement("button");older.type="button";older.className="loadOlder";older.id="loadOlder";older.textContent="↑ Tải tin cũ hơn";older.onclick=loadOlder;$("msgs").appendChild(older)}
  var box=$("msgs");
  var nearBottom=box.scrollHeight-box.scrollTop-box.clientHeight<160;
  var gotTheirs=false;
  var theirsFresh=data.messages.some(function(m){return m.sender_id!==me.id&&!box.querySelector('[data-id="'+m.id+'"]')});
  if(theirsFresh&&isSupportPeer()){
   var lastTheirs=null;data.messages.forEach(function(m){if(m.sender_id!==me.id)lastTheirs=m});
   await waitTypingMin();
   if(lastTheirs&&/^⏳/.test(lastTheirs.text||""))awaitingSupportReply=true;else finishTyping();
  }
  data.messages.forEach(function(m){
   lastId=Math.max(lastId,m.id);
   if(m.sender_id!==me.id)gotTheirs=true;
   // Bỏ qua tin của mình đã hiện lạc quan (trùng client_id hoặc id)
   var dup=m.client_id&&box.querySelector('[data-client-id="'+m.client_id+'"]');
   if(dup){dup.dataset.id=m.id;if(dup.dataset.state==="sending"||dup.dataset.state==="failed"){dup.dataset.state="sent";statusText(dup)}return}
   if(box.querySelector('[data-id="'+m.id+'"]'))return;
   appendBubble(m);
  });
  if(isSupportPeer()&&data.messages.length){
   var lastMsg=data.messages[data.messages.length-1];
   if(lastMsg.sender_id===me.id&&Date.now()-Number(lastMsg.created_at||0)<7200000){awaitingSupportReply=true;showTypingBubble(typingState)}
   else if(awaitingSupportReply)showTypingBubble(typingState);
  }
  if(data.read_up_to)readUpTo=Math.max(readUpTo,data.read_up_to);
  markSeen();
  cacheCurrent();
  if(data.messages.length){
   if(nearBottom||!silent){box.scrollTop=box.scrollHeight;$("newMsgBtn").classList.remove("show")}
   else if(gotTheirs)$("newMsgBtn").classList.add("show");
  }
  updatePeerStatus();
 }catch(e){}
}

async function loadOlder(){
 if(!peer||!hasMore||loadingOlder||!firstId)return;loadingOlder=true;
 var box=$("msgs"),oldH=box.scrollHeight,oldTop=box.scrollTop,btn=$("loadOlder");
 if(btn)btn.textContent="Đang tải…";
 try{
  var data=await api("/api/messages?with="+peer.id+"&before="+firstId+"&limit=70");
  hasMore=!!data.has_more;
  var frag=document.createDocumentFragment(),tmp=document.createElement("div");
  // Dựng ngược rồi chèn một lần để giữ vị trí đọc như Telegram.
  var nodes=[];
  data.messages.forEach(function(m){if(!box.querySelector('[data-id="'+m.id+'"]'))nodes.push(m)});
  // appendBubble prepend từng tin theo thứ tự đảo để cuối cùng đúng thứ tự.
  for(var i=nodes.length-1;i>=0;i--)appendBubble(nodes[i],true);
  if(nodes.length)firstId=nodes[0].id;
  if(btn){if(hasMore){btn.textContent="↑ Tải tin cũ hơn";box.insertBefore(btn,box.firstChild)}else btn.remove()}
  box.scrollTop=oldTop+(box.scrollHeight-oldH);
  cacheCurrent();
 }catch(e){if(btn)btn.textContent="↑ Thử tải lại tin cũ"}
 loadingOlder=false;
}
$("msgs").addEventListener("scroll",function(){if($("msgs").scrollTop<90)loadOlder()});
$("chatSearchBtn").onclick=function(){$("chatSearch").classList.toggle("show");if($("chatSearch").classList.contains("show"))$("chatSearchInput").focus()};
function doChatSearch(){
 var q=$("chatSearchInput").value.trim().toLowerCase();if(!q)return;
 var hits=Array.prototype.filter.call(document.querySelectorAll(".bubble"),function(b){return (b.dataset.text||"").toLowerCase().includes(q)});
 document.querySelectorAll(".bubble.hit").forEach(function(b){b.classList.remove("hit")});
 if(!hits.length){toast("Chưa thấy trong tin đã tải — kéo lên tải tin cũ rồi tìm lại nhé");return}
 var hit=hits[hits.length-1];hit.classList.add("hit");hit.scrollIntoView({behavior:"smooth",block:"center"});
 toast("Tìm thấy "+hits.length+" tin đã tải");
}
$("chatSearchGo").onclick=doChatSearch;
$("chatSearchInput").addEventListener("keydown",function(e){if(e.key==="Enter")doChatSearch()});
document.addEventListener("click",function(e){var em=e.target.closest("[data-emoji]");if(em)insertTemplate(em.dataset.emoji)});
$("newMsgBtn").onclick=function(){var box=$("msgs");box.scrollTop=box.scrollHeight;$("newMsgBtn").classList.remove("show")};
$("msgs").addEventListener("scroll",function(){var box=$("msgs");if(box.scrollHeight-box.scrollTop-box.clientHeight<160)$("newMsgBtn").classList.remove("show")});
function queueSend(div){
 if(div.dataset.state==="sending"&&div.dataset.queued)return;
 div.dataset.state="sending";div.dataset.queued="1";statusText(div);
 sendQueue=sendQueue.then(async function(){
  div.dataset.queued="";
  if(peer&&Number(div.dataset.to)===peer.id&&isSupportPeer()){awaitingSupportReply=true;showTypingBubble("processing")}
  try{
   var payload={to:Number(div.dataset.to),text:div.dataset.text,client_id:div.dataset.clientId};
   if(div.dataset.imageData)payload.image={mime:div.dataset.imageMime,data:div.dataset.imageData,width:Number(div.dataset.imageWidth)||null,height:Number(div.dataset.imageHeight)||null};
   var data;
   if(div.dataset.fileData){
    var bin=atob(div.dataset.fileData),bytes=new Uint8Array(bin.length);
    for(var i=0;i<bin.length;i++)bytes[i]=bin.charCodeAt(i);
    var fd=new FormData();fd.append("to",String(payload.to));fd.append("text",payload.text||"");fd.append("client_id",payload.client_id);
    fd.append("file",new Blob([bytes],{type:div.dataset.fileMime||"application/octet-stream"}),div.dataset.fileName||"file");
    data=await api("/api/messages",{method:"POST",body:fd});
   }else data=await api("/api/messages",{method:"POST",body:JSON.stringify(payload)});
   div.dataset.id=data.id;lastId=Math.max(lastId,data.id);
   div.dataset.state=data.id<=readUpTo?"seen":"sent";statusText(div);
   if(peer&&Number(div.dataset.to)===peer.id)loadMessages(true);
   loadUsers(true);
  }catch(err){
   div.dataset.state="failed";statusText(div);
   if(isSupportPeer())finishTyping();
  }
 });
}
$("text").addEventListener("keydown",function(e){if(e.key==="Enter"&&!e.shiftKey){e.preventDefault();$("composer").requestSubmit()}});
function syncComposer(){var t=$("text");t.style.height="auto";t.style.height=Math.min(190,Math.max(50,t.scrollHeight))+"px";$("charCount").textContent=t.value.length+"/20000"}
$("text").addEventListener("input",function(){saveDraft();syncComposer();
 var now=Date.now();if(peer&&now-lastTypingSent>2200){lastTypingSent=now;api("/api/typing",{method:"POST",body:JSON.stringify({to:peer.id})}).catch(function(){})}
});
function insertTemplate(tpl){var t=$("text"),start=t.selectionStart||t.value.length;t.value=t.value.slice(0,start)+tpl+t.value.slice(t.selectionEnd||start);syncComposer();saveDraft();t.focus()}
$("codeBtn").onclick=function(){insertTemplate("\\n\`\`\`js\\n// viết code ở đây\\nconsole.log('Laiber')\\n\`\`\`\\n")};
$("canvasBtn").onclick=function(){insertTemplate("\\n\`\`\`canvas\\n<!doctype html><style>body{font-family:sans-serif;background:#e0f2fe;display:grid;place-items:center;height:100vh;margin:0}h1{color:#1d4ed8}</style><h1>🎨 Canvas Laiber</h1>\\n\`\`\`\\n")};
$("mdBtn").onclick=function(){insertTemplate("\\n## Tiêu đề\\n**Chữ đậm**, \`code\`, [link](https://example.com)\\n- Mục 1\\n- Mục 2\\n")};
$("text").addEventListener("focus",function(){setTimeout(function(){var box=$("msgs");box.scrollTop=box.scrollHeight},300)});
function openLightbox(src){$("lightboxImg").src=src;$("lightbox").classList.add("show")}
$("lightboxClose").onclick=function(){$("lightbox").classList.remove("show");$("lightboxImg").src=""};
$("lightbox").addEventListener("click",function(e){if(e.target===$("lightbox"))$("lightboxClose").click()});
document.addEventListener("keydown",function(e){if(e.key==="Escape")$("lightboxClose").click()});
function renderPreview(){var tray=$("previewTray");tray.innerHTML="";tray.classList.toggle("show",pendingImages.length+pendingFiles.length>0);
 pendingFiles.forEach(function(f,idx){var item=document.createElement("div");item.className="previewItem filePrev";
  item.innerHTML=fileIcon(f.name,f.mime)+" <b>"+esc(f.name)+"</b><small>"+esc(f.mime)+" · "+fmtSize(f.size)+'</small><button type="button" aria-label="Bỏ file">✕</button>';
  item.querySelector("button").onclick=function(){pendingFiles.splice(idx,1);renderPreview();$("text").focus()};tray.appendChild(item)});
 pendingImages.forEach(function(img,idx){var item=document.createElement("div");item.className="previewItem";
  item.innerHTML='<img alt="Ảnh sắp gửi"><button type="button" aria-label="Bỏ ảnh">✕</button>';
  item.querySelector("img").src="data:"+img.mime+";base64,"+img.data;
  item.querySelector("button").onclick=function(){pendingImages.splice(idx,1);renderPreview();$("text").focus()};tray.appendChild(item)});}
function blobToBase64(blob){return new Promise(function(resolve,reject){var r=new FileReader();r.onload=function(){resolve(String(r.result).split(",")[1])};r.onerror=reject;r.readAsDataURL(blob)})}
async function prepareImage(file){
 if(!file||["image/jpeg","image/png","image/webp","image/gif"].indexOf(file.type)<0)throw new Error("Chỉ gửi ảnh JPG, PNG, WebP hoặc GIF nhé");
 if(file.size>12*1024*1024)throw new Error("Ảnh gốc quá lớn (tối đa 12 MB)");
 if(file.type==="image/gif"){if(file.size>1500*1024)throw new Error("GIF quá lớn (tối đa 1,5 MB)");return{mime:file.type,data:await blobToBase64(file),width:null,height:null}}
 var bmp;try{bmp=await createImageBitmap(file)}catch(e){bmp=await new Promise(function(resolve,reject){var im=new Image();im.onload=function(){resolve(im)};im.onerror=reject;im.src=URL.createObjectURL(file)})}
 var scale=Math.min(1,1280/Math.max(bmp.width,bmp.height)),cw=Math.max(1,Math.round(bmp.width*scale)),ch=Math.max(1,Math.round(bmp.height*scale));
 var canvas=document.createElement("canvas"),blob=null;
 for(var round=0;round<3;round++){
  canvas.width=cw;canvas.height=ch;canvas.getContext("2d").drawImage(bmp,0,0,cw,ch);
  var quality=.82;blob=null;
  for(var i=0;i<5;i++){blob=await new Promise(function(r){canvas.toBlob(r,"image/webp",quality)});
   if(!blob||blob.type!=="image/webp")blob=await new Promise(function(r){canvas.toBlob(r,"image/jpeg",quality)});
   if(blob&&blob.size<=650*1024)break;quality-=.14}
  if(blob&&blob.size<=650*1024)break;
  cw=Math.max(320,Math.round(cw*.75));ch=Math.max(240,Math.round(ch*.75));
 }
 if(!blob)throw new Error("Không nén được ảnh này");
 if(blob.size>1500*1024)throw new Error("Ảnh sau nén vẫn quá lớn, chọn ảnh nhỏ hơn nhé");
 return{mime:blob.type,data:await blobToBase64(blob),width:cw,height:ch};}
async function addImageFiles(files){
 if(!peer){alert("Chọn người nhận trước nhé");return}
 var list=Array.prototype.slice.call(files||[]);
 for(var i=0;i<list.length;i++){var f=list[i];if(!f)continue;
  if(pendingImages.length+pendingFiles.length>=6){alert("Gửi tối đa 6 file mỗi lần nhé");break}
  try{
   if(f.type&&["image/jpeg","image/png","image/webp","image/gif"].indexOf(f.type)>=0){pendingImages.push(await prepareImage(f));}
   else{
    if(f.size>8*1024*1024)throw new Error("File "+f.name+" quá lớn (tối đa 8 MB)");
    if(!f.size)throw new Error("File "+f.name+" trống");
    pendingFiles.push({name:f.name,mime:f.type||"application/octet-stream",size:f.size,data:await blobToBase64(f)});
   }
   renderPreview();
  }catch(e){alert(e.message)}}
 if(list.length)$("text").focus();}
$("attachBtn").onclick=function(){$("imageInput").click()};
$("imageInput").addEventListener("change",function(){addImageFiles(this.files);this.value=""});
$("text").addEventListener("paste",function(e){var items=(e.clipboardData&&e.clipboardData.items)||[],files=[];
 Array.prototype.forEach.call(items,function(it){if(it.kind==="file")files.push(it.getAsFile())});
 if(files.length){e.preventDefault();addImageFiles(files)}});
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
 lastSubmitText=signature;lastSubmitAt=now;$("text").value="";clearDraft();syncComposer();
 var images=pendingImages.slice(),files=pendingFiles.slice();pendingImages=[];pendingFiles=[];renderPreview();
 var sentCaption=false;
 images.forEach(function(img,idx){var div=appendBubble({sender_id:me.id,receiver_id:peer.id,text:!sentCaption?text:"📷 Ảnh",created_at:now+idx,client_id:newClientId(),image_data:img.data,image_mime:img.mime,image_width:img.width,image_height:img.height});sentCaption=true;div.dataset.state="sending";statusText(div);queueSend(div)});
 files.forEach(function(f,idx){var div=appendBubble({sender_id:me.id,receiver_id:peer.id,text:!sentCaption?text:("📎 "+f.name),created_at:now+images.length+idx,client_id:newClientId(),file_data:f.data,file_name:f.name,file_mime:f.mime,file_size:f.size});sentCaption=true;div.dataset.state="sending";statusText(div);queueSend(div)});
 if(!images.length&&!files.length){var div=appendBubble({sender_id:me.id,receiver_id:peer.id,text:text,created_at:now,client_id:newClientId()});div.dataset.state="sending";statusText(div);queueSend(div)}
 if(isSupportPeer()){awaitingSupportReply=true;showTypingBubble("processing")}
 var box=$("msgs");box.scrollTop=box.scrollHeight;$("text").focus();
});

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
$("streamStop").onclick=stopStream;
$("pinnedClear").onclick=function(){try{localStorage.removeItem("lc_pinned_msg_"+peer.id)}catch(e){}showPinned()};
$("micBtn").onclick=function(){
 var SR=window.SpeechRecognition||window.webkitSpeechRecognition;
 if(!SR){toast("Trình duyệt này chưa hỗ trợ nhập giọng nói, thử Chrome nhé");return}
 var rec=new SR();rec.lang="vi-VN";rec.interimResults=false;
 $("micBtn").textContent="🔴";toast("Đang nghe… nói đi fy 🎤");
 rec.onresult=function(ev){var t=ev.results[0][0].transcript;$("text").value=($("text").value+" "+t).trim();syncComposer();saveDraft();$("text").focus()};
 rec.onend=function(){$("micBtn").textContent="🎤"};
 rec.onerror=function(){$("micBtn").textContent="🎤";toast("Chưa nghe rõ, thử lại nhé")};
 try{rec.start()}catch(e){$("micBtn").textContent="🎤"}};
(async function(){
 try{var data=await api("/api/me");enterApp(data.user)}catch(e){}
})();
</script></body></html>`;

async function laiberReply(env, text, name) {
  const t = text.toLowerCase();
  // Chỗ gắn API thật: đặt secret GEMINI_API_KEY cho Worker laiber-chat là bot dùng Gemini.
  if (env.GEMINI_API_KEY) {
    try {
      const r = await fetch("https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key=" + env.GEMINI_API_KEY, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ contents: [{ parts: [{ text: "Bạn là Laiber, trợ lý AI thân thiện nói tiếng Việt ngắn gọn. Người dùng tên " + name + " nhắn: " + text }] }] })
      });
      const d = await r.json();
      const out = d && d.candidates && d.candidates[0] && d.candidates[0].content.parts.map(p => p.text || "").join("");
      if (out) return out.slice(0, 12000);
    } catch (e) {}
  }
  if (/^(hi|hello|chào|chao|alo|ê|hey)/.test(t)) return "Chào " + name + "! Mình là Laiber, trợ lý AI 🤖 Bạn cần mình giúp gì?";
  if (t.includes("bạn là ai") || t.includes("ban la ai")) return "Mình là Laiber, trợ lý AI trả lời tự động trên Laiber Chat, không phải người thật nhé.";
  if (t.includes("mấy giờ") || t.includes("may gio")) return "Bây giờ là " + new Date().toLocaleTimeString("vi-VN", { timeZone: "Asia/Saigon", hour: "2-digit", minute: "2-digit" }) + " (giờ Việt Nam).";
  if (t.includes("cảm ơn") || t.includes("cam on")) return "Không có gì đâu " + name + " 😊";
  if (t.includes("tạm biệt") || t.includes("tam biet") || t.includes("bye")) return "Tạm biệt " + name + ", hẹn gặp lại nhé 👋";
  const m = t.match(/(-?\d+(?:\.\d+)?)\s*([+\-*/x])\s*(-?\d+(?:\.\d+)?)/);
  if (m) { const a = parseFloat(m[1]), b = parseFloat(m[3]); const v = m[2] === "+" ? a + b : m[2] === "-" ? a - b : m[2] === "/" ? (b ? a / b : NaN) : a * b; if (isFinite(v)) return a + " " + m[2] + " " + b + " = " + v; }
  return "Mình nghe rồi, " + name + ": \"" + text.slice(0, 120) + "\". Hiện mình đang ở chế độ trả lời cơ bản trên Laiber Chat; gắn API AI vào là mình trò chuyện thông minh hơn hẳn 🤖";
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;
    try {
      if (path === "/" || path === "/index.html") {
        const etag='"lc-'+HTML.length+'-20261228typing1"';
        if(request.headers.get("If-None-Match")===etag)return new Response(null,{status:304,headers:{"ETag":etag,"Cache-Control":"no-cache, must-revalidate"}});
        return new Response(HTML, { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-cache, must-revalidate", "ETag": etag } });
      }
      if (path === "/health") { let queue=null; try{await ensureQueue(env);const q=await env.DB.prepare("SELECT status,COUNT(*) AS c,MIN(created_at) AS oldest FROM support_jobs GROUP BY status").all();queue={};for(const r of q.results)queue[r.status]=r.c;queue.oldest_queued_wait_ms=queue.queued?Math.max(0,Date.now()-(q.results.find(r=>r.status==="queued")?.oldest||Date.now())):0;}catch(e){} return json({ ok: true, service: "laiber-chat", realtime: !!env.REALTIME, queue, capacity:{target_concurrent_customers:50,...QUEUE_LIMITS} }); }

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
        if(user){ const { hash } = await hashPassword(password, user.pass_salt); ok=timingSafeEqual(hash,user.pass_hash); }
        else await hashPassword(password, "AAAAAAAAAAAAAAAAAAAAAA==");
        if(!ok){ await attemptHit(env,loginKey,15*60000); await attemptHit(env,loginUserKey,15*60000); return json({error:"Sai tên đăng nhập hoặc mật khẩu"},401); }
        await env.DB.prepare("DELETE FROM login_attempts WHERE k IN (?,?)").bind(loginKey,loginUserKey).run();
        const token = await makeSession(env,user.id); await touch(env,user.id);
        return json({ok:true,token_type:"Bearer",access_token:token,expires_in:30*24*3600,user:{id:user.id,username:user.username,display_name:user.display_name}});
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
          const queryMsgs=()=>env.DB.prepare(`SELECT m.id,m.sender_id,m.receiver_id,m.text,m.created_at,m.read_at,m.client_id,
              u.username AS sender_username,u.display_name AS sender_display_name,
              CASE WHEN m.read_at IS NULL THEN 0 ELSE 1 END AS read,
              CASE WHEN EXISTS(SELECT 1 FROM messages r WHERE r.sender_id=? AND r.receiver_id=m.sender_id AND r.id>m.id) THEN 1 ELSE 0 END AS answered,
              CASE WHEN i.message_id IS NULL THEN 0 ELSE 1 END AS has_image,i.mime AS image_mime,i.width AS image_width,i.height AS image_height,
              CASE WHEN f.message_id IS NULL THEN 0 ELSE 1 END AS has_file,f.name AS file_name,f.mime AS file_mime,f.size AS file_size
              FROM messages m JOIN users u ON u.id=m.sender_id LEFT JOIN message_images i ON i.message_id=m.id LEFT JOIN message_files f ON f.message_id=m.id
              WHERE m.receiver_id=? AND m.id>?
                AND (?='' OR u.username=?)
                AND (?<>'unanswered' OR NOT EXISTS(SELECT 1 FROM messages r2 WHERE r2.sender_id=? AND r2.receiver_id=m.sender_id AND r2.id>m.id))
              ORDER BY m.id ASC LIMIT ?`).bind(staff.id,staff.id,after,fromUsername,fromUsername,mode,staff.id,limit).all();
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
            WHERE j.staff_id=? AND j.status IN ('queued','processing')
            ORDER BY j.priority DESC,j.created_at ASC,j.message_id ASC LIMIT ?`).bind(staff.id,limit).all();
          const now=Date.now();
          return json({ok:true,jobs:rows.results.map(j=>({...j,wait_ms:Math.max(0,now-j.created_at),image_url:j.has_image?"/api/image?id="+j.message_id:null,file_url:j.has_file?"/api/file?id="+j.message_id:null})),metrics:await queueMetrics(env,staff.id)});
        }
        if(path==="/api/staff/claim"&&request.method==="POST"){
          if(!(await staffRate(env,staff.id,300,"claim")))return json({error:"Claim quá nhanh, chờ một phút",retry_after_seconds:60},429);
          const b=await body(request);
          const workerId=/^[A-Za-z0-9_.:-]{1,80}$/.test(String(b.worker_id||""))?String(b.worker_id):"staff-"+staff.id;
          await ensureImageTable(env);await ensureFileTables(env);
          const jobs=await claimJobs(env,staff.id,workerId,b.limit,parseInt(b.message_id||"0",10)||0);
          for(const j of jobs)await notifyTyping(env,staff.id,j.customer_id,"processing");
          return json({ok:true,worker_id:workerId,jobs,claimed:jobs.length,lease_ms:QUEUE_LIMITS.leaseMs,
            note:"Khóa nguyên tử theo message_id; worker khác không claim trùng. Trả lời kèm reply_to_message_id + worker_id, hoặc gọi /complete."});
        }
        if((path==="/api/staff/complete"||path==="/api/staff/fail"||path==="/api/staff/heartbeat")&&request.method==="POST"){
          const b=await body(request);const messageId=parseInt(b.message_id||"0",10);
          const workerId=/^[A-Za-z0-9_.:-]{1,80}$/.test(String(b.worker_id||""))?String(b.worker_id):"staff-"+staff.id;
          if(!messageId)return json({error:"Thiếu message_id"},400);
          if(path.endsWith("/heartbeat")){
            await ensureQueue(env);const r=await env.DB.prepare(`UPDATE support_jobs SET lease_until=? WHERE message_id=? AND staff_id=? AND status='processing' AND claimed_by=?`)
              .bind(Date.now()+QUEUE_LIMITS.leaseMs,messageId,staff.id,workerId).run();
            if(r.meta?.changes){const j0=await env.DB.prepare("SELECT customer_id FROM support_jobs WHERE message_id=?").bind(messageId).first().catch(()=>null);if(j0)await notifyTyping(env,staff.id,j0.customer_id,"processing");}
            return r.meta?.changes?json({ok:true,message_id:messageId,lease_ms:QUEUE_LIMITS.leaseMs}):json({error:"Job không thuộc worker này hoặc đã hết khóa"},409);
          }
          const ok=await finishJob(env,staff.id,messageId,workerId,path.endsWith("/fail")?(b.error||"worker failed"):null);
          if(ok){const j0=await env.DB.prepare("SELECT customer_id,status FROM support_jobs WHERE message_id=?").bind(messageId).first().catch(()=>null);
           if(j0)await notifyTyping(env,staff.id,j0.customer_id,j0.status==="done"||j0.status==="failed"?"off":"processing");}
          return ok?json({ok:true,message_id:messageId,status:path.endsWith("/fail")?"requeued_or_failed":"done"}):json({error:"Job không thuộc worker này hoặc đã xong"},409);
        }
        if(path==="/api/staff/metrics"&&request.method==="GET"){
          return json({ok:true,metrics:await queueMetrics(env,staff.id)});
        }
        if(path==="/api/staff/typing"&&request.method==="POST"){
          const b=await body(request);
          let to=parseInt(b.to||b.receiver_id||"0",10);
          if(!to&&b.to_username){const p0=await env.DB.prepare("SELECT id FROM users WHERE username=?").bind(String(b.to_username).trim().toLowerCase()).first();to=p0?p0.id:0;}
          if(!to||to===staff.id)return json({error:"Người nhận không hợp lệ"},400);
          const state=["typing","processing","writing_code","creating_image","off"].includes(b.state)?b.state:"processing";
          await notifyUser(env,to,{type:"typing",from_id:staff.id,state,at:Date.now()});
          return json({ok:true,to,state});
        }
        if(path==="/api/staff/reply"&&request.method==="POST"){
          const b=await body(request);
          let to=parseInt(b.to||b.receiver_id||"0",10);
          if(!to&&b.to_username){const peer0=await env.DB.prepare("SELECT id FROM users WHERE username=?").bind(String(b.to_username).trim().toLowerCase()).first();to=peer0?peer0.id:0;}
          let text=String(b.text||"").trim().slice(0,TEXT_MAX);
          if(b.type==="code"||b.type==="canvas"){
            const code=String(b.code||b.text||"").slice(0,TEXT_MAX-500);
            if(!code.trim())return json({error:"Thiếu code"},400);
            const lang=String(b.language||(b.type==="canvas"?"canvas":"text")).toLowerCase().replace(/[^a-z0-9_+-]/g,"").slice(0,24)||"text";
            const fname=cleanFileName(b.filename||"");
            const head=fname&&fname!=="file"?"**"+fname+"**\n":"";
            text=(head+"```"+(b.type==="canvas"?"canvas":lang)+"\n"+code.replace(/```/g,"``\\u200b`")+"\n```").slice(0,TEXT_MAX);
          }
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
          let attachment=null;try{attachment=await parseAttachment(b.attachment||b._file);}catch(e){return json({error:e.message},e.status||400);}
          if(attachment&&!text)text="📎 "+attachment.name;
          if(!text)return json({error:"Tin nhắn trống"},400);
          const peer=await env.DB.prepare("SELECT id,username FROM users WHERE id=?").bind(to).first();
          if(!peer)return json({error:"Không tìm thấy người dùng"},404);
          const replyJobId=parseInt(b.reply_to_message_id||b.job_message_id||"0",10)||0;
          const replyWorkerId=/^[A-Za-z0-9_.:-]{1,80}$/.test(String(b.worker_id||""))?String(b.worker_id):"staff-"+staff.id;
          if(replyJobId){
            await ensureQueue(env);
            const job=await env.DB.prepare("SELECT * FROM support_jobs WHERE message_id=? AND staff_id=?").bind(replyJobId,staff.id).first();
            if(!job)return json({error:"Không tìm thấy job"},404);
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
          if(clientId){const dup=await env.DB.prepare("SELECT id,created_at FROM messages WHERE sender_id=? AND client_id=?").bind(staff.id,clientId).first();if(dup)return json({ok:true,id:dup.id,created_at:dup.created_at,dedup:true});}
          const recent=await env.DB.prepare("SELECT COUNT(*) AS c FROM messages WHERE sender_id=? AND created_at>?").bind(staff.id,Date.now()-60000).first();
          if(recent.c>=60)return json({error:"Gửi quá nhanh, chờ một chút"},429);
          const nowMs=Date.now(); let res;
          try{res=await env.DB.prepare("INSERT INTO messages(sender_id,receiver_id,text,created_at,client_id) VALUES(?,?,?,?,?)").bind(staff.id,to,text,nowMs,clientId).run();}
          catch(e){if(clientId){const dup=await env.DB.prepare("SELECT id,created_at FROM messages WHERE sender_id=? AND client_id=?").bind(staff.id,clientId).first();if(dup)return json({ok:true,id:dup.id,created_at:dup.created_at,dedup:true});}throw e;}
          if(imageBytes){await ensureImageTable(env);await env.DB.prepare("INSERT OR IGNORE INTO message_images(message_id,mime,data,width,height,size,created_at) VALUES(?,?,?,?,?,?,?)").bind(res.meta.last_row_id,imageMime,imageBytes,imageWidth,imageHeight,imageBytes.length,nowMs).run();}
          if(attachment)await storeFile(env,res.meta.last_row_id,attachment,nowMs);
          if(b.mark_read!==false)await env.DB.prepare("UPDATE messages SET read_at=? WHERE sender_id=? AND receiver_id=? AND read_at IS NULL").bind(Date.now(),to,staff.id).run();
          await notifyMessage(env,{id:res.meta.last_row_id,sender_id:staff.id,receiver_id:to,text,created_at:nowMs,client_id:clientId,has_image:imageBytes?1:0,has_file:attachment?1:0,file_name:attachment?attachment.name:null,file_mime:attachment?attachment.mime:null,file_size:attachment?attachment.bytes.length:null});
          let jobDone=false;
          try{
            await ensureQueue(env);
            if(replyJobId)jobDone=await finishJob(env,staff.id,replyJobId,replyWorkerId);
            else{
              // Backward compatibility: a plain staff reply completes that customer's oldest open job.
              const open=await env.DB.prepare(`SELECT message_id,claimed_by FROM support_jobs WHERE staff_id=? AND customer_id=?
                AND status IN ('queued','processing') ORDER BY priority DESC,created_at ASC LIMIT 1`).bind(staff.id,to).first();
              if(open)jobDone=await finishJob(env,staff.id,open.message_id,open.claimed_by||replyWorkerId);
            }
          }catch(e){}
          const leftJobs=await env.DB.prepare("SELECT COUNT(*) AS c FROM support_jobs WHERE staff_id=? AND customer_id=? AND status IN ('queued','processing')").bind(staff.id,to).first().catch(()=>null);
          await notifyTyping(env,staff.id,to,leftJobs&&leftJobs.c>0?"processing":"off");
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
      const me = isMedia ? await staffUser(request, env) : await currentUser(request, env);
      if (!me) return json({ error: "Chưa đăng nhập" }, 401);
      if (isMedia && bearerToken(request) && !(await staffRate(env, me.id, 600)))
        return json({ error: "Quá nhiều yêu cầu, chờ một phút" }, 429);
      await touch(env, me.id);

      if (path === "/api/me") return json({ user: me });

      if (path === "/api/logout" && request.method === "POST") {
        const token = cookieToken(request);
        if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha256(token)).run();
        return json({ ok: true }, 200, { "Set-Cookie": "lc_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0" });
      }

      if (path === "/api/users") {
        const now = Date.now();
        const rows = await env.DB.prepare(`
          SELECT u.id,u.username,u.display_name,u.last_seen,
            (SELECT text FROM messages m WHERE (m.sender_id=u.id AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=u.id) ORDER BY m.id DESC LIMIT 1) AS last_text,
            (SELECT MAX(id) FROM messages m WHERE (m.sender_id=u.id AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=u.id)) AS last_msg_id,
            (SELECT MAX(created_at) FROM messages m WHERE (m.sender_id=u.id AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=u.id)) AS last_at,
            (SELECT COUNT(*) FROM messages m WHERE m.sender_id=u.id AND m.receiver_id=? AND m.read_at IS NULL) AS unread
          FROM users u WHERE u.id<>?
          ORDER BY COALESCE(last_msg_id,0) DESC, u.display_name ASC LIMIT 200
        `).bind(me.id, me.id, me.id, me.id, me.id, me.id, me.id, me.id).all();
        return json({ users: rows.results.map(u => ({ ...u, online: now - u.last_seen < 45000 })) });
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
        return new Response(out,{headers:{"Content-Type":meta.mime,"Content-Length":String(meta.size),"Cache-Control":"private, max-age=2592000, immutable","X-Content-Type-Options":"nosniff","Content-Security-Policy":"sandbox","Content-Disposition":disp+'; filename="'+meta.name.replace(/[^\x20-\x7e]/g,"_").replace(/"/g,"")+'"; filename*=UTF-8\'\''+encodeURIComponent(meta.name)}});
      }
      if (path === "/api/typing" && request.method === "POST") {
        const b=await body(request);const to=parseInt(b.to,10);
        if(!to||to===me.id)return json({error:"Người nhận không hợp lệ"},400);
        const state=["typing","processing","writing_code","creating_image","off"].includes(b.state)?b.state:"typing";
        await notifyUser(env,to,{type:"typing",from_id:me.id,state,at:Date.now()});
        return json({ok:true});
      }
      if (path === "/api/messages" && request.method === "GET") {
        const withId = parseInt(url.searchParams.get("with") || "0", 10);
        const after = Math.max(0,parseInt(url.searchParams.get("after") || "0", 10)||0);
        const before = Math.max(0,parseInt(url.searchParams.get("before") || "0", 10)||0);
        const limit = Math.min(100,Math.max(1,parseInt(url.searchParams.get("limit") || "70", 10)||70));
        if (!withId) return json({ error: "Thiếu người nhận" }, 400);
        await ensureImageTable(env);await ensureFileTables(env);await ensureIndexes(env);await ensureMsgCols(env);
        const cols=`m.id,m.sender_id,m.receiver_id,CASE WHEN m.deleted_at IS NOT NULL THEN 'Tin đã thu hồi' ELSE m.text END AS text,m.edited_at,m.deleted_at,m.created_at,m.read_at,m.client_id,
            CASE WHEN i.message_id IS NULL THEN 0 ELSE 1 END AS has_image,i.mime AS image_mime,i.width AS image_width,i.height AS image_height,
            CASE WHEN f.message_id IS NULL THEN 0 ELSE 1 END AS has_file,f.name AS file_name,f.mime AS file_mime,f.size AS file_size`;
        let rows,hasMore=false;
        if(before){
          rows=await env.DB.prepare(`SELECT ${cols} FROM messages m LEFT JOIN message_images i ON i.message_id=m.id LEFT JOIN message_files f ON f.message_id=m.id
            WHERE ((m.sender_id=? AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=?)) AND m.id<?
            ORDER BY m.id DESC LIMIT ?`).bind(me.id,withId,withId,me.id,before,limit+1).all();
          hasMore=rows.results.length>limit;rows.results=rows.results.slice(0,limit).reverse();
        }else if(!after){
          // Mở chat: lấy 70 tin MỚI NHẤT trước (như Telegram), kéo lên mới tải cũ.
          rows=await env.DB.prepare(`SELECT ${cols} FROM messages m LEFT JOIN message_images i ON i.message_id=m.id LEFT JOIN message_files f ON f.message_id=m.id
            WHERE ((m.sender_id=? AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=?))
            ORDER BY m.id DESC LIMIT ?`).bind(me.id,withId,withId,me.id,limit+1).all();
          hasMore=rows.results.length>limit;rows.results=rows.results.slice(0,limit).reverse();
        }else{
          rows=await env.DB.prepare(`SELECT ${cols} FROM messages m LEFT JOIN message_images i ON i.message_id=m.id LEFT JOIN message_files f ON f.message_id=m.id
            WHERE ((m.sender_id=? AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=?)) AND m.id>?
            ORDER BY m.id ASC LIMIT ?`).bind(me.id,withId,withId,me.id,after,limit).all();
        }
        const hadUnread=rows.results.some(m=>m.sender_id===withId&&!m.read_at);
        await env.DB.prepare("UPDATE messages SET read_at=? WHERE sender_id=? AND receiver_id=? AND read_at IS NULL")
          .bind(Date.now(), withId, me.id).run();
        if(hadUnread)await notifyUser(env,withId,{type:"read",with_id:me.id});
        const seen = await env.DB.prepare("SELECT MAX(id) AS up_to FROM messages WHERE sender_id=? AND receiver_id=? AND read_at IS NOT NULL")
          .bind(me.id, withId).first();
        return json({ messages: rows.results, read_up_to: seen && seen.up_to ? seen.up_to : 0, has_more:hasMore, next_before:rows.results.length?rows.results[0].id:0 });
      }

      if (path === "/api/messages" && (request.method === "PATCH" || request.method === "DELETE")) {
        await ensureMsgCols(env);
        const b=await body(request);const mid=parseInt(b.id||url.searchParams.get("id")||"0",10);
        if(!mid)return json({error:"Thiếu id tin"},400);
        const row=await env.DB.prepare("SELECT id,sender_id,receiver_id,text,deleted_at FROM messages WHERE id=?").bind(mid).first();
        if(!row)return json({error:"Không tìm thấy tin"},404);
        if(row.sender_id!==me.id)return json({error:"Chỉ sửa/thu hồi được tin của mình"},403);
        if(request.method==="DELETE"){
          await env.DB.prepare("UPDATE messages SET deleted_at=?,text='Tin đã thu hồi' WHERE id=?").bind(Date.now(),mid).run();
          await notifyUser(env,row.receiver_id,{type:"message_update",id:mid,deleted:true,text:"Tin đã thu hồi"});
          return json({ok:true,id:mid,deleted:true});
        }
        const text=String(b.text||"").trim().slice(0,TEXT_MAX);
        if(!text)return json({error:"Tin nhắn trống"},400);
        if(row.deleted_at)return json({error:"Tin đã thu hồi, không sửa được"},400);
        await env.DB.prepare("UPDATE messages SET text=?,edited_at=? WHERE id=?").bind(text,Date.now(),mid).run();
        await notifyUser(env,row.receiver_id,{type:"message_update",id:mid,edited:true,text});
        return json({ok:true,id:mid,edited:true,text});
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
        let attachment=null;try{attachment=await parseAttachment(b.attachment||b._file);}catch(e){return json({error:e.message},e.status||400);}
        if(attachment&&!text)text="📎 "+attachment.name;
        if (!text) return json({ error: "Tin nhắn trống" }, 400);
        const peer = await env.DB.prepare("SELECT id,username FROM users WHERE id=?").bind(to).first();
        if (!peer) return json({ error: "Không tìm thấy người dùng" }, 404);
        const supportPeer=isSupportUsername(env,peer.username);
        if(supportPeer){
          const adm=await queueAdmission(env,me.id);
          if(!adm.ok)return json({error:adm.error,retry_after_seconds:adm.retry_after_seconds},429,{"Retry-After":String(adm.retry_after_seconds)});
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
        await notifyMessage(env,{id:res.meta.last_row_id,sender_id:me.id,receiver_id:to,text,created_at:nowMs,client_id:clientId,has_image:imageBytes?1:0,has_file:attachment?1:0,file_name:attachment?attachment.name:null,file_mime:attachment?attachment.mime:null,file_size:attachment?attachment.bytes.length:null});
        let queueInfo=null;
        if(supportPeer&&!isSupportUsername(env,me.username)){
          queueInfo=await enqueueJob(env,res.meta.last_row_id,me.id,to,text,!!imageBytes,!!attachment,nowMs);
          // Bật ba chấm bay bay ngay, không chờ staff tự gọi /api/staff/typing.
          await notifyTyping(env,to,me.id,"processing");
        }
        if(isSupportUsername(env,me.username)&&!supportPeer){
          // Staff rep bằng web thường cũng tắt ba chấm phía khách.
          await notifyTyping(env,me.id,to,"off");
        }
        if (peer.username === "laiber" && me.username !== "laiber") {
          await env.DB.prepare("UPDATE users SET last_seen=? WHERE id=?").bind(Date.now(), to).run();
          if(queueInfo&&queueInfo.lane==="heavy"){
            // Heavy work: acknowledge immediately with queue status, process in background.
            const statusText="⏳ Mình nhận rồi, việc này cần xử lý kỹ hơn nên mình đưa vào hàng đợi nền (vị trí "+queueInfo.queue_position+"). Xong mình nhắn ngay tại đây nhé.";
            const st=await env.DB.prepare("INSERT INTO messages(sender_id,receiver_id,text,created_at,client_id) VALUES(?,?,?,?,?)")
              .bind(to,me.id,statusText,Date.now()+1,"job_status_"+res.meta.last_row_id).run();
            await notifyMessage(env,{id:st.meta.last_row_id,sender_id:to,receiver_id:me.id,text:statusText,created_at:Date.now()+1,has_image:0});
            await notifyTyping(env,to,me.id,"processing");
            const drain=drainBotQueue(env,to).catch(()=>{});
            if(ctx&&ctx.waitUntil)ctx.waitUntil(drain);else await drain;
          }else{
            // Fast lane: basic questions answer inline; claim lock still prevents duplicates.
            const claimed=await claimJobs(env,to,"laiber-bot",1,res.meta.last_row_id);
            if(claimed.length){
              const reply = attachment ? "Mình nhận được file "+attachment.name+" 📎 Hiện mình chưa đọc nội dung file trong chế độ cơ bản, bạn mô tả thêm giúp mình nhé." : imageBytes && text === "📷 Ảnh" ? "Mình nhận được ảnh rồi 📷 Hiện mình chưa xem nội dung ảnh trong chế độ cơ bản, bạn mô tả thêm giúp mình nhé." : await laiberReply(env, text, me.display_name);
              const botRes=await env.DB.prepare("INSERT INTO messages(sender_id,receiver_id,text,created_at,client_id) VALUES(?,?,?,?,?)")
                .bind(to, me.id, reply, Date.now() + 1,"job_"+res.meta.last_row_id).run();
              await notifyMessage(env,{id:botRes.meta.last_row_id,sender_id:to,receiver_id:me.id,text:reply,created_at:Date.now()+1,has_image:0});
              await finishJob(env,to,res.meta.last_row_id,"laiber-bot");
              const leftBot=await env.DB.prepare("SELECT COUNT(*) AS c FROM support_jobs WHERE staff_id=? AND customer_id=? AND status IN ('queued','processing')").bind(to,me.id).first().catch(()=>null);
              await notifyTyping(env,to,me.id,leftBot&&leftBot.c>0?"processing":"off");
            }
          }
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
