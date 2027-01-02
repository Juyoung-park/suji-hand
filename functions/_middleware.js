// 회원 로그인, 관리자 승인, 자료 저장을 맡는 서버 코드. 모든 요청이 여기를 먼저 거친다.
// 비밀 값은 이 저장소에 두지 않는다. Cloudflare 설정의 DB(D1)와 SETUP_CODE를 쓴다.
const COOKIE='__Host-suji',DAYS=90,MIN=60e3,HOUR=3600e3;
const TABS={
 '증상별':{cols:['번호','분류','증상','부위 버튼','치료 혈자리','함께 쓰는 혈자리','기본방','위치 메모','암기법','확인 메모'],need:['증상','치료 혈자리'],rows:1},
 '14기맥':{cols:['혈자리 번호','이름','몸의 위치','찾는 법','적응증','고대의 혈'],need:['이름'],lock:['혈자리 번호']},
 '체침':{cols:['번호','분류','구분','증상','혈자리'],need:['증상','혈자리'],rows:1},
 '체침변환':{cols:['WHO 코드','혈자리','한자','기맥','수지침 번호','변환표 번호','14기맥 표 번호'],need:['혈자리'],lock:['WHO 코드']}};
const SCHEMA=[
 "CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,email TEXT NOT NULL UNIQUE,name TEXT NOT NULL,salt TEXT NOT NULL,hash TEXT NOT NULL,role TEXT NOT NULL DEFAULT 'member',status TEXT NOT NULL DEFAULT 'pending',must INTEGER NOT NULL DEFAULT 0,created INTEGER NOT NULL,seen INTEGER)",
 'CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,uid INTEGER NOT NULL,exp INTEGER NOT NULL)',
 'CREATE TABLE IF NOT EXISTS tries(k TEXT PRIMARY KEY,n INTEGER NOT NULL,until INTEGER NOT NULL)',
 "CREATE TABLE IF NOT EXISTS posts(id INTEGER PRIMARY KEY AUTOINCREMENT,kind TEXT NOT NULL,title TEXT NOT NULL,at TEXT NOT NULL DEFAULT '',place TEXT NOT NULL DEFAULT '',body TEXT NOT NULL DEFAULT '',link TEXT NOT NULL DEFAULT '',pub INTEGER NOT NULL DEFAULT 0,pin INTEGER NOT NULL DEFAULT 0,writer TEXT NOT NULL,created INTEGER NOT NULL,updated INTEGER NOT NULL)",
 'CREATE TABLE IF NOT EXISTS photos(id TEXT PRIMARY KEY,post INTEGER,pos INTEGER NOT NULL DEFAULT 0,w INTEGER NOT NULL,h INTEGER NOT NULL,made INTEGER NOT NULL,v TEXT NOT NULL)',
 'CREATE INDEX IF NOT EXISTS photos_post ON photos(post,pos)',
 'CREATE TABLE IF NOT EXISTS conf(k TEXT PRIMARY KEY,v TEXT NOT NULL)',
 // 공지 항목은 conf에 둔다. 처음 한 번만 옛 항목 "봉사"를 "치료 봉사"로 옮긴다.
 "UPDATE posts SET kind='치료 봉사' WHERE kind='봉사' AND NOT EXISTS(SELECT 1 FROM conf WHERE k='kinds')",
 `INSERT OR IGNORE INTO conf(k,v) VALUES('kinds','["치료 봉사","교육","공지","홍보","피정","기타"]')`,
 'CREATE TABLE IF NOT EXISTS cache(id INTEGER PRIMARY KEY CHECK(id=1),made INTEGER NOT NULL,got INTEGER NOT NULL,v TEXT NOT NULL)'];

class Stop extends Error{constructor(status,msg){super(msg);this.status=status}}
const enc=new TextEncoder(),hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
const rand=n=>hex(crypto.getRandomValues(new Uint8Array(n)));
const sha=async s=>hex(await crypto.subtle.digest('SHA-256',enc.encode(s)));
// 비밀번호는 브라우저에서 PBKDF2(60만 번)로 바꿔 보낸다. 서버는 그 값을 다시 사람마다 다른 salt로 바꿔 저장한다.
async function seal(salt,key){const k=await crypto.subtle.importKey('raw',enc.encode(salt),{name:'HMAC',hash:'SHA-256'},false,['sign']);return hex(await crypto.subtle.sign('HMAC',k,enc.encode(key)))}
async function same(a,b){[a,b]=await Promise.all([sha(a),sha(b)]);let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0}
const GUARD={'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'same-origin'};
const send=(o,status=200,h={})=>new Response(typeof o==='string'?o:JSON.stringify(o),{status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store',...GUARD,...h}});
const cookie=(v,age)=>({'Set-Cookie':`${COOKIE}=${v}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${age}`});

let made;
const init=db=>made||(made=db.batch(SCHEMA.map(s=>db.prepare(s))).catch(e=>{made=null;throw e}));

async function who(req,db){
 const t=(req.headers.get('Cookie')||'').split(/;\s*/).find(c=>c.startsWith(COOKIE+'='))?.slice(COOKIE.length+1)||'',sid=/^[0-9a-f]{64}$/.test(t)?await sha(t):'';
 const r=await db.prepare("SELECT (SELECT v FROM conf WHERE k='lock') AS lock,u.id,u.name,u.email,u.role,u.must FROM (SELECT 1) LEFT JOIN (SELECT users.* FROM sessions JOIN users ON users.id=sessions.uid WHERE sessions.id=?1 AND sessions.exp>?2 AND users.status='ok') u").bind(sid,Date.now()).first();
 return {locked:r?.lock==='1',me:r?.id?{id:r.id,name:r.name,email:r.email,role:r.role,must:!!r.must}:null,sid};
}
async function open(db,uid){
 const t=rand(32),now=Date.now();
 await db.batch([db.prepare('INSERT INTO sessions(id,uid,exp) VALUES(?,?,?)').bind(await sha(t),uid,now+DAYS*24*HOUR),db.prepare('UPDATE users SET seen=? WHERE id=?').bind(now,uid),db.prepare('DELETE FROM sessions WHERE exp<?').bind(now),db.prepare('DELETE FROM tries WHERE until<?').bind(now)]);
 return cookie(t,DAYS*86400);
}
// 시도 횟수를 먼저 올린 뒤 비교한다. 한꺼번에 여러 번 보내도 넘어갈 수 없다.
async function limit(db,list){
 const now=Date.now();
 const r=await db.batch(list.map(([k,,ms])=>db.prepare('INSERT INTO tries(k,n,until) VALUES(?1,1,?2) ON CONFLICT(k) DO UPDATE SET n=CASE WHEN until<?3 THEN 1 ELSE n+1 END,until=CASE WHEN until<?3 THEN ?2 ELSE until END RETURNING n,until').bind(k,now+ms,now)));
 r.forEach((x,i)=>{const {n,until}=x.results[0];if(n>list[i][1])throw new Stop(429,`시도가 너무 많습니다. ${Math.max(1,Math.ceil((until-now)/MIN))}분 뒤에 다시 해 주세요.`)});
}
async function body(req,url){
 if(req.headers.get('Origin')!==url.origin||!(req.headers.get('Content-Type')||'').startsWith('application/json'))throw new Stop(403,'이 사이트에서 보낸 요청이 아닙니다.');
 const t=await req.text();if(t.length>60000)throw new Stop(413,'내용이 너무 깁니다.');
 try{const o=JSON.parse(t);if(o&&typeof o==='object'&&!Array.isArray(o))return o}catch{}
 throw new Stop(400,'요청을 읽지 못했습니다.');
}
const email=v=>{v=String(v??'').trim().toLowerCase();if(v.length>120||!/^[^\s@<>"']+@[^\s@<>"']+\.[^\s@<>"']+$/.test(v))throw new Stop(400,'이메일 주소를 확인해 주세요.');return v};
const name=v=>{v=String(v??'').replace(/\s+/g,' ').trim();if(!v||v.length>30||!/^[\p{L}\p{N}]/u.test(v))throw new Stop(400,'이름을 확인해 주세요.');return v};
const key=v=>{if(!/^[0-9a-f]{64}$/.test(v||''))throw new Stop(400,'비밀번호를 읽지 못했습니다. 화면을 새로 고쳐 주세요.');return v};
const conf=async(db,k)=>(await db.prepare('SELECT v FROM conf WHERE k=?').bind(k).first())?.v;
const put=(db,k,v)=>v==null?db.prepare('DELETE FROM conf WHERE k=?').bind(k):db.prepare('INSERT INTO conf(k,v) VALUES(?1,?2) ON CONFLICT(k) DO UPDATE SET v=?2').bind(k,v);
const POSTS='SELECT id,kind,title,at,place,body,link,pub,pin,created,updated FROM posts',ORDER=' ORDER BY pin DESC,created DESC,id DESC';
const kinds=async db=>JSON.parse(await conf(db,'kinds')||'["기타"]');
const noAdmin="NOT EXISTS(SELECT 1 FROM users WHERE role='admin' AND status='ok')";

// JPEG에서 그림에 필요 없는 정보(촬영 위치, 기기, 시간, 메모)를 모두 뺀다. 색 정보(APP2, APP14)만 남긴다.
function bare(b){
 const bad=()=>new Stop(400,'사진을 읽지 못했습니다. 다른 사진으로 해 주세요.');
 if(b.length<100||b[0]!==255||b[1]!==216)throw bad();
 const keep=[b.subarray(0,2)];let i=2,w=0,h=0;
 for(;;){
  if(i+4>b.length||b[i]!==255)throw bad();
  const m=b[i+1];if(m===255){i++;continue}
  const n=(b[i+2]<<8)+b[i+3],end=i+2+n;if(n<2||end>b.length)throw bad();
  if(m>=0xC0&&m<=0xCF&&![0xC4,0xC8,0xCC].includes(m)){h=(b[i+5]<<8)+b[i+6];w=(b[i+7]<<8)+b[i+8]}
  if(m===0xDA){keep.push(b.subarray(i));break}
  if(!(m>=0xE0&&m<=0xEF||m===0xFE)||m===0xE2&&String.fromCharCode(...b.subarray(i+4,i+15))==='ICC_PROFILE'||m===0xEE)keep.push(b.subarray(i,end));
  i=end}
 // 그림이 끝난 뒤에 덧붙은 것(움직이는 사진 등)도 뺀다.
 let last=keep.pop(),e=-1;for(let k=2;k+1<last.length;k++)if(last[k]===255&&last[k+1]===217){e=k+2;break}
 if(e<0||!w||!h)throw bad();keep.push(last.subarray(0,e));
 const out=new Uint8Array(keep.reduce((a,x)=>a+x.length,0));let p=0;for(const x of keep){out.set(x,p);p+=x.length}
 return {out,w,h};
}
const to64=b=>{if(b.toBase64)return b.toBase64();let s='';for(let i=0;i<b.length;i+=32768)s+=String.fromCharCode.apply(null,b.subarray(i,i+32768));return btoa(s)};
const from64=t=>{if(Uint8Array.fromBase64)return Uint8Array.fromBase64(t);const s=atob(t),b=new Uint8Array(s.length);for(let i=0;i<s.length;i++)b[i]=s.charCodeAt(i);return b};

// 구글 시트 쪽 스크립트를 부른다.
async function script(link,msg,ms=25000){
 let r,t;
 try{r=await fetch(link.url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({...msg,key:link.key}),signal:AbortSignal.timeout(ms)});t=await r.text()}
 catch{throw new Stop(502,'구글 시트가 답하지 않습니다. 저장됐는지 새로 고쳐 확인해 주세요.')}
 let o;try{o=JSON.parse(t)}catch{throw new Stop(502,'구글 시트 연결 주소가 맞지 않거나 접근이 막혀 있습니다. 배포할 때 액세스 권한을 "모든 사용자"로 했는지 확인해 주세요.')}
 if(!o.ok)throw new Stop(o.code==='conflict'?409:o.code==='key'?502:400,o.error||'구글 시트에 저장하지 못했습니다.');
 return o;
}
async function keep(db,o){
 for(const [t,d] of Object.entries(TABS)){const head=o.tabs?.[t]?.[0]||[],miss=d.cols.filter(c=>!head.includes(c));if(miss.length)throw new Stop(400,`구글 시트의 "${t}" 탭이 없거나 제목 칸이 바뀌었습니다 (없는 칸: ${miss.join(', ')}).`);if(o.tabs[t].length<2)throw new Stop(400,`구글 시트의 "${t}" 탭이 비어 있습니다.`)}
 const v=JSON.stringify(o.tabs);if(enc.encode(v).length>19e5)throw new Stop(400,'구글 시트의 자료가 너무 큽니다.');
 await db.prepare('INSERT INTO cache(id,made,got,v) VALUES(1,?1,?2,?3) ON CONFLICT(id) DO UPDATE SET made=?1,got=?2,v=?3 WHERE made<=?1').bind(o.made,Date.now(),v).run();
 return v;
}
const link=async db=>{const v=await conf(db,'sheet');return v?JSON.parse(v):null};
async function tabs(db,ctx,fresh){
 const l=await link(db);if(!l)return 'null';
 const c=await db.prepare('SELECT got,v FROM cache WHERE id=1').first(),age=c?Date.now()-c.got:Infinity;
 const load=ms=>script(l,{op:'read'},ms).then(o=>keep(db,o));
 if(fresh)return load();
 if(age<MIN)return c.v;
 if(age<10*MIN){ctx.waitUntil(load().catch(()=>{}));return c.v}
 try{return await load(c?7000:25000)}catch(e){if(c)return c.v;return 'null'}
}

async function api(path,req,url,env,ctx,st){
 const db=env.DB,{me,locked}=st,ip=await sha('ip:'+(req.headers.get('CF-Connecting-IP')||'')),post=req.method==='POST';
 if(!post&&req.method!=='GET')throw new Stop(405,'지원하지 않는 요청입니다.');
 if(path==='state'&&!post){const r=await db.prepare(`SELECT ${noAdmin} AS s,(SELECT COUNT(*) FROM posts WHERE pub=1) AS p`).first();return send({ready:true,posts:r.p,setup:!!r.s,code:String(env.SETUP_CODE||'').length>=12,locked,me:me&&{name:me.name,email:me.email,role:me.role,must:me.must}})}
 if(path==='posts'&&!post){
  // 회원만 보는 글은 로그인하지 않은 사람에게 있다는 것도 알리지 않는다.
  const ok=me&&!me.must,[r,f]=await db.batch([db.prepare(POSTS+(ok?'':' WHERE pub=1')+ORDER),db.prepare('SELECT id,post,w,h FROM photos WHERE post IN (SELECT id FROM posts WHERE pub=1 OR ?) ORDER BY post,pos').bind(ok?1:0)]);
  for(const p of r.results)p.photos=f.results.filter(x=>x.post===p.id).map(({id,w,h})=>({id,w,h}));
  const K=await kinds(db);
  return send({ready:true,me:ok?{name:me.name,role:me.role}:null,kinds:ok?K:K.filter(k=>r.results.some(p=>p.kind===k)),posts:r.results});
 }
 if(path.startsWith('photo/')&&!post){
  // 사진 주소를 직접 열어도 글을 볼 수 있는 사람에게만 준다.
  const ok=me&&!me.must,id=path.slice(6);
  const r=/^[0-9a-f]{32}$/.test(id)&&await db.prepare('SELECT v FROM photos f WHERE id=?1 AND (EXISTS(SELECT 1 FROM posts WHERE id=f.post AND (pub=1 OR ?2)) OR (post IS NULL AND ?3))').bind(id,ok?1:0,ok&&me.role==='admin'?1:0).first();
  if(!r)throw new Stop(404,'없는 사진이거나 회원만 볼 수 있는 사진입니다.');
  return new Response(from64(r.v),{headers:{'Content-Type':'image/jpeg','Cache-Control':'no-store','Content-Security-Policy':"default-src 'none'",...GUARD}});
 }
 if(path==='data'&&!post){
  if(locked&&(!me||me.must))throw new Stop(401,'로그인이 필요합니다.');
  const admin=me?.role==='admin'&&!me.must,v=await tabs(db,ctx,admin&&url.searchParams.has('fresh'));
  const n=await db.prepare(`SELECT ${noAdmin} AS s,(SELECT COUNT(*) FROM users WHERE status='pending') AS w,(SELECT COUNT(*) FROM posts WHERE pub=1 OR ?1) AS p,(SELECT MAX(updated) FROM posts WHERE pub=1 OR ?1) AS l`).bind(me&&!me.must?1:0).first();
  return send(`{"posts":${n.p},"last":${n.l||0},"member":${!n.s},"locked":${locked},"me":${JSON.stringify(me&&{name:me.name,role:me.role,...(admin?{wait:n.w}:{})})},"tabs":${v}}`);
 }
 if(post&&path==='setup'){
  const b=await body(req,url),code=String(env.SETUP_CODE||'').trim();await limit(db,[['setup',20,HOUR],['setup:'+ip,10,HOUR]]);
  if(code.length<12)throw new Stop(503,'Cloudflare에 SETUP_CODE가 아직 없거나 12자보다 짧습니다.');
  if(!await same(code,String(b.code??'').trim()))throw new Stop(403,'설정 코드가 맞지 않습니다.');
  const salt=rand(16),r=await db.prepare(`INSERT INTO users(email,name,salt,hash,role,status,created) SELECT ?1,?2,?3,?4,'admin','ok',?5 WHERE ${noAdmin} ON CONFLICT(email) DO UPDATE SET name=?2,salt=?3,hash=?4,role='admin',status='ok',must=0 RETURNING id`).bind(email(b.email),name(b.name),salt,await seal(salt,key(b.key)),Date.now()).first();
  if(!r)throw new Stop(409,'관리자가 이미 있습니다.');
  await db.prepare('DELETE FROM sessions WHERE uid=?').bind(r.id).run();
  return send({ok:true},200,await open(db,r.id));
 }
 if(post&&path==='signup'){
  const b=await body(req,url);await limit(db,[['signup:'+ip,40,HOUR],['signup',200,24*HOUR]]);
  const s=await db.prepare(`SELECT ${noAdmin} AS s,(SELECT COUNT(*) FROM users WHERE status='pending') AS w`).first();
  if(s.s)throw new Stop(503,'아직 가입을 받지 않습니다.');if(s.w>=100)throw new Stop(503,'기다리는 신청이 많습니다. 관리자에게 알려 주세요.');
  const salt=rand(16);
  await db.prepare('INSERT OR IGNORE INTO users(email,name,salt,hash,created) VALUES(?,?,?,?,?)').bind(email(b.email),name(b.name),salt,await seal(salt,key(b.key)),Date.now()).run();
  return send({ok:true});
 }
 if(post&&path==='login'){
  const b=await body(req,url),e=email(b.email),k=key(b.key),id=await sha(e),mine=`login:${id}:${ip}`;
  await limit(db,[[mine,8,15*MIN],['login:'+ip,80,15*MIN],['mail:'+id,40,HOUR]]);
  const u=await db.prepare('SELECT * FROM users WHERE email=?').bind(e).first(),ok=await same(await seal(u?.salt||'0',k),u?.hash||'');
  if(!u||!ok)throw new Stop(401,'이메일이나 비밀번호가 맞지 않습니다.');
  await db.prepare('DELETE FROM tries WHERE k=?').bind(mine).run();
  if(u.status==='pending')throw new Stop(403,'관리자의 승인을 기다리고 있습니다. 승인되면 로그인할 수 있습니다.');
  if(u.status!=='ok')throw new Stop(403,'지금은 이용할 수 없는 계정입니다. 관리자에게 문의해 주세요.');
  return send({ok:true,must:!!u.must},200,await open(db,u.id));
 }
 if(post&&path==='logout'){await body(req,url);if(st.sid)await db.prepare('DELETE FROM sessions WHERE id=?').bind(st.sid).run();return send({ok:true},200,{...cookie('',0),'Clear-Site-Data':'"cache"'})}
 if(!me)throw new Stop(401,'로그인이 필요합니다.');
 if(post&&path==='password'){
  const b=await body(req,url);await limit(db,[['pw:'+me.id,10,15*MIN]]);
  const u=await db.prepare('SELECT salt,hash FROM users WHERE id=?').bind(me.id).first();
  if(!await same(await seal(u.salt,key(b.old)),u.hash))throw new Stop(403,'지금 비밀번호가 맞지 않습니다.');
  if(b.old===b.key)throw new Stop(400,'지금과 다른 비밀번호를 정해 주세요.');
  const salt=rand(16);
  await db.batch([db.prepare('UPDATE users SET salt=?,hash=?,must=0 WHERE id=?').bind(salt,await seal(salt,key(b.key)),me.id),db.prepare('DELETE FROM sessions WHERE uid=?').bind(me.id)]);
  return send({ok:true},200,await open(db,me.id));
 }
 // 여기부터는 관리자만
 if(me.role!=='admin'||me.must)throw new Stop(403,'관리자만 쓸 수 있습니다.');
 if(path==='admin/state'&&!post){
  const [u,l]=await Promise.all([db.prepare("SELECT id,email,name,role,status,must,created,seen FROM users ORDER BY status='pending' DESC,name").all(),link(db)]);
  return send({me:me.id,name:me.name,locked,users:u.results,sheet:l?{on:true,link:l.link||''}:{on:false}});
 }
 if(!post)throw new Stop(404,'없는 기능입니다.');
 if(path==='admin/photo'){
  if(req.headers.get('Origin')!==url.origin||req.headers.get('Content-Type')!=='image/jpeg')throw new Stop(403,'이 사이트에서 보낸 요청이 아닙니다.');
  if(Number(req.headers.get('Content-Length'))>1e6)throw new Stop(413,'사진이 너무 큽니다.');
  const raw=new Uint8Array(await req.arrayBuffer());if(raw.length>1e6)throw new Stop(413,'사진이 너무 큽니다.');
  const {out,w,h}=bare(raw),id=rand(16);
  const r=await db.prepare('INSERT INTO photos(id,w,h,made,v) SELECT ?1,?2,?3,?4,?5 WHERE (SELECT COUNT(*) FROM photos)<500 RETURNING id').bind(id,w,h,Date.now(),to64(out)).first();
  if(!r)throw new Stop(400,'사진을 500장까지 둘 수 있습니다. 오래된 공지의 사진을 지워 주세요.');
  return send({ok:true,id,w,h});
 }
 const b=await body(req,url);
 if(path==='admin/user'){
  const id=Number(b.id);if(id===me.id)throw new Stop(400,'자기 계정은 여기서 바꿀 수 없습니다.');
  const u=await db.prepare('SELECT id FROM users WHERE id=?').bind(id).first();if(!u)throw new Stop(404,'없는 회원입니다. 화면을 새로 고쳐 주세요.');
  const set=(s,...v)=>db.prepare(`UPDATE users SET ${s} WHERE id=?`).bind(...v,id),out=db.prepare('DELETE FROM sessions WHERE uid=?').bind(id);
  if(b.op==='approve')await set("status='ok'").run();
  else if(b.op==='off')await db.batch([set("status='off',role='member'"),out]);
  else if(b.op==='delete')await db.batch([out,db.prepare('DELETE FROM users WHERE id=?').bind(id)]);
  else if(b.op==='admin')await db.prepare("UPDATE users SET role='admin' WHERE id=? AND status='ok'").bind(id).run();
  else if(b.op==='member')await set("role='member'").run();
  else if(b.op==='reset'){const salt=rand(16);await db.batch([set('salt=?,hash=?,must=1',salt,await seal(salt,key(b.key))),out])}
  else throw new Stop(400,'없는 기능입니다.');
  return send({ok:true});
 }
 if(path==='admin/kinds'){
  const K=await kinds(db),i=K.indexOf(b.kind),to=String(b.to??'').replace(/\s+/g,' ').trim(),save=()=>put(db,'kinds',JSON.stringify(K));
  if(b.op!=='add'&&i<0)throw new Stop(404,'없는 항목입니다. 화면을 새로 고쳐 주세요.');
  if(b.op==='add'||b.op==='rename'){
   if(!to||to.length>15)throw new Stop(400,'항목 이름을 1자에서 15자 사이로 적어 주세요.');
   if(K.some((k,j)=>k===to&&!(b.op==='rename'&&j===i)))throw new Stop(400,`"${to}" 항목이 이미 있습니다.`);
   if(b.op==='add'){if(K.length>=15)throw new Stop(400,'항목은 15개까지 둘 수 있습니다.');K.push(to);await save().run()}
   else{K[i]=to;await db.batch([save(),db.prepare('UPDATE posts SET kind=? WHERE kind=?').bind(to,b.kind)])}
  }else if(b.op==='up'){if(i)[K[i-1],K[i]]=[K[i],K[i-1]];await save().run()}
  else if(b.op==='delete'){
   if(K.length<2)throw new Stop(400,'항목은 하나 이상 있어야 합니다.');
   const n=(await db.prepare('SELECT COUNT(*) AS n FROM posts WHERE kind=?').bind(b.kind).first()).n;
   if(n)throw new Stop(400,`"${b.kind}" 항목에 글이 ${n}개 있습니다. 글의 항목을 먼저 바꾸거나 글을 지워 주세요.`);
   K.splice(i,1);await save().run()}
  else throw new Stop(400,'없는 기능입니다.');
  return send({ok:true,kinds:K});
 }
 if(path==='admin/post'){
  const id=Number(b.id)||0;
  if(b.op==='delete'){await db.batch([db.prepare('DELETE FROM photos WHERE post=?').bind(id),db.prepare('DELETE FROM posts WHERE id=?').bind(id)]);return send({ok:true})}
  if(b.op!=='save')throw new Stop(400,'없는 기능입니다.');
  const s=(k,label,max)=>{const v=String(b[k]??'').replace(/\r\n?/g,'\n').trim();if(v.length>max)throw new Stop(400,`"${label}" 칸은 ${max}자까지 적을 수 있습니다.`);return v};
  const title=s('title','제목',100),at=s('at','일시',200),place=s('place','장소',200),text=s('body','내용',5000);let l=s('link','링크',500);
  if(!title)throw new Stop(400,'"제목" 칸을 채워 주세요.');if(!(await kinds(db)).includes(b.kind))throw new Stop(400,'없는 항목입니다. 항목을 다시 골라 주세요.');
  if(l){try{const u=new URL(l);if(!/^https?:$/.test(u.protocol)||u.username)throw 0;l=u.href}catch{throw new Stop(400,'링크는 https:// 로 시작하는 주소로 적어 주세요.')}}
  const pics=b.photos===undefined?null:b.photos;if(pics&&(!Array.isArray(pics)||pics.length>6||!pics.every(x=>/^[0-9a-f]{32}$/.test(x))))throw new Stop(400,'사진은 6장까지 넣을 수 있습니다.');
  const v=[b.kind,title,at,place,text,l,b.pub===true?1:0,b.pin===true?1:0,me.name,Date.now()];
  const r=id?await db.prepare('UPDATE posts SET kind=?1,title=?2,at=?3,place=?4,body=?5,link=?6,pub=?7,pin=?8,writer=?9,updated=?10 WHERE id=?11 RETURNING id').bind(...v,id).first():await db.prepare('INSERT INTO posts(kind,title,at,place,body,link,pub,pin,writer,created,updated) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?10) RETURNING id').bind(...v).first();
  if(!r)throw new Stop(404,'이미 지워진 글입니다.');
  if(pics){const list=JSON.stringify(pics);await db.batch([db.prepare('DELETE FROM photos WHERE post=?1 AND id NOT IN (SELECT value FROM json_each(?2))').bind(r.id,list),db.prepare('DELETE FROM photos WHERE post IS NULL AND made<?1 AND id NOT IN (SELECT value FROM json_each(?2))').bind(Date.now()-24*HOUR,list),...pics.map((x,i)=>db.prepare('UPDATE photos SET post=?1,pos=?2 WHERE id=?3 AND (post IS NULL OR post=?1)').bind(r.id,i,x))])}
  return send({ok:true,id:r.id});
 }
 if(path==='admin/lock'){await put(db,'lock',b.on===true?'1':null).run();return send({ok:true})}
 if(path==='admin/sheet'){
  if(b.off===true){await db.batch([put(db,'sheet',null),db.prepare('DELETE FROM cache')]);return send({ok:true})}
  const l={url:String(b.url||'').trim(),key:String(b.key||'').trim()};
  if(!/^https:\/\/script\.google\.com\/(a\/macros\/[\w.-]+|macros)\/s\/[\w-]+\/exec$/.test(l.url)&&!(env.TEST_SCRIPT&&l.url===env.TEST_SCRIPT))throw new Stop(400,'웹 앱 주소는 https://script.google.com/ 으로 시작하고 /exec 로 끝나야 합니다.');
  if(l.key.length<32)throw new Stop(400,'연결 키를 끝까지 붙여 넣어 주세요.');
  const o=await script(l,{op:'read'});l.link=/^https:\/\/docs\.google\.com\//.test(o.link||'')?o.link:'';
  await db.prepare('DELETE FROM cache').run();await keep(db,o);await put(db,'sheet',JSON.stringify(l)).run();
  return send({ok:true});
 }
 if(path==='admin/data'){
  const t=Object.hasOwn(TABS,b.tab)?TABS[b.tab]:null;if(!t||!['add','update','delete'].includes(b.op)||(b.op!=='update'&&!t.rows))throw new Stop(400,'할 수 없는 작업입니다.');
  const pickCols=(o,what)=>Object.fromEntries(t.cols.map(c=>{const v=String(o?.[c]??'').replace(/\r\n?/g,'\n').trim();if(v.length>3000)throw new Stop(400,`"${c}" 칸이 너무 깁니다.`);if(what&&/^[=+']/.test(v))throw new Stop(400,`"${c}" 칸은 =, +, ' 기호로 시작할 수 없습니다.`);return [c,v]}));
  const msg={op:b.op,tab:b.tab,who:me.name};
  if(b.op!=='add'){msg.before=pickCols(b.before);msg.line=Number(b.line)||0}
  if(b.op!=='delete'){msg.values=pickCols(b.values,true);if(b.op==='add')delete msg.values['번호'];
   const miss=t.need.filter(c=>!msg.values[c]);if(miss.length)throw new Stop(400,`"${miss[0]}" 칸을 채워 주세요.`);
   if(b.op==='update')for(const c of [...(t.lock||[]),...(t.rows?['번호']:[])])msg.values[c]=msg.before[c]}
  const l=await link(db);if(!l)throw new Stop(409,'구글 시트를 먼저 연결해 주세요.');
  const o=await script(l,msg);
  return send(`{"ok":true,"tabs":${await keep(db,o)}}`);
 }
 throw new Stop(404,'없는 기능입니다.');
}

export async function onRequest(ctx){
 const {request:req,env,next}=ctx,url=new URL(req.url);
 let path;try{path=decodeURIComponent(url.pathname)}catch{return new Response('Bad request',{status:400})}
 const isApi=/^\/api(\/|$)/.test(path);
 if(!env.DB)return isApi?send({ready:false,error:'아직 준비 중입니다. Cloudflare에서 데이터베이스를 DB라는 이름으로 연결하고 다시 배포해 주세요.'},path==='/api/state'||path==='/api/data'||path==='/api/posts'?200:503):next();
 try{
  await init(env.DB);
  const st=await who(req,env.DB);
  if(isApi)return await api(path.slice(5),req,url,env,ctx,st);
  const admin=/^\/admin/i.test(path),login=['/login','/login.html','/notice','/notice.html','/install','/install.html','/manifest.webmanifest','/sw.js','/icon-192.png','/icon-512.png','/icon-mask.png','/apple-touch-icon.png'].includes(path),ok=st.me&&!st.me.must;
  if(!login&&((st.locked&&!ok)||(admin&&!(ok&&st.me.role==='admin')))){
   if(admin&&ok)return new Response(null,{status:302,headers:{Location:'/','Cache-Control':'no-store'}});
   if(admin||(req.headers.get('Accept')||'').includes('text/html'))return new Response(null,{status:302,headers:{Location:'/login?next='+encodeURIComponent(url.pathname+url.search),'Cache-Control':'no-store'}});
   return new Response('로그인이 필요합니다.',{status:401,headers:{'Content-Type':'text/plain; charset=utf-8','Cache-Control':'no-store'}});
  }
  const r=await next(),out=new Response(r.body,r);
  for(const [k,v] of Object.entries(GUARD))out.headers.set(k,v);
  if(login)out.headers.set('Cache-Control','no-cache');
  // 회원 자료는 기기에 남기지 않는다.
  else if(st.locked||admin)out.headers.set('Cache-Control','no-store');
  return out;
 }catch(e){
  if(e instanceof Stop)return send({error:e.message},e.status);
  console.error(e&&e.message);
  return isApi?send({error:'잠시 문제가 생겼습니다. 조금 뒤에 다시 해 주세요.'},500):new Response('잠시 문제가 생겼습니다. 조금 뒤에 다시 열어 주세요.',{status:503,headers:{'Content-Type':'text/plain; charset=utf-8','Cache-Control':'no-store'}});
 }
}
