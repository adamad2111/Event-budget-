// Event budget API. Bindings: DB (D1 database), PEPPER (secret), SETUP_HASH (sha-256 of the one-time setup code).
const COLLS=['events','items','payments','income','vendors'],DAY=864e5,TYPES=['image/jpeg','image/png','image/webp','application/pdf'];
const hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join(''),enc=new TextEncoder();
const rnd=n=>hex(crypto.getRandomValues(new Uint8Array(n))),sha=async s=>hex(await crypto.subtle.digest('SHA-256',enc.encode(s)));
const same=(a,b)=>{if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0};
const newCode=()=>[...crypto.getRandomValues(new Uint8Array(8))].map(b=>'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'[b%32]).join('');
// The PEPPER is not stored in the database, so a copy of the database alone cannot reveal PINs.
async function hash(env,kind,salt,v){const k=await crypto.subtle.importKey('raw',enc.encode(env.PEPPER+v),'PBKDF2',false,['deriveBits']);return hex(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:enc.encode(kind+salt),iterations:10000},k,256))}
const str=(v,n)=>typeof v==='string'?v.trim().slice(0,n):'',okPhone=v=>/^[1-9]\d{7,14}$/.test(v),clean=v=>str(v,20).toUpperCase().replace(/[\s-]/g,'');
const weak=p=>!/^\d{6}$/.test(p)||/^(.)\1{5}$/.test(p)||['123456','654321','012345','123123','112233','121212'].includes(p);
const fail=(m,s=400)=>{throw{message:m,status:s}},E=error=>({error}),today=()=>new Date(Date.now()+5*36e5).toISOString().slice(0,10);
const WEAK=E('Choose a 6-digit PIN that is harder to guess.'),LOCK=E('Too many tries. Wait 15 minutes, then try again.'),KEEP=E('Keep at least one admin who can log in.');
const BUMP="UPDATE meta SET v=CAST(v AS INTEGER)+1 WHERE k='rev'";

async function open(env,phone){const token=rnd(32),now=Date.now();await env.DB.batch([env.DB.prepare('DELETE FROM sessions WHERE expires_at<?').bind(now),env.DB.prepare('INSERT INTO sessions VALUES(?,?,?)').bind(await sha(token),phone,now+30*DAY)]);return{token}}
async function need(env,token,roles){const th=await sha(str(token,100)),u=await env.DB.prepare('SELECT p.phone,p.name,p.role,s.expires_at FROM sessions s JOIN people p ON p.phone=s.phone WHERE s.token_hash=? AND s.expires_at>?').bind(th,Date.now()).first();
  if(!u)fail('login_required',401);if(!roles.includes(u.role))fail('not_allowed',403);
  if(u.expires_at<Date.now()+29*DAY)await env.DB.prepare('UPDATE sessions SET expires_at=? WHERE token_hash=?').bind(Date.now()+30*DAY,th).run();return u}
// Count the try before checking it, so parallel guesses cannot slip past the limit.
async function attempt(env,phone){const now=Date.now(),u=await env.DB.prepare('UPDATE people SET fails=fails+1 WHERE phone=? AND locked_until<? RETURNING *').bind(phone,now).first();
  if(!u)return{lock:!!await env.DB.prepare('SELECT 1 FROM people WHERE phone=?').bind(phone).first()};
  if(u.fails>5){await env.DB.prepare('UPDATE people SET fails=0,locked_until=? WHERE phone=?').bind(now+9e5,phone).run();return{lock:true}}return{u}}

const API={
async status(env){return{setup:!await env.DB.prepare('SELECT 1 FROM people LIMIT 1').first()}},
async setup(env,a){const phone=str(a.p_phone,20),name=str(a.p_name,80),pin=str(a.p_pin,6);if(!same(await sha(clean(a.p_code)),env.SETUP_HASH))return E('That setup code is not right.');if(!okPhone(phone)||!name)fail('bad_request');if(weak(pin))return WEAK;
  const salt=rnd(16),r=await env.DB.prepare("INSERT INTO people(phone,name,role,salt,pin_hash,added) SELECT ?,?,'admin',?,?,? WHERE NOT EXISTS(SELECT 1 FROM people)").bind(phone,name,salt,await hash(env,'pin',salt,pin),today()).run();
  return r.meta.changes?open(env,phone):E('Setup is already finished. Please log in.')},
async login(env,a){const bad=E('The number or PIN is not right. First time here? Choose First login.'),phone=str(a.p_phone,20),pin=str(a.p_pin,6),{u,lock}=await attempt(env,phone);if(lock)return LOCK;
  const got=await hash(env,'pin',u?.salt||'none',pin);if(!u?.pin_hash||!same(got,u.pin_hash))return bad;await env.DB.prepare('UPDATE people SET fails=0 WHERE phone=?').bind(phone).run();return open(env,phone)},
async first_login(env,a){const phone=str(a.p_phone,20),pin=str(a.p_pin,6),{u,lock}=await attempt(env,phone);if(lock)return LOCK;const got=await hash(env,'code',phone,clean(a.p_code));
  if(!u?.code_hash||u.code_until<Date.now()||!same(got,u.code_hash))return E('The number or code is not right, or the code has expired. Ask the admin for a new code.');
  if(weak(pin)){await env.DB.prepare('UPDATE people SET fails=0 WHERE phone=?').bind(phone).run();return WEAK}
  const salt=rnd(16),r=await env.DB.batch([env.DB.prepare('UPDATE people SET salt=?,pin_hash=?,code_hash=NULL,code_until=NULL,fails=0 WHERE phone=? AND code_hash=?').bind(salt,await hash(env,'pin',salt,pin),phone,u.code_hash),env.DB.prepare('DELETE FROM sessions WHERE phone=?').bind(phone),env.DB.prepare(BUMP)]);
  return r[0].meta.changes?open(env,phone):E('That code was already used.')},
async logout(env,a){await env.DB.prepare('DELETE FROM sessions WHERE token_hash=?').bind(await sha(str(a.p_token,100))).run();return{ok:true}},
async load(env,a){const me=await need(env,a.p_token,['admin','edit','view']),rev=+(await env.DB.prepare("SELECT v FROM meta WHERE k='rev'").first()).v;if(rev===a.p_rev)return{rev};
  const[d,p]=await env.DB.batch([env.DB.prepare('SELECT coll,id,body FROM docs'),env.DB.prepare("SELECT phone,name,role,added,pin_hash IS NOT NULL ready FROM people WHERE ?='admin' OR phone=?").bind(me.role,me.phone)]),g={},people={};
  for(const r of d.results)(g[r.coll]??=[]).push(JSON.stringify(r.id)+':'+r.body);for(const r of p.results)people[r.phone]={name:r.name,role:r.role,added:r.added,ready:!!r.ready};
  return`{"rev":${rev},"me":"${me.phone}","people":${JSON.stringify(people)},"docs":{${Object.entries(g).map(([c,l])=>`"${c}":{${l.join(',')}}`).join(',')}}}`},
async write(env,a){const me=await need(env,a.p_token,['admin','edit']),s={set:[],patch:[],del:[]};if(!Array.isArray(a.p_ops)||!a.p_ops.length||a.p_ops.length>5000)fail('bad_request');
  for(const o of a.p_ops){if(!s[o?.op]||!COLLS.includes(o.c)||!/^[A-Za-z0-9_-]{1,60}$/.test(o.id))fail('bad_request');if(o.op!=='del'&&(!o.body||typeof o.body!=='object'||Array.isArray(o.body)||JSON.stringify(o.body).length>2e5))fail('bad_request');s[o.op].push({c:o.c,id:o.id,b:o.body})}
  const now=new Date().toISOString(),q=[],J=x=>JSON.stringify(x);if(s.patch.length&&(await env.DB.prepare("SELECT count(*) n FROM json_each(?) j JOIN docs d ON d.coll=json_extract(j.value,'$.c') AND d.id=json_extract(j.value,'$.id')").bind(J(s.patch)).first()).n<s.patch.length)fail('gone',409);
  for(let i=0;i<s.set.length;){let n=0,l=[];while(i<s.set.length&&(!l.length||n+J(s.set[i]).length<9e5)){n+=J(s.set[i]).length;l.push(s.set[i++])}q.push(env.DB.prepare("INSERT OR REPLACE INTO docs SELECT json_extract(value,'$.c'),json_extract(value,'$.id'),json_extract(value,'$.b'),?,? FROM json_each(?)").bind(now,me.name,J(l)))}
  for(const p of s.patch)if(q.length<40)q.push(env.DB.prepare('UPDATE docs SET body=json_patch(body,?),updated_at=?,updated_by=? WHERE coll=? AND id=?').bind(J(p.b),now,me.name,p.c,p.id));else fail('bad_request');
  if(s.del.length)q.push(env.DB.prepare("DELETE FROM docs WHERE (coll,id) IN (SELECT json_extract(value,'$.c'),json_extract(value,'$.id') FROM json_each(?))").bind(J(s.del)));
  q.push(env.DB.prepare(BUMP));await env.DB.batch(q);return{ok:true}},
async person_save(env,a){await need(env,a.p_token,['admin']);const old=a.p_old||null,phone=str(a.p_phone,20),name=str(a.p_name,80),role=a.p_role;if(!okPhone(phone)||!name||!['admin','edit','view'].includes(role))fail('bad_request');
  if(phone!==old&&await env.DB.prepare('SELECT 1 FROM people WHERE phone=?').bind(phone).first())return E('This number is already on the list.');
  if(!old){const code=newCode();await env.DB.batch([env.DB.prepare('INSERT INTO people(phone,name,role,code_hash,code_until,added) VALUES(?,?,?,?,?,?)').bind(phone,name,role,await hash(env,'code',phone,code),Date.now()+7*DAY,today()),env.DB.prepare(BUMP)]);return{ok:true,code}}
  const r=await env.DB.batch([env.DB.prepare("UPDATE people SET phone=?1,name=?2,role=?3,code_hash=CASE WHEN ?1=?4 THEN code_hash END WHERE phone=?4 AND (?3='admin' OR EXISTS(SELECT 1 FROM people WHERE role='admin' AND phone<>?4 AND pin_hash IS NOT NULL))").bind(phone,name,role,old),env.DB.prepare('UPDATE sessions SET phone=?1 WHERE phone=?2 AND EXISTS(SELECT 1 FROM people WHERE phone=?1)').bind(phone,old),env.DB.prepare(BUMP)]);
  return r[0].meta.changes?{ok:true}:KEEP},
async person_code(env,a){await need(env,a.p_token,['admin']);const phone=str(a.p_phone,20),code=newCode(),r=await env.DB.prepare('UPDATE people SET code_hash=?,code_until=?,fails=0,locked_until=0 WHERE phone=?').bind(await hash(env,'code',phone,code),Date.now()+7*DAY,phone).run();if(!r.meta.changes)fail('gone',409);return{ok:true,code}},
async person_delete(env,a){await need(env,a.p_token,['admin']);const p=str(a.p_phone,20),r=await env.DB.batch([env.DB.prepare("DELETE FROM people WHERE phone=?1 AND EXISTS(SELECT 1 FROM people WHERE role='admin' AND phone<>?1 AND pin_hash IS NOT NULL)").bind(p),env.DB.prepare('DELETE FROM sessions WHERE phone NOT IN (SELECT phone FROM people)'),env.DB.prepare(BUMP)]);return r[0].meta.changes?{ok:true}:KEEP},
async receipt_add(env,a){const me=await need(env,a.p_token,['admin','edit']),d=a.p_data;if(!TYPES.includes(a.p_type)||typeof d!=='string'||!d||d.length>42e5||!/^[A-Za-z0-9+/]+=*$/.test(d))fail('bad_request');const id=crypto.randomUUID(),q=[],now=new Date().toISOString();
  for(let i=0;i<d.length;i+=14e5)q.push(env.DB.prepare('INSERT INTO receipts VALUES(?,?,?,?,?,?)').bind(id,q.length,a.p_type,d.slice(i,i+14e5),me.name,now));await env.DB.batch(q);return{id}},
async receipt_get(env,a){await need(env,a.p_token,['admin','edit','view']);const{results:r}=await env.DB.prepare('SELECT type,data FROM receipts WHERE id=? ORDER BY part').bind(str(a.p_id,40)).all();return r.length?{type:r[0].type,data:r.map(x=>x.data).join('')}:null}};

export default{async fetch(req,env){
  const out=(b,s=200)=>new Response(typeof b==='string'?b:JSON.stringify(b),{status:s,headers:{'Content-Type':'application/json','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});
  const fn=new URL(req.url).pathname.split('/').pop();
  if(req.method!=='POST'||!Object.hasOwn(API,fn))return out({message:'not_found'},404);
  if(+(req.headers.get('content-length')||0)>1e7)return out({message:'too_large'},413);
  try{const a=await req.json();if(!a||typeof a!=='object')fail('bad_request');return out(await API[fn](env,a))}
  catch(e){if(e?.status)return out({message:e.message},e.status);if(!(e instanceof SyntaxError))console.error(e);return out({message:'server_error'},e instanceof SyntaxError?400:500)}
}};
