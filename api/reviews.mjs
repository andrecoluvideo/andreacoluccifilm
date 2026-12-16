const DEFAULT_ENDPOINT = "https://script.google.com/macros/s/AKfycbydTGz_v-fpwPkwMSSsOG_Szfw1ZFCU8OBrmcMAUXQDLhqsPubUD5C3n1q4D50cvhBT/exec";
/*
 * Andrea Colucci Films — same Apps Script/Google Sheet as the original site.
 * Deploy as a Vercel Node.js function. Never embed AC_REVIEWS_KEY in HTML.
 * Browser clients read/write only through this same-origin endpoint.
 */
const JSON_HEADERS={'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'};
const reply=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:JSON_HEADERS});
const fail=(code,status)=>reply({ok:false,code},status);
function settings(){
 const raw=(process.env.AC_REVIEWS_URL||DEFAULT_ENDPOINT).trim(),key=(process.env.AC_REVIEWS_KEY||'').trim();
 let endpoint;try{endpoint=new URL(raw)}catch{return null}
 if(endpoint.protocol!=='https:'||endpoint.hostname!=='script.google.com'||!/^\/macros\/s\/[A-Za-z0-9_-]+\/exec$/.test(endpoint.pathname)||endpoint.username||endpoint.password||endpoint.search||endpoint.hash||!key)return null;
 return {endpoint,key}
}
function normalizeString(value,max){return typeof value==='string'?value.trim().slice(0,max):''}
function cleanCell(s){return /^[=+\-@]/.test(s)?"'"+s:s}
function uncell(s){return /^'[=+\-@]/.test(s)?s.slice(1):s}
function imageOK(s){return s===''||(s.length<=45000&&/^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/i.test(s))}
function displayImage(s){return typeof s==='string'&&s.length<=48000&&/^data:image\/(?:jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/i.test(s)?s:''}
function normalizeItem(x){return{
 ts:typeof x.ts==='string'||typeof x.ts==='number'?x.ts:0,
 name:uncell(normalizeString(x.name,100)),role:uncell(normalizeString(x.role,100)),
 stars:Number(x.stars),text:uncell(normalizeString(x.text,2500)),img:displayImage(x.img)
}}
async function readOriginal(config){
 const u=new URL(config.endpoint.href);u.searchParams.set('action','read');u.searchParams.set('key',config.key);
 const result=await fetch(u,{method:'GET',redirect:'follow',cache:'no-store',signal:AbortSignal.timeout(12000),headers:{Accept:'application/json'}});
 if(!result.ok)throw Error('upstream_read');
 const data=await result.json();
 if(data?.ok!==true||!Array.isArray(data.items))throw Error('upstream_read');
 return data.items.filter(x=>x&&typeof x==='object').map(normalizeItem).filter(x=>x.name&&x.text&&Number.isInteger(x.stars)&&x.stars>=1&&x.stars<=5)
}
export async function GET(){
 const cfg=settings();if(!cfg)return fail((process.env.AC_REVIEWS_KEY||'').trim()?'invalid_endpoint':'missing_key',503);
 try{return reply({ok:true,items:await readOriginal(cfg)})}catch{return fail('read_unavailable',502)}
}
// Simple browser-origin, validation, honeypot and per-instance burst gate.
// This is not a distributed spam-prevention service. Retain the owner's
// review moderation process and add a real CAPTCHA/rate limit if abuse occurs.
const bursts=new Map();
function tooMany(request){
 const now=Date.now(),ip=(request.headers.get('x-vercel-forwarded-for')||request.headers.get('x-forwarded-for')||'unknown').split(',')[0].trim();
 for(const [k,v] of bursts)if(now-v.start>60000)bursts.delete(k);
 const v=bursts.get(ip)||{start:now,count:0};
 if(v.count>=4)return true;v.count++;bursts.set(ip,v);return false
}
function sameOrigin(request){
 const origin=request.headers.get('origin'),site=request.headers.get('sec-fetch-site');
 if(site&&site!=='same-origin'&&site!=='none')return false;
 if(!origin)return false;
 try{return new URL(origin).origin===new URL(request.url).origin}catch{return false}
}
function candidate(raw){
 if(!raw||typeof raw!=='object'||Array.isArray(raw)||raw.consent!==true||String(raw.website||'').trim())return null;
 if(typeof raw.name!=='string'||typeof raw.text!=='string'||typeof raw.role!=='string'||typeof raw.img!=='string')return null;
 const name=raw.name.trim(),role=raw.role.trim(),text=raw.text.trim(),stars=raw.stars,img=raw.img;
 if(!name||name.length>100||role.length>100||!text||text.length>2500||!Number.isInteger(stars)||stars<1||stars>5||!imageOK(img))return null;
 return {name:cleanCell(name),role:cleanCell(role),text:cleanCell(text),stars,img}
}
function matches(item,rec){return item.name===uncell(rec.name)&&item.role===uncell(rec.role)&&item.text===uncell(rec.text)&&item.stars===rec.stars}
export async function POST(request){
 const cfg=settings();if(!cfg)return fail('not_configured',503);
 if(!sameOrigin(request))return fail('origin',403);
 if(!(request.headers.get('content-type')||'').startsWith('application/json'))return fail('invalid',415);
 if(Number(request.headers.get('content-length')||0)>56000)return fail('too_large',413);
 if(tooMany(request))return fail('rate_limited',429);
 let rec;try{const raw=await request.text();if(raw.length>56000)return fail('too_large',413);rec=candidate(JSON.parse(raw))}catch{return fail('invalid',400)}
 if(!rec)return fail('invalid',400);
 // Read before writing so an ambiguous response can't be confused with an
 // already-existing matching review. Never automatically repeat a POST.
 let before;
 try{before=await readOriginal(cfg)}catch{return fail('read_unavailable',502)}
 let resultBody=null;
 try{
  const result=await fetch(cfg.endpoint,{method:'POST',redirect:'follow',signal:AbortSignal.timeout(10000),headers:{'Content-Type':'text/plain;charset=utf-8',Accept:'application/json'},body:JSON.stringify({key:cfg.key,...rec})});
  if(result.ok)resultBody=await result.json().catch(()=>null);
 }catch{/* ambiguous upstream response; check read-back before returning */}
 try{
  const after=await readOriginal(cfg);
  if(after.filter(x=>matches(x,rec)).length>before.filter(x=>matches(x,rec)).length)return reply({ok:true,items:after},201)
  if(resultBody?.ok===false||resultBody?.success===false)return fail('write_rejected',502);
 }catch{/* cannot claim publication when read-back is unavailable */}
 return fail('uncertain',502)
}
