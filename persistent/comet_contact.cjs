// Manual profile contact only. No access to the sender, participant data, or grant channels.
const netHttp = require("node:http")
const nativeCrypto = require("node:crypto")
const {performance: clock} = require("node:perf_hooks")
const names = new Set(["operator","coordinator","presence"])
const random = () => nativeCrypto.randomBytes(32).toString("hex")
function ensure(ok) { if (!ok) throw new Error("contact held") }
const hex = (s,n) => typeof s === "string" && s.length === n && /^[a-f0-9]+$/.test(s)

function makeDesk(scope) {
  ensure(hex(scope,64))
  const limit = Date.now()+300000, end = clock.now()+300000
  const claims = new Map(), overlap = new Set()
  const nonce = random(), second = random()
  let stopped = false
  function current() { ensure(!stopped && Date.now()<limit && clock.now()<end) }
  function preview() {
    current()
    let phase = "confirm"
    if (claims.size === 3) phase = overlap.size < 3 ? "overlap" : "done"
    return {scope,phase,nonce:phase==="confirm"?nonce:second,limit}
  }
  function message(role,pub) {
    ensure(names.has(role) && hex(pub,64))
    return "openHealthHub/persistent/comet-contact/v1\0"+JSON.stringify({...preview(),role,pub})
  }
  function accept(packet) {
    current()
    ensure(packet && Object.keys(packet).length === 3 &&
      ["pub","role","signature"].every(field=>Object.hasOwn(packet,field)))
    const {role,pub,signature} = packet
    ensure(hex(pub,64) && hex(signature,128) && !/^0+$/.test(pub))
    const data = message(role,pub)
    const key = nativeCrypto.createPublicKey({key:Buffer.from("302a300506032b6570032100"+pub,"hex"),
                                             format:"der",type:"spki"})
    ensure(nativeCrypto.verify(null,Buffer.from(data),key,Buffer.from(signature,"hex")))
    current()
    if (claims.size < 3) {
      ensure(!claims.has(role) && ![...claims.values()].includes(pub))
      ensure(role!=="presence" || claims.has("coordinator"))
      claims.set(role,pub)
    } else {
      ensure(claims.get(role)===pub && !overlap.has(role))
      overlap.add(role)
    }
  }
  function summary() {
    ensure(preview().phase==="done")
    return {contacts:3,overlap:true,attendance:false,grants:0,qualification_seconds:0}
  }
  function cancel(){stopped=true;claims.clear();overlap.clear()}
  return {accept,message,summary,cancel,preview}
}

function allow(req,origin){
  const local = new URL(origin)
  if (req.socket.remoteAddress!=="127.0.0.1" || local.hostname!=="127.0.0.1" ||
      local.protocol!=="http:" || local.origin!==origin || req.headers.host!==local.host) return false
  if(req.method==="GET")return ["/","/state"].includes(req.url) &&
    (!req.headers.origin || req.headers.origin===origin)
  return req.method==="POST" && ["/proof","/stop"].includes(req.url) &&
    req.headers.origin===origin && req.headers["content-type"]==="application/json" &&
    !req.headers["transfer-encoding"]
}

async function contactData(req){
  let data=""
  for await (const part of req) {
    ensure(data.length+part.length<=512)
    data+=part.toString("utf8")
  }
  return JSON.parse(data)
}

function runDesk(scope){
  const desk=makeDesk(scope)
  let closing=false
  const token=nativeCrypto.randomBytes(24).toString("base64")
  let origin
  const server=netHttp.createServer({maxHeaderSize:4096,requestTimeout:5000,headersTimeout:4000},
    async (req,res)=>{
      res.setHeader("Cache-Control","no-store")
      res.setHeader("Referrer-Policy","no-referrer")
      res.setHeader("X-Content-Type-Options","nosniff")
      res.setHeader("Content-Security-Policy","default-src 'none'; style-src 'nonce-"+token+
        "'; script-src 'nonce-"+token+"'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")
      try {
        ensure(allow(req,origin))
        if(req.url==="/") {
          res.setHeader("Content-Type","text/html; charset=utf-8")
          return res.end(ui.replaceAll("**CSP**",token))
        }
        res.setHeader("Content-Type","application/json")
        if(req.url==="/stop"){
          if(!closing){desk.cancel();setTimeout(()=>shutdown(false),200)}
          return res.end("{}")
        }
        if(req.url==="/proof") desk.accept(await contactData(req))
        const snapshot=desk.preview()
        res.end(JSON.stringify(snapshot))
        if(snapshot.phase==="done" && !closing) {
          closing=true
          console.log(JSON.stringify(desk.summary()))
          setTimeout(()=>shutdown(true),3500)
        }
      } catch {
        res.writeHead(403,{Connection:"close"});res.end("{}")
      }
    })
  server.maxConnections=12
  server.setTimeout(6000,s=>s.destroy())
  const timeout=setTimeout(()=>shutdown(false),300000)
  function shutdown(success){
    clearTimeout(timeout)
    desk.cancel()
    server.close()
    server.closeAllConnections()
    process.exitCode=success?0:1
  }
  server.listen({host:"127.0.0.1",port:0,exclusive:true},()=>{
    ensure(server.address().address==="127.0.0.1")
    origin="http://127.0.0.1:"+server.address().port
    console.log("Eagle contact "+origin+"/ "+scope.slice(0,12))
  })
}
const ui = String.raw`<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>openHealthHub · Profile check</title>
<style nonce="**CSP**">
*{box-sizing:border-box}body{margin:0;color:#193348;background:#edf3f4;font:17px/1.5 'Segoe UI',sans-serif}
main{margin:8vh auto;max-width:620px;padding:36px;background:white;border-top:5px solid #106f64;border-radius:12px;box-shadow:0 18px 50px #17304c12}
h1{font-size:29px;line-height:1.2;letter-spacing:-.7px;margin:14px 0 12px}
header{color:#14685c;font-size:13px;font-weight:700;letter-spacing:1.7px}
p{margin:12px 0}small,footer{font-size:14px;color:#466272}
button{display:block;width:100%;font:600 16px 'Segoe UI';border-radius:7px;padding:15px 18px;margin-top:12px;color:#fff;background:#086859;border:0;cursor:pointer}button:hover{background:#14433e}
#stop{background:#fff;color:#983b33;border:1px solid #c2cecf}
footer{margin-top:25px;padding-top:15px;border-top:1px solid #cfdbdb}
#status{padding:12px 15px;background:#eef6f6;border-radius:6px;margin:18px 0}
</style>
<main><header>OPENHEALTHHUB &nbsp; / &nbsp; 015</header><h1>Check your Comet profile</h1>
<p>Use only your own locked profile. Keep this tab open until both people finish.</p>
<small id="set"></small>
<div id="status" aria-live="polite">Checking local isolation…</div>
<div id="actions"></div><button id="stop">Stop this check</button>
<footer>This checks the local connection only. It cannot authorize a shift, certify attendance or send a delivery. No credentials are requested.</footer></main>
<script nonce="**CSP**">
const by=id=>document.getElementById(id)
const say=t=>by("status").textContent=t
const actions=by("actions")
const buf=x=>Array.from(new Uint8Array(x),n=>n.toString(16).padStart(2,"0")).join("")
let running=true, active=false, finish, busy=false, check, group=[], keys=new Map()
function end(t){
  if(!running)return
  running=false;actions.replaceChildren();keys.clear();say(t);by("stop").hidden=true
  if(finish)finish()
}
async function call(path,body){
  const answer=await fetch(path,body?{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)}:{cache:"no-store"})
  if(!answer.ok)throw Error()
  return answer.json()
}
function clicked(label,act){
  const btn=document.createElement("button")
  btn.textContent=label
  btn.onclick=async e=>{
    if(!e.isTrusted||!running||!active||busy||document.visibilityState!=="visible")return
    busy=true;actions.replaceChildren()
    try{await act()}catch{end("The confirmation was refused. No shift started.")}
    finally{busy=false}
  }
  actions.appendChild(btn)
}
async function proof(role,phase){
  const data=await call("/state")
  if(!running||!active||data.phase!==phase||data.scope!==check.scope)throw Error()
  if(phase==="confirm"){
    const key=await crypto.subtle.generateKey("Ed25519", false, ["sign","verify"])
    if(key.privateKey.extractable)throw Error()
    keys.set(role,key)
  }
  const pair=keys.get(role)
  const pub=buf(await crypto.subtle.exportKey("raw",pair.publicKey))
  const bytes=new TextEncoder().encode("openHealthHub/persistent/comet-contact/v1\0"+JSON.stringify({...data,role,pub}))
  const signature=buf(await crypto.subtle.sign("Ed25519",pair.privateKey,bytes))
  if(!running||!active)throw Error()
  await call("/proof",{role,pub,signature})
}
async function hold(){
  say("Waiting for the other profile. Keep both tabs open.")
  while(running){
    const state=await call("/state")
    if(state.phase==="done")return end("Both profiles confirmed. Close this tab. No shift has started.")
    if(state.phase==="overlap" && group.length){
      const roles=group;group=[]
      for(const role of roles)await proof(role,"overlap")
    }
    await new Promise(ok=>setTimeout(ok,400))
  }
}
function begin(){
  say("Confirm your own role. The other person must use their separate Comet profile.")
  clicked("Brett · Confirm operator",async()=>{
    await proof("operator","confirm");group=["operator"];await hold()
  })
  clicked("engineer001 · Confirm coordinator",async()=>{
    await proof("coordinator","confirm")
    say("Coordinator confirmed. Use the separate witness control below.")
    clicked("engineer001 · Confirm witness control",async()=>{
      await proof("presence","confirm");group=["coordinator","presence"];await hold()
    })
  })
}
by("stop").onclick=async e=>{
  if(!e.isTrusted)return
  if(active)await call("/stop",{}).catch(()=>{})
  end("Stopped. No attendance recorded.")
}
window.addEventListener("pagehide",()=>end("Closed."))
async function setup(){
  check=await call("/state")
  by("set").textContent="Eagle   /   Set "+check.scope.slice(0,12)
  if(!window.isSecureContext||!navigator.locks||!crypto.subtle)throw Error()
  await navigator.locks.request("ohh-015-"+check.scope,{ifAvailable: true},async lock=>{
    if(!lock)return end("This profile already has a role tab. Use the other independently locked Comet profile.")
    active=true
    await new Promise(done=>{finish=done;begin()})
    active=false
  })
}
setup().catch(()=>end("Local check unavailable. No approval recorded."))
setTimeout(()=>end("Contact expired. No shift started."),301000)
</script></html>`
