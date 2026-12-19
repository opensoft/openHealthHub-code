// Windows loopback bridge. Only public roster information and scoped, signed decisions cross it.
const httpLive = require("node:http")
const cryptoLive = require("node:crypto")

function allowLive(req, origin) {
  const local = new URL(origin)
  if (req.socket.remoteAddress!=="127.0.0.1" || local.hostname!=="127.0.0.1" ||
      local.protocol!=="http:" || local.origin!==origin || req.headers.host!==local.host) return false
  if (req.method==="GET") return ["/","/feed"].includes(req.url) &&
    (!req.headers.origin || req.headers.origin===origin)
  return req.method==="POST" && ["/reply","/stop"].includes(req.url) &&
    req.headers.origin===origin && req.headers["content-type"]==="application/json" &&
    !req.headers["transfer-encoding"]
}

function validProof(message, pub, signature) {
  if (!/^302a300506032b6570032100[0-9a-f]{64}$/.test(pub) || !/^[0-9a-f]{128}$/.test(signature)) return false
  const key={key:Buffer.from(pub,"hex"),type:"spki",format:"der"}
  return cryptoLive.verify(null,Buffer.from(message),key,Buffer.from(signature,"hex"))
}

function witnessAction(event, visible) {
  if (!visible || !event.isTrusted) return false
  return (event.type==="keydown" && event.code==="Space" && !event.repeat) ||
    (event.type==="click" && event.detail===1)
}

function openDelay(op, start, now) {
  if (now>=start || op==="readiness") return 0
  if (op!=="open" || start-now>250) throw new Error("Opening outside clock tolerance")
  return start-now
}
function holdReason(value) {
  return ["hidden-page","clock","disconnected","declined","browser","bridge","expired"].includes(value) ?
    value : "channel"
}

function checkLive(message, role, plan, now) {
  const prefix="openHealthHub/persistent/day/v1\0"+role+"\0"
  if (!["presence","operator"].includes(role) || !message.startsWith(prefix)) throw new Error("Wrong role or message domain")
  const data=JSON.parse(message.slice(prefix.length)), req=data.request, op=req.operation
  if (data.start!==plan.start || data.scope!==plan.scope || data.roster!==plan.roster ||
      data.end!==plan.start+28800000 || data.attended!==true || req.slot!==0 ||
      !/^[a-f0-9]{64}$/.test(data.nonce)) throw new Error("Invalid plan binding")
  if (op==="readiness" && now<plan.start) return op
  if (op==="close" && now>=data.end-1000 && now<data.end+5000) return op
  if (now<plan.start || now>=data.end || !["pulse","measure","open","incident"].includes(op)) throw new Error("Operation outside active window")
  if (op==="incident" && role!=="operator") throw new Error("Incident requires operator")
  return op
}

function requireLive(ok) {
  if (!ok) throw new Error("Live request held")
}

function liveDesk(config) {
  const clients=new Set(), keys={}, proofs={}, pending=new Map()
  const roles=new Set(["coordinator","operator","presence"])
  let origin, plan, messages, closed=false
  const nonce=cryptoLive.randomBytes(24).toString("base64")
  const send=x=>process.stdout.write(JSON.stringify(x)+"\n")
  const event=x=>"data: "+JSON.stringify(x)+"\n\n"
  const announce=x=>{for(const client of clients)client.write(event(x))}
  function finish(ok,reason) {
    if(closed)return
    closed=true
    if(!ok)send({hold:holdReason(reason)})
    announce({finish:ok?"First window retired. Close this tab.":"Stopped. No further authority."})
    for(const client of clients)client.end()
    server.close()
    setTimeout(()=>process.exit(ok?0:1),150)
  }
  function reply({role,key,signature}) {
    requireLive(!closed && roles.has(role))
    if(!plan) {
      requireLive(!keys[role] && !Object.values(keys).includes(key) &&
        validProof("015-register\0"+config.scope+"\0"+role,key,signature))
      keys[role]=key
      if(Object.keys(keys).length===3)send({keys})
      return
    }
    const msg=pending.get(role)
    requireLive(msg && validProof(msg,keys[role],signature))
    pending.delete(role)
    if(!proofs[role]) {
      requireLive(Date.now()<plan.start && msg===messages[role])
      proofs[role]=signature
      if(Object.keys(proofs).length===3)send({proofs})
    } else {
      checkLive(msg,role,plan,Date.now())
      send({role,signature})
    }
  }
  const server=httpLive.createServer({maxHeaderSize:4096,requestTimeout:5000,headersTimeout:4000},
    async(req,res)=>{
      res.setHeader("Cache-Control","no-store")
      res.setHeader("Referrer-Policy","no-referrer")
      res.setHeader("X-Content-Type-Options","nosniff")
      res.setHeader("Content-Security-Policy","default-src 'none'; style-src 'nonce-"+nonce+
        "'; script-src 'nonce-"+nonce+"'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")
      try {
        requireLive(allowLive(req,origin) && !closed)
        if(req.url==="/") {
          res.setHeader("Content-Type","text/html; charset=utf-8")
          return res.end(livePage(nonce))
        }
        if(req.url==="/feed") {
          requireLive(!plan && clients.size<2)
          res.writeHead(200,{"Content-Type":"text/event-stream","Connection":"keep-alive"})
          clients.add(res)
          res.on("close",()=>{clients.delete(res);if(!closed && Object.keys(keys).length)finish(false,'disconnected')})
          res.write(event({config}))
          return
        }
        let body=""
        for await(const part of req){requireLive(body.length+part.length<=800);body+=part.toString("ascii")}
        if(req.url==="/stop"){res.end("{}");return finish(false,JSON.parse(body).reason)}
        reply(JSON.parse(body))
        res.end("{}")
      } catch {
        res.writeHead(403,{Connection:"close"});res.end("{}")
      }
    })
  server.maxConnections=12
  function enroll(cmd) {
    plan=cmd.plan
    requireLive(!messages && plan.start>Date.now() && plan.scope===config.scope &&
      plan.coordinator===keys.coordinator && plan.windows[0].operator===keys.operator &&
      plan.windows[0].presence===keys.presence)
    messages=cmd.messages
    for(const role of roles)pending.set(role,messages[role])
  }
  async function queueDecision(cmd) {
    const {role,msg}=cmd
    requireLive(Object.keys(proofs).length===3 && !pending.has(role))
    const op=JSON.parse(msg.split("\0")[2]).request.operation
    const delay=openDelay(op,plan.start,Date.now())
    if(delay)await new Promise(resolve=>setTimeout(resolve,delay))
    if(closed)return
    if(op==="open" && Date.now()<plan.start)return finish(false,"clock")
    checkLive(msg,role,plan,Date.now())
    pending.set(role,msg)
    announce(cmd)
  }
  const input=require("node:readline").createInterface({input:process.stdin})
  input.on("line",async line=>{
    try {
      const cmd=JSON.parse(line)
      if(cmd.retired)return finish(true)
      requireLive(clients.size===2 && !closed)
      if(cmd.plan) enroll(cmd)
      else if(cmd.status) requireLive(["ready","started"].includes(cmd.status))
      else {
        await queueDecision(cmd)
        return
      }
      announce(cmd)
    } catch {finish(false,"bridge")}
  })
  input.on("close",()=>finish(false))
  setInterval(()=>{
    if(!plan && Date.now()>config.limit || plan && Date.now()>plan.start+28810000)finish(false,'expired')
    for(const client of clients)client.write(": listening\n\n")
  },2000)
  server.listen({host:"127.0.0.1",port:0,exclusive:true},()=>{
    requireLive(server.address().address==="127.0.0.1")
    origin="http://127.0.0.1:"+server.address().port
    send({port:server.address().port})
  })
}
function livePage(nonce) {
  return String.raw`<!doctype html><html><head><meta charset="utf-8"><title>015 · Attended shift</title>
<style nonce="${nonce}">body{font:18px/1.45 system-ui;max-width:760px;margin:4vh auto;padding:15px;color:#12313e}
button{font:inherit;padding:12px 16px;border:0;border-radius:6px;background:#085960;color:white;margin:5px}
#stop{background:#9e273b}#state{padding:12px;background:#edf6f9;font-weight:600}#pad{background:#feda83;color:#142534;min-width:80%;font-size:1.35em}
pre{font:14px/1.55 monospace;white-space:pre-wrap;overflow-wrap:anywhere}summary{cursor:pointer}</style></head>
<body><small>EAGLE &nbsp; / &nbsp; OPENHEALTHHUB 015 &nbsp; / &nbsp; SYNTHETIC ONLY</small>
<h1 id="title">First shift</h1><div id="state" role="status">Connecting…</div><p id="help"></p>
<div id="buttons"></div><button id="pad" hidden>Witness Brett now · Space</button>
<p id="time"></p><strong id="countdown"></strong><button id="stop" hidden>Stop qualification</button>
<details><summary>Frozen installation and public roster</summary><pre id="detail"></pre></details>
<script nonce="${nonce}">
${witnessAction.toString()}
${checkLive.toString()}
const el=id=>document.getElementById(id), say=t=>el("state").textContent=t
const bytes=s=>new TextEncoder().encode(s)
const hex=x=>Array.from(new Uint8Array(x),n=>n.toString(16).padStart(2,"0")).join("")
const keys=new Map(), feed=new EventSource("/feed")
let running=true,unlock,config,plan,witness=null,started=false,ready=false,used=false
const visible=()=>document.visibilityState==="visible"
function end(text,stop=true,reason="browser") {
  if(!running)return
  running=false
  if(stop && used)fetch("/stop",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({reason}),keepalive:true}).catch(()=>{})
  el("countdown").textContent=""
  feed.close();keys.clear();witness=null
  if(unlock)unlock()
  el("buttons").replaceChildren();el("stop").hidden=el("pad").hidden=true
  el("help").textContent=""
  say(text)
}
const cancel=()=>end("Stopped. Verify status with the supervisor.")
const hiddenPage=()=>end("Stopped. The witness tab was hidden.",true,"hidden-page")
setInterval(()=>{
  if(!running || !ready || !plan || started)return
  const left=Math.ceil((plan.start-Date.now())/1000)
  if(keys.has("presence")){
    el("countdown").textContent=visible() ?
      (left>0?"Witness prompt in "+left+" seconds. Keep the button visible.":"Watch here for the yellow witness button.") :
      "Keep this page visible before opening."
  }else{
    el("countdown").textContent=left>0?"Starts in "+left+" seconds. Only the witness receives prompts.":"Waiting for witness verification."
  }
},250)
function action(label,fn) {
  const btn=document.createElement("button");btn.textContent=label
  btn.onclick=async e=>{
    if(!e.isTrusted||!visible()||!running)return
    el("buttons").replaceChildren()
    try{await fn()}catch{cancel()}
  }
  el("buttons").append(btn)
}
async function sign(role,msg) {
  const pair=keys.get(role)
  const key=hex(await crypto.subtle.exportKey("spki",pair.publicKey))
  const signature=hex(await crypto.subtle.sign("Ed25519",pair.privateKey,bytes(msg)))
  if(!running)throw new Error("Desk stopped")
  const resp=await fetch("/reply",{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({role,key,signature})})
  if(!resp.ok)throw new Error("Request failed")
}
async function join(role) {
  used=true;el("stop").hidden=false
  const pair=await crypto.subtle.generateKey("Ed25519",false,["sign","verify"])
  if(pair.privateKey.extractable)throw new Error("Nonexportable key required")
  keys.set(role,pair)
  say("Enrolling · wait for the roster, then confirm the times below.")
  await sign(role,"015-register\0"+config.scope+"\0"+role)
  if(role==="coordinator")action("Enroll separate witness control",()=>join("presence"))
}
function review({plan:p,messages}) {
  if(p.scope!==config.scope||p.start<=Date.now()||JSON.stringify(p.heads)!==JSON.stringify(config.heads))throw new Error("Plan changed")
  plan=p
  const local=t=>new Date(t).toLocaleString("en-US",{timeZone:"America/Los_Angeles",timeZoneName:"short"})
  const utc=t=>new Date(t).toISOString()
  el("time").textContent=local(p.start)+" to "+local(p.start+28800000)+" · "+utc(p.start)+" to "+utc(p.start+28800000)
  el("detail").textContent=JSON.stringify(p,null,2)
  say("Check roster "+p.roster.slice(0,12)+" and the shift times together.")
  el("help").textContent="Confirm only if the installation, public keys, independent controls and all three scheduled shifts are correct. No later shift opens in advance."
  function agree(role,label,next) {
    const expected="openHealthHub/persistent/staffing/v1\0"+role+"\0"+JSON.stringify(p)
    if(messages[role]!==expected)throw new Error("Unexpected proof request")
    action(label,async()=>{
      if(Date.now()>=p.start)throw new Error("Opening expired")
      say("Signed. Keep this profile open.")
      await sign(role,expected)
      if(next)next()
    })
  }
  if(keys.has("operator"))agree("operator","Brett · Authorize my first shift only")
  else agree("coordinator","engineer001 · Verify roster and all three assignments",()=>
    agree("presence","I will independently witness Brett throughout shift one"))
}
function manual(event) {
  if(!witness||!running||!witnessAction(event,visible()))return
  event.preventDefault()
  const msg=witness;witness=null;el("pad").hidden=true
  say("Witness response sent · watch for the next request.")
  sign("presence",msg).catch(cancel)
}
el("pad").onclick=manual
document.addEventListener("keydown",e=>{if(e.code==="Space" && ready){e.preventDefault();manual(e)}})
el("stop").onclick=e=>{if(e.isTrusted)end("You stopped qualification.",true,"declined")}
window.addEventListener("pagehide",cancel)
document.addEventListener("visibilitychange",()=>{if(started && keys.has("presence") && document.hidden)hiddenPage()})

function setup(configIn){
  config=configIn
  el("title").textContent="First shift · "+config.scope.slice(0,12)
  el("detail").textContent=JSON.stringify(config,null,2)
  if(!window.isSecureContext || !navigator.locks || !crypto.subtle)throw new Error("Browser requirements unavailable")
  navigator.locks.request("ohh-015-live",{ifAvailable:true},async lock=>{
    if(!lock)return end("This profile is already in use.",false)
    say("Enroll only your own role in your independently locked profile.")
    el("help").textContent="Brett operates. Engineer001 coordinates and witnesses separately. The witness tab must remain visible and respond manually to each request every five seconds, including opening, measurements and closure. Stop if observation ends."
    action("Brett · Enroll operator",()=>join("operator"))
    action("engineer001 · Enroll coordinator",()=>join("coordinator"))
    await new Promise(done=>{unlock=done})
  }).catch(cancel)
}
feed.onmessage=async e=>{
  try {
    const d=JSON.parse(e.data)
    if(d.finish)return end(d.finish,false)
    if(d.config)return setup(d.config)
    if(d.plan)return review(d)
    if(d.status){
      ready=true
      if(d.status==="started"){started=true;el("countdown").textContent=""}
      say(d.status==="ready"?"Channels verified · waiting for the scheduled start.":"First shift active · keep both tabs open.")
      el("help").textContent=keys.has("presence")?"Leave this page visible. Click the yellow button or tap Space promptly on each request only while you directly observe Brett. Key repeat is disabled. Stop immediately if observation ends.":"Remain present and available throughout. Keep this page open. You can stop qualification here."
      return
    }
    if(!keys.has(d.role))return
    const op=checkLive(d.msg,d.role,plan,Date.now())
    if(d.role==="presence" && op!=="readiness"){
      if(!visible())return hiddenPage()
      if(!ready || witness)throw new Error("Witness unavailable")
      el("countdown").textContent=""
      started=true;witness=d.msg
      say("Witness required · "+op+" · "+new Date().toLocaleTimeString())
      el("pad").hidden=false
      return
    }
    if(op==="incident")say("Alert · stalled work. Hold and check external fencing.")
    await sign(d.role,d.msg)
  } catch{cancel()}
}
feed.onerror=cancel
</script></body></html>`
}
