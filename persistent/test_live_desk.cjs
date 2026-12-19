const assert = require("node:assert/strict")
assert.equal(typeof liveDesk, "function", "Missing live shift controls")
const originTest="http://127.0.0.1:52492"
function request(ip,host,origin) {
  return allowLive({method:"POST",url:"/reply",socket:{remoteAddress:ip},
    headers:{host,origin,"content-type":"application/json"}},originTest)
}
assert(request("127.0.0.1","127.0.0.1:52492",originTest))
assert(!request("127.0.0.1","127.0.0.1:52492","http://localhost"))
assert(!request("127.0.0.1","localhost:52492",originTest))
assert(!request("192.0.2.1","127.0.0.1:52492",originTest))
const active = {isTrusted:true,type:"keydown",code:"Space",repeat:false}
assert(witnessAction(active,true))
for(const event of [{...active,repeat:true},{...active,isTrusted:false},{...active,code:"KeyX"},
                     {isTrusted:true,type:"pointermove",buttons:0},{type:"timer",isTrusted:true}])
  assert(!witnessAction(event,true))
assert(!witnessAction(active,false))
assert(witnessAction({type:"click",isTrusted:true,detail:1},true))
const testCrypto=require("node:crypto")
const testPair=testCrypto.generateKeyPairSync("ed25519")
const testPub=testPair.publicKey.export({format:"der",type:"spki"}).toString("hex")
const tMsg="openHealthHub/persistent/staffing/v1\0operator\0{}"
const tSign=testCrypto.sign(null,Buffer.from(tMsg),testPair.privateKey).toString("hex")
assert(validProof(tMsg,testPub,tSign))
assert(!validProof(tMsg+" ",testPub,tSign))
assert(!validProof(tMsg,testPub,tSign+"ff"))
const exp={scope:"a".repeat(64),roster:"b".repeat(64),start:1000}
const requestTest={slot:0,operation:"pulse",interval:0,tick:0,row:{}}
function dayMsg(delta={},role="presence"){
  return "openHealthHub/persistent/day/v1\0"+role+"\0"+
   JSON.stringify({...exp,end:28801000,attended:true,request:requestTest,nonce:"d".repeat(64),...delta})
}
assert.equal(checkLive(dayMsg(),"presence",exp,1200),"pulse")
for(const delta of [{scope:"c".repeat(64)},{roster:"a".repeat(64)},{end:28801001},
                    {request:{...requestTest,slot:1}},{attended:false},{request:{...requestTest,operation:"grant"}}])
  assert.throws(()=>checkLive(dayMsg(delta),"presence",exp,1200))
assert.throws(()=>checkLive(dayMsg(),"operator",exp,1200))
assert.throws(()=>checkLive(dayMsg(),"presence",exp,0))
assert.throws(()=>checkLive(dayMsg(),"presence",exp,28801000))
assert.throws(()=>checkLive(tMsg,"operator",exp,1200))
const markup=livePage("nonce")
assert(markup.includes("navigator.locks") && markup.includes("visibilitychange"))
assert(!/localStorage|sessionStorage|document.cookie|eval\(/.test(markup))
const scriptSource=markup.split('<script nonce="nonce">')[1].split("</script>")[0]
const syntax=require("node:child_process").spawnSync(process.execPath, ["--check"], {
  input:scriptSource, encoding:"utf8", timeout:5000, windowsHide:true
})
assert.equal(syntax.status, 0, "Embedded desk script must parse")
console.log("Passed loopback, manual actions, role proof, shift bounds, page controls and script parsing")
assert.equal(typeof openDelay,"function","Two host clocks must agree before presenting an opening")
assert.equal(openDelay("open",1000,975),25)
assert.equal(openDelay("open",1000,1002),0)
assert.throws(()=>openDelay("open",1000,749))
assert.throws(()=>openDelay("pulse",1000,999))
assert.equal(typeof holdReason,"function","Only closed failure labels can exit")
assert(!markup.includes("hasFocus") && !markup.includes('"blur"'),
       "A visible witness must work without keyboard focus")
assert(!/focus/i.test(markup))
assert(markup.includes("visibilitychange") && markup.includes("document.hidden"))
assert(markup.includes("countdown") && markup.includes("visible"))
assert(markup.includes("Witness prompt") && markup.includes("hidden-page"))
assert.equal(witnessAction({isTrusted:true,type:"click",detail:1},true),true)
assert.equal(witnessAction({isTrusted:true,type:"click",detail:1},false),false)
assert.equal(witnessAction({isTrusted:false,type:"click",detail:1},true),false)
assert.equal(witnessAction({...active,repeat:true},true),false)
assert.equal(holdReason("hidden-page"),"hidden-page")
assert.equal(holdReason("lost-focus"),"channel")
console.log("Verified manual visible witness without a foreground lock and hidden-page denial")
assert.equal(holdReason("unexpected credential or message"),"channel")
assert.equal(holdReason({reason:"anything"}),"channel")
