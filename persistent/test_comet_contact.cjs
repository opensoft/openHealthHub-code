// Run with Node 24. All signing keys here are disposable test inputs.
const assert = require("node:assert/strict")
const api = typeof makeDesk === "function" ? makeDesk : null
const scopeTest = "e".repeat(64), rolesTest = ["operator","coordinator","presence"]

async function verifyDesk() {
  const cases = []
  function test(name, run) { cases.push([name, run]) }
  async function proof(desk, role, key = require("node:crypto").generateKeyPairSync("ed25519")) {
    const pub = key.publicKey.export({type:"spki",format:"der"}).subarray(12).toString("hex")
    const message = desk.message(role, pub)
    const signature = require("node:crypto").sign(null, Buffer.from(message), key.privateKey).toString("hex")
    return {role, pub, signature}
  }
  function create(){
    assert.equal(typeof api, "function")
    return api(scopeTest)
  }
  test("restricted contact domain and manual steps",async()=>{
    const desk=create()
    assert.match(desk.message("operator","a".repeat(64)),/^openHealthHub\/persistent\/comet-contact\/v1/)
    assert.throws(()=>desk.message("open","a".repeat(64)))
    assert.throws(()=>desk.accept({role:"operator"}))
    assert.throws(()=>desk.summary())
    const w=await proof(desk,"presence")
    assert.throws(()=>desk.accept(w))
  })
  test("roster requires three distinct keys",async()=>{
    const desk=create(), pair=require("node:crypto").generateKeyPairSync("ed25519")
    desk.accept(await proof(desk,"coordinator",pair))
    const dup=await proof(desk,"presence",pair)
    assert.throws(()=>desk.accept(dup))
    assert.throws(()=>desk.summary())
  })
  test("reject duplicates, cross-role and stale signatures",async()=>{
    const desk=create(), packet=await proof(desk,"operator")
    assert.throws(()=>create().accept(packet))
    assert.throws(()=>desk.accept({...packet,role:"coordinator"}))
    assert.throws(()=>desk.accept({...packet,attendance:true}))
    desk.accept(packet)
    assert.throws(()=>desk.accept(packet))
  })
  test("expired and cancelled checks stay held",async()=>{
    const desk=create(), packet=await proof(desk,"operator")
    desk.cancel()
    assert.throws(()=>desk.accept(packet))
    const next=create()
    const real=Date.now
    try { Date.now=()=>real()+600000; assert.throws(()=>next.accept(packet)); assert.throws(()=>next.preview()) }
    finally { Date.now=real }
  })
  test("overlap proof must come from the original holders",async()=>{
    const desk=create(), crypto=require("node:crypto")
    const keys=rolesTest.map(()=>crypto.generateKeyPairSync("ed25519"))
    for(let i=0;i<3;i++) desk.accept(await proof(desk,rolesTest[i],keys[i]))
    assert.throws(()=>desk.summary())
    const wrong=await proof(desk,"operator")
    assert.throws(()=>desk.accept(wrong))
    for(let i=0;i<3;i++) desk.accept(await proof(desk,rolesTest[i],keys[i]))
    assert.deepEqual(desk.summary(),{contacts:3,overlap:true,attendance:false,grants:0,qualification_seconds:0})
  })
  test("strict origin and loopback binding",()=>{
    create()
    const origin="http://127.0.0.1:43101"
    const req={method:"POST",url:"/proof",socket:{remoteAddress:"127.0.0.1"},
               headers:{host:"127.0.0.1:43101",origin,"content-type":"application/json"}}
    assert.ok(allow(req,origin))
    for(const headers of [{origin:"null"},{host:"example.com"},{"content-type":"text/plain"}]){
      assert.ok(!allow({...req,headers:{...req.headers,...headers}},origin))
    }
    assert.ok(!allow({...req,socket:{remoteAddress:"192.0.2.1"}},origin))
    assert.ok(!allow({...req,url:"/auth"},origin))
  })
  test("only isolated tabs with a nonexportable key and deliberate action",()=>{
    create()
    assert.match(ui,/navigator\.locks\.request/)
    assert.match(ui,/ifAvailable: true/)
    assert.match(ui,/generateKey\("Ed25519", false/)
    assert.match(ui,/isTrusted/)
    assert.ok(!/localStorage|indexedDB|document\.cookie|innerHTML|exportKey\("pkcs8"/.test(ui))
  })
  let failed=0
  for (const [name,run] of cases) {
    try {await run()} catch(err){failed++;console.log(name,err.name)}
  }
  console.log(cases.length+" cases, "+failed+" failed")
  if(failed)process.exitCode=1
}
verifyDesk()