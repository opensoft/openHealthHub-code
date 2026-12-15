const {chromium} = require("/tmp/package");
const assert = require("node:assert/strict");
const start = "http://127.0.0.1:8080/screen";
const active = {state:"active", digest:"e".repeat(64), revision:10, source:true, destination:true};
const tests = [];
function scenario(label, operation) { tests.push([label, operation]); }
async function fixture(page, submit, role="operator") {
    await page.route("**/*", route => {
        const path = route.request().url().slice(start.length);
        if (path === "/login") return route.fulfill({json:{role},headers:{"X-Frappe-CSRF-Token":"temporary"}});
        if (path === "/submit") return submit(route);
        if (!["",".js",".css"].includes(path)) return route.abort();
        return route.fulfill({path:"/tmp/screen"+(path||".html")});
    });
    await page.goto(start);
    await page.fill("#email","operator@example.invalid");
    await page.fill("#password","temporary");
    await page.click("#login");
    await page.waitForSelector('#status[data-state="ready"]');
}
async function settled(page) {
    await page.waitForFunction(() => document.querySelector("#status").dataset.state !== "pending");
    return page.getAttribute("#status","data-state");
}

scenario("private staging before browser startup", async () => {
    const info = require("node:fs").statSync(process.cwd());
    assert.equal(info.uid, process.getuid());
    assert.equal(info.mode & 0o077, 0);
});
scenario("native feedback and a named dialog", async page => {
    await fixture(page, route => route.abort());
    assert.equal(await page.getByRole("status").evaluate(el => el.localName), "output");
    assert.ok((await page.locator("#approvalTitle").textContent()).trim());
    await page.click("#review");
    assert.equal(await settled(page), "unavailable");
    assert.match(await page.getByRole("status").innerText(), /refresh/);
});

for (const [status, contentType] of [[202,"application/json"], [206,"application/json"], [200,"text/plain"]]) {
    scenario("uncertain " + status, async page => {
        await fixture(page, route => route.fulfill({status, contentType,
            body:JSON.stringify({message:{...active,state:"paused"}})}));
        await page.click("#pause");
        assert.equal(await settled(page), "unknown");
    });
}
for (const state of ["paused","draft","disabled"]) {
    scenario("inactive " + state, async page => {
        const digest = state === "disabled" ? "" : active.digest;
        await fixture(page, route => route.fulfill({json:{message:{...active,state,digest,source:false,destination:false}}}));
        await page.click("#review");
        assert.equal(await settled(page),"confirmed");
        assert.ok(await page.isDisabled("#pause"));
    });
}
scenario("emergency during review", async page => {
    let original;
    await fixture(page, route => {
        if (route.request().postDataJSON().operation === "review") {
            original = route;
            return;
        }
        return route.fulfill({json:{message:{...active,state:"paused"}}});
    });
    await page.click("#review");
    await page.waitForSelector('#status[data-state="pending"]');
    assert.ok(await page.isEnabled("#pause"));
    await page.click("#pause");
    assert.equal(await settled(page),"confirmed");
    const received = page.waitForResponse(r => r.url().endsWith("/submit"));
    await original.fulfill({json:{message:active}});
    await (await received).finished();
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    assert.equal(await page.innerText("#state"),"Paused");
});

scenario("draft with an existing grant", async page => {
    await fixture(page, route => {
        const row = route.request().postDataJSON().operation === "review"
            ? {state:"disabled",revision:0,digest:"",source:false,destination:false}
            : {...active,state:"draft",revision:1};
        return route.fulfill({json:{message:row}});
    }, "editor");
    await page.click("#review");
    assert.equal(await settled(page),"confirmed");
    await page.click("#draft");
    assert.equal(await settled(page),"unknown");
    assert.ok(await page.isHidden("#snapshot"));
});

scenario("oversized pasted identifier", async page => {
    await fixture(page, route => route.fulfill({json:{message:active}}));
    await page.click("#review");
    await settled(page);
    const key = "00000000-0000-0000-0000-000000000001";
    await page.focus("#delivery");
    await page.keyboard.insertText(key + "x");
    assert.ok(await page.isDisabled("#retry"));
    assert.equal(await page.getAttribute("#delivery","aria-invalid"), "true");
    await page.keyboard.press("Backspace");
    assert.ok(await page.isEnabled("#retry"));
});
scenario("keyboard focus after review", async page => {
    await fixture(page, route => route.fulfill({json:{message:active}}));
    await page.focus("#review");
    await page.keyboard.press("Enter");
    await settled(page);
    assert.ok(await page.evaluate(() => document.activeElement !== document.body));
});

async function focused(page, target) {
    assert.ok(await page.locator("#"+target).evaluate(el =>
        el === document.activeElement && getComputedStyle(el).outlineStyle !== "none"));
}
for (const width of [360,1280]) {
    for (const ok of [true,false]) {
        scenario("cancel and " + (ok ? "confirm " : "recover ") + width, async page => {
            await page.setViewportSize({width, height:820});
            let calls = 0;
            await fixture(page, route => {
                if (route.request().postDataJSON().operation === "review") {
                    return route.fulfill({json:{message:{...active,state:"draft"}}});
                }
                calls++;
                if (!ok) return route.fulfill({status:409});
                return route.fulfill({json:{message:{...active, revision:11}}});
            }, "approver");
            await page.focus("#review");
            await page.keyboard.press("Enter");
            assert.equal(await settled(page), "confirmed");
            await page.focus("#publish");
            await page.keyboard.press("Enter");
            await focused(page, "cancel");
            await page.keyboard.press("Enter");
            assert.equal(calls, 0);
            await focused(page, "publish");
            await page.keyboard.press("Enter");
            await page.keyboard.press("Tab");
            await focused(page, "confirm");
            await page.keyboard.press("Enter");
            assert.equal(await settled(page), ok ? "confirmed" : "unknown");
            await focused(page, "status");
            assert.equal(calls, 1);
        });
    }
}
scenario("late retry after emergency pause", async page => {
    const waiting = Promise.withResolvers();
    await fixture(page, route => {
        const op = route.request().postDataJSON().operation;
        if (op === "retry") {
            waiting.resolve(route);
            return;
        }
        return route.fulfill({json:{message:op === "pause" ? {...active,state:"paused"} : active}});
    });
    await page.click("#review");
    await settled(page);
    await page.fill("#delivery","00000000-0000-0000-0000-000000000001");
    await page.click("#retry");
    const retry = await waiting.promise;
    await page.click("#pause");
    assert.equal(await settled(page),"confirmed");
    const received = page.waitForResponse(r => r.url().endsWith("/submit"));
    await retry.fulfill({json:{message:{outcome:"allowed"}}});
    await (await received).finished();
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    assert.equal(await page.innerText("#state"),"Paused");
    assert.match(await page.innerText("#status"),/Reconcile/);
});
scenario("no redirect after mutation", async page => {
    let escaped = false;
    await fixture(page, route => route.fulfill({status:307,headers:{"Location":"http://unexpected.invalid/"}}));
    await page.route("http://unexpected.invalid/**", route => {
        escaped = true;
        return route.abort();
    });
    await page.click("#pause");
    assert.equal(await settled(page), "unknown");
    assert.equal(escaped, false);
});
scenario("reject incorrect rendered evidence", async () => {
    const driver = require("./browser.js");
    const fields = {state:"Active",revision:"0",digest:active.digest,source:"Granted",destination:"Pending"};
    const parse = values => driver.parseView(id => values[id]);
    assert.equal(parse(fields).destination, false);
    for (const bad of [{revision:""}, {revision:"0.0"}, {revision:"9007199254740992"}, {source:"missing"}]) {
        assert.throws(() => parse({...fields,...bad}));
    }
});
scenario("reject retained marker after reset", async () => {
    const driver = require("./browser.js");
    driver.protect("example-value");
    driver.diagnostic("console example-value");
    await assert.rejects(driver.action({browser:"reset"}));
});

async function main() {
    const browser = await chromium.launch({executablePath:"/ms-playwright/chromium-1234/chrome-linux64/chrome",
        chromiumSandbox:true, headless:true});
    let failures = 0;
    for (const [label, fn] of tests) {
        const page = await browser.newPage({serviceWorkers:"block"});
        page.setDefaultTimeout(3000);
        try { await fn(page); console.log(label + " passed"); }
        catch (error) { failures++; console.log(label + " failed " + error.name); }
        finally { await page.context().close(); }
    }
    await browser.close();
    process.exitCode = failures ? 1 : 0;
}
main().catch(()=>process.exit(1));
