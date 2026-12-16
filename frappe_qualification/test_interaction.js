import { chromium } from "./package/index.mjs";
import assert from "node:assert/strict";
import { statSync } from "node:fs";
import * as driver from "./browser.js";

const start = "http://127.0.0.1:8080/screen";
const active = {state:"active", digest:"e".repeat(64), revision:10, source:true, destination:true};
const tests = [];
function scenario(label, operation) { tests.push([label, operation]); }
async function fixture(page, submit, role="operator", loginStatus=200) {
    await page.route("**/*", route => {
        const path = route.request().url().slice(start.length);
        if (path === "/login") return route.fulfill({status:loginStatus,json:{role},headers:{"X-Frappe-CSRF-Token":"temporary"}});
        if (path === "/submit") return submit(route);
        if (!["",".js",".css"].includes(path)) return route.abort();
        return route.fulfill({path:"./screen"+(path||".html")});
    });
    await page.goto(start);
    await page.fill("#email","operator@example.invalid");
    await page.fill("#password","temporary");
    await page.click("#login");
    await page.waitForFunction(() => !["loading","signed-out"].includes(document.querySelector("#status").dataset.state));
    const state = await page.getAttribute("#status", "data-state");
    if (loginStatus === 200 && typeof role === "string") assert.equal(state, "ready");
    return state;
}
async function settled(page) {
    await page.waitForFunction(() => document.querySelector("#status").dataset.state !== "pending");
    return page.getAttribute("#status","data-state");
}

for (const [status, role, expected] of [[503,"editor","unavailable"], [403,"editor","refused"],
        [200,["editor"],"unavailable"]]) {
    scenario("invalid sign-in " + status, async page => {
        const state = await fixture(page, route => route.abort(), role, status);
        assert.equal(state, expected);
        assert.equal(await page.locator("[data-operation]:enabled").count(), 0);
        assert.ok(await page.isHidden("#workspace"));
    });
}
scenario("close rejected browser context", async () => {
    let closed = false;
    const failing = {
        route: async () => true,
        newPage: async () => { throw new Error("page unavailable"); },
        close: async () => { closed = true; }
    };
    const client = {newContext:async () => failing};
    const request = {user:"unavailable@example.invalid", password:"temporary", slot:12, width:360};
    await assert.rejects(driver.login(request, client), /page unavailable/);
    assert.ok(closed);
});
scenario("no same-origin replay after redirect", async page => {
    let calls = 0;
    const submissions = [];
    page.on("request", request => {
        if (request.url() === start + "/submit") submissions.push(request.method());
    });
    await fixture(page, route => {
        calls++;
        if (calls === 1) return route.fulfill({status:307,headers:{Location:"/screen/submit"}});
        return route.fulfill({json:{message:{...active,state:"paused"}}});
    });
    await page.click("#pause");
    assert.equal(await settled(page), "unknown");
    assert.equal(calls, 1);
    assert.deepEqual(submissions, ["POST"]);
});
scenario("audit boundaries and invalid field values", async page => {
    const row = {time:1, run:"local", role:"operator", revision:2, operation:"pause", outcome:"allowed", counts:1};
    let rows = new Array(64).fill(row);
    await fixture(page, route => route.fulfill({json:{message:rows}}), "auditor");
    await page.click("#audit");
    assert.equal(await settled(page), "confirmed");
    assert.equal(await page.locator("#rows tr").count(), 64);
    for (const invalid of [new Array(65).fill(row), [row,{...row,role:"admin"}],
            [row,{...row,operation:"<img src=x>"}]]) {
        rows = invalid;
        await page.click("#audit");
        assert.equal(await settled(page), "unavailable");
        assert.equal(await page.locator("#rows tr, img").count(), 0);
    }
});
for (const defect of ["blank", "duplicate"]) {
    scenario("invalid audit cell " + defect, async page => {
        const row = {time:0, run:"local", role:"operator", revision:2, operation:"pause", outcome:"allowed", counts:1};
        await fixture(page, route => route.fulfill({json:{message:[row]}}), "auditor");
        await page.evaluate(kind => {
            const insert = HTMLTableSectionElement.prototype.insertRow;
            HTMLTableSectionElement.prototype.insertRow = function () {
                const tr = insert.call(this);
                queueMicrotask(() => {
                    if (kind === "blank") tr.cells[0].textContent = "";
                    else tr.append(tr.cells[0].cloneNode(true));
                });
                return tr;
            };
        }, defect);
        await assert.rejects(driver.inspectAudit(page), /Invalid audit cell/);
    });
}
scenario("retry remains pending across failed pause and review", async page => {
    let calls = 0;
    const first = Promise.withResolvers();
    await fixture(page, route => {
        const op = route.request().postDataJSON().operation;
        if (op === "retry") {
            calls++;
            if (calls === 1) {
                first.resolve(route);
                return;
            }
        }
        if (op === "review") return route.fulfill({json:{message:active}});
        return route.fulfill({status:409});
    });
    const delivery = "00000000-0000-0000-0000-000000000002";
    await page.click("#review");
    await settled(page);
    await page.fill("#delivery", delivery);
    await page.click("#retry");
    const original = await first.promise;
    await page.click("#pause");
    assert.equal(await settled(page), "unknown");
    await page.click("#review");
    assert.equal(await settled(page), "confirmed");
    await page.fill("#delivery", delivery);
    await page.locator("#retry").evaluate(button => button.click());
    const disabled = await page.isDisabled("#retry");
    const delivered = page.waitForResponse(r => r.url().endsWith("/submit") && r.status() === 200);
    await original.fulfill({json:{message:{outcome:"allowed"}}});
    await (await delivered).finished();
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    assert.equal(calls, 1);
    assert.ok(disabled);
    assert.equal(await page.innerText("#state"),"Active");
    assert.match(await page.innerText("#status"),/Review updated/);
});
scenario("private staging before browser startup", async () => {
    const info = statSync(process.cwd());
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
async function delayedRetry(page, refused) {
    const waiting = Promise.withResolvers();
    await fixture(page, route => {
        const op = route.request().postDataJSON().operation;
        if (op === "retry") {
            waiting.resolve(route);
            return;
        }
        if (refused && op === "pause") return route.fulfill({status:403});
        return route.fulfill({json:{message:op === "pause" ? {...active,state:"paused"} : active}});
    });
    await page.click("#review");
    await settled(page);
    await page.fill("#delivery","00000000-0000-0000-0000-000000000001");
    await page.click("#retry");
    const retry = await waiting.promise;
    await page.click("#pause");
    assert.equal(await settled(page), refused ? "refused" : "confirmed");
    const received = page.waitForResponse(r => r.url().endsWith("/submit"));
    await retry.fulfill({json:{message:{outcome:"allowed"}}});
    await (await received).finished();
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    if (refused) {
        assert.ok(await page.isHidden("#workspace"));
        assert.equal(await page.locator("[data-operation]:enabled").count(), 0);
    } else {
        assert.equal(await page.innerText("#state"), "Paused");
    }
    assert.match(await page.innerText("#status"), /Reconcile/);
}
scenario("late retry after emergency pause", page => delayedRetry(page, false));
scenario("late retry after refused pause", page => delayedRetry(page, true));
scenario("no redirect after mutation", async page => {
    let escaped = false;
    await fixture(page, route => route.fulfill({status:307,headers:{"Location":"https://unexpected.invalid/"}}));
    await page.route("https://unexpected.invalid/**", route => {
        escaped = true;
        return route.abort();
    });
    await page.click("#pause");
    assert.equal(await settled(page), "unknown");
    assert.equal(escaped, false);
});
scenario("reject incorrect rendered evidence", async () => {
    const fields = {state:"Active",revision:"0",digest:active.digest,source:"Granted",destination:"Pending"};
    const parse = values => driver.parseView(id => values[id]);
    assert.equal(parse(fields).destination, false);
    for (const bad of [{revision:""}, {revision:"0.0"}, {revision:"9007199254740992"}, {source:"missing"}]) {
        assert.throws(() => parse({...fields,...bad}));
    }
});
scenario("reject retained marker after reset", async () => {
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
await main();
