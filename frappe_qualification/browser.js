"use strict";
const { chromium } = require("/tmp/package");
const assert = require("node:assert/strict");
const { createInterface } = require("node:readline");

const origin = "http://127.0.0.1:8080";
const url = origin + "/screen";
const pages = new Map();
const roles = {
    editor: ["draft", "review"], operator: ["pause", "retry", "review"],
    approver: ["publish", "resume", "review"], auditor: ["audit"]
};
const send = value => process.stdout.write(JSON.stringify(value) + "\n");
const allowed = [url, url + ".css", url + ".js", url + "/login", url + "/submit", url + "/logout"];
let browser, problem, sandbox;

async function key(page, id) {
    const node = page.locator("#" + id);
    await node.waitFor({state:"visible"});
    assert.equal(await node.isEnabled(), true, id);
    for (let i = 0; i < 24; i++) {
        if (await node.evaluate(el => el === document.activeElement)) {
            assert.ok(await node.evaluate(el => getComputedStyle(el).outlineStyle !== "none"));
            await page.keyboard.press("Enter");
            return;
        }
        await page.keyboard.press("Tab");
    }
    assert.fail("control unreachable");
}

async function status(page, state) {
    await page.locator('#status[data-state="' + state + '"]').waitFor({state:"visible"});
    assert.ok(await page.locator("#status").innerText());
}

async function check(page) {
    assert.equal(problem, false);
    assert.equal(page.url(), url);
    assert.ok(await page.evaluate(() => {
        const doc = document.documentElement;
        return !localStorage.length && !sessionStorage.length && !document.cookie &&
            doc.scrollWidth <= innerWidth && !document.body.innerText.includes("@example.invalid") &&
            document.querySelector('[role=status]') && !document.querySelector("iframe,object,embed") &&
            [...document.querySelectorAll("button, dd, label, output, td")].every(el =>
                !el.clientWidth || el.scrollWidth <= el.clientWidth + 1);
    }));
    assert.deepEqual(await page.evaluate(async () => [await indexedDB.databases(), await caches.keys()]), [[], []]);
}

async function login(q) {
    if (pages.has(q.slot)) await pages.get(q.slot).context().close();
    const context = await browser.newContext({serviceWorkers:"block", acceptDownloads:false,
        viewport:{width:q.width, height:820}});
    await context.route("**/*", route => {
        if (allowed.includes(route.request().url())) return route.continue();
        problem = true;
        return route.abort();
    });
    const page = await context.newPage();
    page.setDefaultTimeout(6500);
    for (const event of ["websocket", "download", "popup", "pageerror"]) page.on(event, () => { problem = true; });
    page.on("console", msg => {
        if ([q.user, q.password, "synthetic-rejected-argument", "sid="].some(x => msg.text().includes(x))) problem = true;
    });
    page.on("response", r => {
        if (r.headers()["cache-control"] !== "no-store") problem = true;
    });
    const probe = await context.request.get(url, {maxRedirects:0});
    if (probe.status() !== 200) throw new Error("screen status " + probe.status());
    const entry = await page.goto(url);
    assert.equal(entry.status(), 200);
    assert.ok(entry.headers()["content-security-policy"].includes("frame-ancestors 'none'"));
    await page.getByLabel("Email").fill(q.user);
    await page.getByLabel("Password", {exact:true}).fill(q.password);
    await key(page, "login");
    await status(page, "ready");
    const cookies = await context.cookies();
    assert.equal(cookies.length, 1);
    assert.ok(cookies[0].httpOnly && cookies[0].name === "sid" && cookies[0].sameSite === "Strict");
    assert.equal(await page.locator("#password").inputValue(), "");
    const role = (await page.locator("#role").innerText()).toLowerCase();
    assert.deepEqual((await page.locator("[data-operation]:visible").evaluateAll(ns => ns.map(n=>n.id))).sort(), roles[role]);
    await check(page);
    pages.set(q.slot, page);
    return {role};
}

async function snapshot(page) {
    await status(page,"confirmed");
    await check(page);
    return page.evaluate(() => {
        const text = id => document.getElementById(id).innerText.trim();
        return {state:text("state").toLowerCase(), revision:Number(text("revision")),
            digest:text("digest") === "No digest" ? "" : text("digest"),
            source:text("source")==="Granted", destination:text("destination")==="Granted"};
    });
}

async function approval(page, target) {
    const digest = await page.locator("#digest").innerText();
    const revision = await page.locator("#revision").innerText();
    await key(page,target);
    const dialog = page.getByRole("dialog");
    assert.ok((await dialog.innerText()).includes(digest) && (await dialog.innerText()).includes(revision));
}

async function submitApproval(page, target) {
    await approval(page, target);
    await key(page,"confirm");
    return page.evaluate(async () => {
        while (document.querySelector("#status").dataset.state === "pending") {
            await new Promise(resolve => setTimeout(resolve, 20));
        }
        return document.querySelector("#state").innerText.toLowerCase();
    });
}

async function fault(page, kind) {
    if (kind === "double") {
        await page.locator("#draft").evaluate(button => { button.click(); button.click(); });
        await status(page, "unknown");
        assert.ok((await page.locator("#status").innerText()).includes("Review"));
    } else if (kind === "late") {
        let release;
        const held = new Promise(resolve => { release = resolve; });
        await page.route(url + "/submit", async route => {
            const response = await route.fetch();
            await held;
            await route.fulfill({response}).catch(()=>{});
        }, {times:1});
        await key(page, "review");
        await status(page, "pending");
        await key(page, "logout");
        release();
        await status(page, "signed-out");
        assert.equal(await page.locator("#digest").textContent(), "");
    } else {
        await key(page, "review");
        await status(page, "unavailable");
        assert.equal(await page.locator("#digest").textContent(), "");
    }
    return {};
}

async function inspectAudit(page) {
    await key(page,"audit");
    await status(page,"confirmed");
    const rows = await page.locator("#rows tr").evaluateAll(nodes => nodes.map(node =>
        Object.fromEntries([...node.cells].map(cell => [cell.dataset.field,
            ["time","revision","counts"].includes(cell.dataset.field) ? Number(cell.textContent) : cell.textContent]))));
    await check(page);
    return rows;
}

async function negative(page) {
    const denied = await page.evaluate(async () => {
        const result = await fetch("/screen/submit", {method:"POST",mode:"same-origin",
            headers:{"Content-Type":"application/json"},body:JSON.stringify({operation:"pause",role:"synthetic-rejected-argument"})});
        return result.status === 403 && !(await result.text());
    });
    assert.ok(denied);
    await check(page);
    return {};
}

async function action(q) {
    const op = q.browser;
    if (op === "reset") {
        for (const page of pages.values()) await page.context().close();
        pages.clear();
        problem = false;
        return {};
    }
    if (op === "login") return login(q);
    if (op === "overlap") return Promise.all([0,4].map(slot => action({browser:"review",slot})));
    if (op === "race") return Promise.all([1,5].map(i=>submitApproval(pages.get(i),"publish")));
    const p = pages.get(q.slot);
    switch (op) {
    case "review": case "draft": case "pause":
        await key(p,op);
        return snapshot(p);
    case "disabled": assert.ok(await p.locator("#"+q.target).isDisabled()); break;
    case "cancel": await approval(p,q.target); await key(p,"cancel"); break;
    case "prompt": await approval(p,q.target); break;
    case "stale": await key(p,"confirm"); await status(p,"unknown"); break;
    case "resume": await submitApproval(p,op); return snapshot(p);
    case "retry":
        await p.getByLabel("Delivery ID").fill(q.key);
        await key(p,"retry");
        await p.locator('#status:is([data-state="confirmed"],[data-state="unknown"])').waitFor();
        assert.equal(await p.locator("#delivery").inputValue(),"");
        assert.ok(!(await p.locator("body").innerText()).includes(q.key));
        await check(p);
        return (await p.locator("#status").getAttribute("data-state")) === "confirmed"
            ? "accepted" : p.locator("#status").innerText();
    case "signout":
        await key(p,"logout");
        await status(p,"signed-out");
        assert.deepEqual(await p.context().cookies(), []);
        break;
    case "refused":
        await key(p,"review");
        await status(p,"refused");
        assert.equal(await p.locator("#digest").textContent(),"");
        break;
    case "history":
        await p.goto("about:blank");
        await p.goBack();
        await status(p,"signed-out");
        assert.equal(await p.locator("#digest").textContent(),"");
        break;
    case "audit": return inspectAudit(p);
    case "denials": return negative(p);
    case "safety":
        await p.route(url + "/submit", route => route.fulfill({json:{message:[{operation:"<img src=x>"}]},
            headers:{"Cache-Control":"no-store"}}), {times:1});
        await key(p,"audit");
        await status(p,"unavailable");
        assert.equal(await p.locator("#rows tr, img").count(),0);
        break;
    case "double": case "late": case "unavailable": return fault(p,op);
    default: assert.fail("unrecognized browser action");
    }
    await check(p);
    return {};
}

async function main() {
    browser = await chromium.launch({executablePath:"/ms-playwright/chromium-1234/chrome-linux64/chrome",
        chromiumSandbox:true, headless:true, timeout:15000});
    assert.equal(browser.version(),"151.0.7922.34");
    sandbox = await browser.newPage({serviceWorkers:"block"});
    await sandbox.goto("chrome://sandbox/");
    assert.match(await sandbox.locator("body").innerText(), /adequately sandboxed/);
    await sandbox.goto("about:blank");
    send("sandbox");
    for await (const line of createInterface({input:process.stdin})) {
        const request = JSON.parse(line);
        try { send({ok:await action(request)}); }
        catch (error) {
            const where = String(error.stack).match(/browser\.js:(\d+)/);
            const code = /^screen status ([0-9]{3})$/.exec(error.message);
            send({failure:where ? Number(where[1]) : 0, status:code ? Number(code[1]) : 0});
        }
    }
    await browser.close();
}
main().catch(()=>process.exit(1));
