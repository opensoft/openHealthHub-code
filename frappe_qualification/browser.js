import { chromium } from "./package/index.mjs";
import assert from "node:assert/strict";
import { createInterface } from "node:readline";

const origin = "http://127.0.0.1:8080";
const url = origin + "/screen";
const pages = new Map();
const roles = {
    editor: ["draft", "review"], operator: ["pause", "retry", "review"],
    approver: ["publish", "resume", "review"], auditor: ["audit"]
};
const send = value => process.stdout.write(JSON.stringify(value) + "\n");
const allowed = new Set([url, url + ".css", url + ".js", url + "/login", url + "/submit", url + "/logout"]);
let browser, sandbox;
let problem = false;
const tokens = new WeakMap();
const protectedValues = new Set(["synthetic-rejected-argument", "sid="]);
function protect(value) {
    assert.ok(value);
    protectedValues.add(value);
}
function diagnostic(message) {
    if ([...protectedValues].some(value => message.includes(value))) problem = true;
}

async function focusByTab(page, node) {
    await node.waitFor({state:"visible"});
    assert.ok(await node.isEnabled());
    for (let i = 0; i < 24; i++) {
        if (await node.evaluate(el => el === document.activeElement)) {
            assert.ok(await node.evaluate(el => getComputedStyle(el).outlineStyle !== "none"));
            return;
        }
        await page.keyboard.press("Tab");
    }
    assert.fail("control unreachable");
}

async function key(page, id) {
    await focusByTab(page, page.locator("#" + id));
    await page.keyboard.press("Enter");
}

async function enter(page, label, value) {
    const field = page.getByLabel(label, {exact:true});
    await focusByTab(page, field);
    assert.equal(await field.inputValue(), "");
    await page.keyboard.insertText(value);
    assert.ok(await field.inputValue() === value);
}

async function status(page, state) {
    await page.locator('#status[data-state="' + state + '"]').waitFor({state:"visible"});
    assert.ok(await page.locator("#status").innerText());
}

async function check(page) {
    assert.equal(problem, false);
    assert.equal(page.url(), url);
    assert.equal(await page.evaluate(() => history.state), null);
    assert.ok(await page.evaluate(() => {
        const doc = document.documentElement;
        return !localStorage.length && !sessionStorage.length && !document.cookie &&
            doc.scrollWidth <= innerWidth && !document.body.innerText.includes("@example.invalid") &&
            document.querySelector('output#status[aria-live=polite]') && !document.querySelector("iframe,object,embed") &&
            [...document.querySelectorAll("button, dd, label, output, td, code, strong, dialog")].every(el =>
                !el.clientWidth || el.scrollWidth <= el.clientWidth + 1);
    }));
    assert.deepEqual(await page.evaluate(async () => [await indexedDB.databases(), await caches.keys()]), [[], []]);
}

async function login(q, client = browser) {
    if (pages.has(q.slot)) await pages.get(q.slot).context().close();
    protect(q.user);
    protect(q.password);
    const context = q.share != null ? pages.get(q.share).context() : await client.newContext({serviceWorkers:"block", acceptDownloads:false,
        viewport:{width:q.width, height:820}});
    let page;
    try {
        if (q.share == null) await context.route("**/*", limitTraffic);
        page = await context.newPage();
        const result = await authenticate(page, q);
        pages.set(q.slot, page);
        return result;
    } catch (error) {
        if (q.share == null) await context.close();
        else if (page) await page.close();
        throw error;
    }
}

function limitTraffic(route) {
    if (allowed.has(route.request().url())) return route.continue();
    problem = true;
    return route.abort();
}

async function authenticate(page, q) {
    const context = page.context();
    page.setDefaultTimeout(6500);
    for (const event of ["websocket", "download", "popup", "pageerror"]) page.on(event, () => { problem = true; });
    page.on("console", msg => diagnostic(msg.text()));
    page.on("response", r => {
        if (r.headers()["cache-control"] !== "no-store") problem = true;
    });
    const probe = await context.request.get(url, {maxRedirects:0});
    if (probe.status() !== 200) throw new Error("screen status " + probe.status());
    const entry = await page.goto(url);
    assert.equal(entry.status(), 200);
    assert.ok(entry.headers()["content-security-policy"].includes("frame-ancestors 'none'"));
    await enter(page, "Email", q.user);
    await enter(page, "Password", q.password);
    const [loginReply] = await Promise.all([
        page.waitForResponse(r => r.url() === url + "/login"), key(page, "login")
    ]);
    const token = loginReply.headers()["x-frappe-csrf-token"];
    protect(token);
    tokens.set(page, token);
    await status(page, "ready");
    const cookies = await context.cookies();
    assert.equal(cookies.length, 1);
    assert.ok(cookies[0].secure);
    protect(cookies[0].value);
    assert.ok(cookies[0].httpOnly && cookies[0].name === "sid" && cookies[0].sameSite === "Strict");
    assert.equal(await page.locator("#password").inputValue(), "");
    const role = (await page.locator("#role").innerText()).toLowerCase();
    assert.deepEqual((await page.locator("[data-operation]:visible").evaluateAll(ns => ns.map(n=>n.id))).sort(), roles[role]);
    await check(page);
    return {role};
}

function parseView(text) {
    const revision = text("revision");
    assert.match(revision, /^(0|[1-9]\d*)$/);
    assert.ok(Number.isSafeInteger(Number(revision)));
    function granted(field) {
        const label = text(field);
        assert.ok(["Granted", "Pending"].includes(label));
        return label === "Granted";
    }
    return {state:text("state").toLowerCase(), revision:Number(revision),
        digest:text("digest") === "No digest" ? "" : text("digest"),
        source:granted("source"), destination:granted("destination")};
}

async function snapshot(page) {
    await status(page,"confirmed");
    await check(page);
    const fields = await page.evaluate(() => Object.fromEntries(
        ["state","revision","digest","source","destination"].map(id =>
            [id, document.getElementById(id).innerText.trim()])));
    return parseView(id => fields[id]);
}

async function approval(page, target) {
    const digest = await page.locator("#digest").innerText();
    const revision = await page.locator("#revision").innerText();
    await key(page,target);
    const dialog = page.getByRole("dialog");
    await dialog.waitFor({state:"visible"});
    assert.match(digest, /^[a-f0-9]{64}$/);
    assert.equal(await dialog.locator("#confirmDigest").innerText(), digest);
    assert.equal(await dialog.locator("#confirmRevision").innerText(), "Revision " + revision);
    await check(page);
}

async function submitApproval(page, target) {
    await approval(page, target);
    await key(page,"confirm");
    await page.waitForFunction(() => document.querySelector("#status").dataset.state !== "pending");
    return (await page.locator("#state").innerText()).toLowerCase();
}

async function retired(page) {
    await status(page, "signed-out");
    for (const field of ["digest","confirmDigest","revision","role"]) {
        assert.equal(await page.locator("#"+field).textContent(), "");
    }
    assert.equal(await page.locator("[data-operation]:enabled, #rows tr").count(), 0);
    await check(page);
}

async function delayedReview(page) {
    // Hold parsing of a real same-origin response. A driver-side fetch uses
    // different headers and cannot stand in for an authenticated browser.
    await page.evaluate(() => {
        const read = Response.prototype.json;
        const hold = Promise.withResolvers();
        window.releaseReply = hold.resolve;
        Response.prototype.json = async function () {
            Response.prototype.json = read;
            const body = await read.call(this);
            window.validReview = this.status === 200 && /^[a-f0-9]{64}$/.test(body.message.digest);
            await hold.promise;
            window.replyDelivered = true;
            return body;
        };
    });
    await key(page, "review");
    await status(page, "pending");
    await page.waitForFunction(() => window.validReview);
    await key(page, "logout");
    await retired(page);
    await page.evaluate(() => window.releaseReply());
    await page.waitForFunction(() => window.replyDelivered);
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    await retired(page);
}

async function fault(page, kind) {
    if (kind === "double") {
        await page.locator("#draft").evaluate(button => { button.click(); button.click(); });
        await status(page, "unknown");
        assert.ok((await page.locator("#status").innerText()).includes("Review"));
    } else if (kind === "late") {
        await delayedReview(page);
    } else {
        await key(page, "review");
        await status(page, "unavailable");
        assert.equal(await page.locator("#digest").textContent(), "");
    }
    return {};
}

const auditFields = ["time","run","role","revision","operation","outcome","counts"];
function auditRow(cells) {
    assert.deepEqual(cells.map(([field]) => field), auditFields, "Invalid audit cell sequence");
    const row = Object.fromEntries(cells);
    for (const field of ["time","revision","counts"]) {
        assert.match(row[field], /^(0|[1-9]\d*)$/, "Invalid audit cell text");
        row[field] = Number(row[field]);
        assert.ok(Number.isSafeInteger(row[field]), "Invalid audit cell number");
    }
    return row;
}

async function inspectAudit(page) {
    await key(page,"audit");
    await status(page,"confirmed");
    const cells = await page.locator("#rows tr").evaluateAll(nodes => nodes.map(node =>
        [...node.cells].map(cell => [cell.dataset.field, cell.textContent])));
    const rows = cells.map(auditRow);
    await check(page);
    return rows;
}

// Runs in the page realm, without access to the driver's credentials.
async function attempt({data, csrf}) {
    const headers = {"Content-Type":"application/json"};
    if (csrf) headers["X-Frappe-CSRF-Token"] = csrf;
    const result = await fetch("/screen/submit", {method:"POST",mode:"same-origin",
        headers, referrerPolicy:"no-referrer", signal:AbortSignal.timeout(6500),
        body:JSON.stringify(data)});
    return (await result.text()) === "" ? result.status : 0;
}

async function negative(page, body) {
    const csrf = tokens.get(page);
    const outcomes = [
        await page.evaluate(attempt, {data:body}),
        await page.evaluate(attempt, {data:{...body, role:"synthetic-rejected-argument"}, csrf}),
        await page.evaluate(attempt, {data:body, csrf})
    ];
    assert.deepEqual(outcomes, [403, 403, 409]);
    await check(page);
    return {};
}

async function action(q) {
    const op = q.browser;
    if (op === "reset") {
        for (const context of new Set([...pages.values()].map(p => p.context()))) await context.close();
        pages.clear();
        assert.equal(problem, false);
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
    case "publish": case "resume": await submitApproval(p,op); return snapshot(p);
    case "retry":
        protect(q.key);
        await enter(p, "Delivery ID", q.key);
        await key(p,"retry");
        await p.locator('#status:is([data-state="confirmed"],[data-state="unknown"])').waitFor();
        assert.equal(await p.locator("#delivery").inputValue(),"");
        assert.ok(!(await p.locator("body").innerText()).includes(q.key));
        await check(p);
        return (await p.locator("#status").getAttribute("data-state")) === "confirmed"
            ? "accepted" : p.locator("#status").innerText();
    case "signout":
        await key(p,"logout");
        await retired(p);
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
        await retired(p);
        break;
    case "audit": return inspectAudit(p);
    case "denials": return negative(p, q.body);
    case "retired": await retired(p); break;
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
        try {
            const ok = await action(request);
            assert.equal(problem, false);
            send({ok});
        }
        catch (error) {
            const where = /browser\.js:(\d+)/.exec(String(error.stack));
            const code = /^screen status (\d{3})$/.exec(error.message);
            send({failure:where ? Number(where[1]) : 0, status:code ? Number(code[1]) : 0});
        }
    }
    await browser.close();
}
export {parseView, protect, diagnostic, action, login, inspectAudit};
if (import.meta.main) await main();
