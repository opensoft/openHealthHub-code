"use strict";

(() => {
    const el = id => document.getElementById(id);
    const show = (id, visible) => { el(id).hidden = !visible; };
    const text = (id, value) => { el(id).textContent = value; };
    const roles = {
        editor: ["review", "draft"],
        approver: ["review", "publish", "resume"],
        operator: ["review", "pause", "retry"],
        auditor: ["audit"]
    };
    const guidance = {
        editor: "Saving a draft resets both grants. A separate approver publishes after both participants opt in.",
        approver: "Check both grants and the full policy digest before confirming this revision.",
        operator: "Pause stops releases immediately. Only a separate approver can resume the route."
    };
    const fields = ["state", "revision", "source", "destination", "digest"];
    const columns = ["time", "run", "role", "revision", "operation", "outcome", "counts"];
    const actions = new Set(["draft","review","publish","pause","resume","retry","audit","grant","revoke","restore","exchange","invalid"]);
    const actors = new Set([...Object.keys(roles),"source","destination","worker","unknown","recovery"]);
    const number = x => Number.isSafeInteger(x) && x >= 0;
    const exact = (value, names) => value && typeof value === "object" &&
        Object.keys(value).length === names.length && names.every(name => Object.hasOwn(value, name));
    const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;
    const channel = new BroadcastChannel("exchange-session");
    let userRole, token, review, confirmation;
    let generation = 0;
    let retryInFlight = null;
    let pending = "";

    function status(state, message) {
        el("status").dataset.state = state;
        text("status", message);
    }

    function blocked(id) {
        if (id === "retry" && retryInFlight !== null) return true;
        if (id === "pause" && (pending === "review" || pending === "retry")) return false;
        return Boolean(pending);
    }

    function controls() {
        const canApprove = review?.source && review?.destination;
        const state = review?.state;
        const enabled = {
            review: true, audit: true, pause: !state || state === "active",
            draft: state === "disabled" || state === "draft",
            publish: state === "draft" && canApprove,
            resume: state === "paused" && canApprove,
            retry: state === "active" && uuid.test(el("delivery").value)
        };
        for (const btn of document.querySelectorAll("[data-operation]")) {
            const allowed = roles[userRole]?.includes(btn.id);
            btn.hidden = !allowed;
            btn.disabled = blocked(btn.id) || !allowed || !enabled[btn.id];
        }
        const delivery = el("delivery");
        const malformed = delivery.value !== "" && !uuid.test(delivery.value);
        delivery.setAttribute("aria-invalid", String(malformed));
        text("retryHint", malformed ? "Enter exactly 36 characters in lowercase UUID format, including hyphens." :
            "Enter the original lowercase UUID with hyphens. A retry cannot release work on hold.");
        el("delivery").disabled = Boolean(pending) || state !== "active";
        el("login").disabled = Boolean(pending);
    }

    function cancel() {
        confirmation = null;
        el("approval").close();
        text("confirmRevision", "");
        text("confirmDigest", "");
    }

    function clearView() {
        cancel();
        review = null;
        el("delivery").value = "";
        el("rows").replaceChildren();
        for (const name of fields) text(name, "");
        show("snapshot", false);
        show("empty", true);
        show("history", false);
        text("auditHint", "Select Audit to view recent decisions for this route.");
    }

    function clearSession(state = "signed-out", message = "Signed out. Sign in to start a new session.") {
        generation++;
        retryInFlight = null;
        pending = "";
        userRole = token = null;
        clearView();
        el("signin").reset();
        text("role", "");
        text("guidance", "");
        show("workspace", false);
        document.querySelector(".identity").hidden = true;
        show("welcome", true);
        controls();
        status(state, message);
    }

    async function request(path, body, csrf) {
        const headers = {"Content-Type": "application/json"};
        if (csrf) headers["X-Frappe-CSRF-Token"] = csrf;
        return fetch("/screen/" + path, {
            mode:"same-origin", method:"POST", credentials:"same-origin", cache:"no-store",
            redirect:"error", referrerPolicy:"no-referrer", signal:AbortSignal.timeout(10000),
            headers, body:JSON.stringify(body)
        });
    }

    function validReply(reply) {
        const type = reply.headers.get("Content-Type")?.split(";")[0].trim().toLowerCase();
        return reply.status === 200 && type === "application/json";
    }

    async function signin(event) {
        event.preventDefault();
        if (pending || userRole) return;
        const turn = ++generation;
        pending = "login";
        controls();
        status("loading", "Signing in…");
        const body = {usr:el("email").value, pwd:el("password").value};
        el("signin").reset();
        try {
            const reply = await request("login", body);
            if (turn !== generation) return;
            if (reply.status === 403) {
                clearSession("refused", "Sign-in refused. Check your account and assignment.");
                return;
            }
            if (!validReply(reply)) throw new TypeError("Unexpected login response");
            const info = await reply.json();
            if (turn !== generation) return;
            const csrf = reply.headers.get("X-Frappe-CSRF-Token");
            if (!csrf || !exact(info, ["role"]) || typeof info.role !== "string" || !Object.hasOwn(roles, info.role)) {
                throw new TypeError("Invalid session response");
            }
            channel.postMessage("changed");
            userRole = info.role;
            token = csrf;
            pending = "";
            const auditOnly = userRole === "auditor";
            text("role", userRole[0].toUpperCase() + userRole.slice(1));
            text("title", auditOnly ? "Route audit" : "Assigned route");
            text("guidance", guidance[userRole] || "");
            show("decisions", auditOnly);
            show("route", !auditOnly);
            show("retryForm", userRole === "operator");
            show("welcome", false);
            show("workspace", true);
            document.querySelector(".identity").hidden = false;
            controls();
            status("ready", auditOnly ? "Ready. Select Audit to load the redacted history." :
                "Ready. Review your assigned route to see its current state.");
            el("title").focus();
        } catch {
            if (turn === generation) clearSession("unavailable", "Sign-in unavailable. Check the service and try again.");
        }
    }

    async function logout() {
        const old = token;
        const changing = Boolean(pending);
        clearSession("pending", "Signing out…");
        const turn = generation;
        channel.postMessage("changed");
        pending = "logout";
        controls();
        let closed = false;
        try {
            closed = (await request("logout", {}, old)).status === 204;
        } catch { /* The server may be unavailable. Never reuse the previous view. */ }
        if (turn !== generation) return;
        const caution = changing ? " Check the previous operation independently." : "";
        if (closed) clearSession("signed-out", "Signed out." + caution);
        else clearSession("unavailable", "Sign-out unconfirmed. Close this browser session." + caution);
        el("email").focus();
    }

    function validReview(r) {
        return exact(r, fields) && number(r.revision) &&
            ["active","paused","draft","disabled"].includes(r.state) &&
            typeof r.source === "boolean" && typeof r.destination === "boolean" &&
            typeof r.digest === "string" && (r.state === "disabled" ? r.digest === "" : /^[a-f0-9]{64}$/.test(r.digest)) &&
            (r.state !== "active" || (r.source && r.destination));
    }

    function renderReview(row) {
        if (!validReview(row)) throw new TypeError("Invalid route view");
        review = Object.freeze(row);
        text("state", row.state[0].toUpperCase() + row.state.slice(1));
        text("revision", row.revision);
        text("source", row.source ? "Granted" : "Pending");
        text("destination", row.destination ? "Granted" : "Pending");
        text("digest", row.digest || "No digest");
        show("snapshot", true);
        show("empty", false);
    }

    function validDecision(row) {
        return exact(row, columns) && number(row.time) && number(row.revision) && number(row.counts) &&
            row.run === "local" && actors.has(row.role) && actions.has(row.operation) &&
            ["allowed","denied"].includes(row.outcome);
    }

    function renderAudit(rows) {
        if (!Array.isArray(rows) || rows.length > 64 || !rows.every(validDecision)) throw new TypeError("Invalid audit rows");
        const tbody = el("rows");
        for (const row of rows) {
            const tr = tbody.insertRow();
            for (const field of columns) {
                const cell = tr.insertCell();
                cell.textContent = row[field];
                cell.dataset.field = field;
                cell.dataset.label = field === "time" ? "Time (s)" : field[0].toUpperCase() + field.slice(1);
            }
        }
        show("history", rows.length > 0);
        text("auditHint", rows.length ? "Times are seconds from the start of this run." : "No decisions for this route yet.");
    }

    function result(op, response, body) {
        if (!exact(response, ["message"])) throw new TypeError("Invalid response envelope");
        const value = response.message;
        if (op === "retry") {
            if (!exact(value, ["outcome"]) || value.outcome !== "allowed") throw new TypeError("Invalid retry result");
            status("confirmed", "Retry request accepted. Check the receiver separately to confirm delivery.");
            return;
        }
        if (op === "audit") {
            renderAudit(value);
            status("confirmed", "Audit updated.");
            return;
        }
        const expected = {draft:"draft", publish:"active", resume:"active", pause:"paused"};
        if (op !== "review" && (value?.state !== expected[op] ||
            (body.digest && value.digest !== body.digest) ||
            (number(body.revision) && value.revision !== body.revision + 1))) throw new TypeError("Unexpected route transition");
        if (op === "draft" && (value.source || value.destination)) throw new TypeError("Unexpected draft grants");
        renderReview(value);
        status("confirmed", {review:"Review updated.", draft:"Draft saved. Both participants must opt in.",
            publish:"Route published.", pause:"Route paused. Releases are blocked.", resume:"Route resumed."}[op]);
    }

    async function renderSubmission(reply, body, turn, reconcile) {
        if (turn !== generation) return;
        if (reply.status === 403) {
            const reminder = reconcile ? " Reconcile the earlier retry independently." : "";
            clearSession("refused", "Access refused. Sign in again to check your assignment." + reminder);
            return;
        }
        if (!validReply(reply)) throw new TypeError("Unexpected response status or type");
        const data = await reply.json();
        if (turn !== generation) return;
        result(body.operation, data, body);
        if (reconcile) status("confirmed", "Route paused. Reconcile the earlier retry independently.");
    }

    function finishSubmission(turn) {
        // A pause may supersede the view before the previous retry returns.
        if (turn === retryInFlight) {
            retryInFlight = null;
            if (turn !== generation) controls();
        }
        if (turn !== generation) return;
        pending = "";
        controls();
        if (document.activeElement === document.body) el("status").focus();
    }

    async function submit(body) {
        const op = body.operation;
        if (blocked(op) || !roles[userRole]?.includes(op)) return;
        const reconcile = pending === "retry";
        const turn = ++generation;
        pending = op;
        if (op === "retry") retryInFlight = turn;
        clearView();
        controls();
        status("pending", "Waiting for the exchange…");
        try {
            const reply = await request("submit", body, token);
            await renderSubmission(reply, body, turn, reconcile);
        } catch {
            if (turn !== generation) return;
            clearView();
            if (op === "review" || op === "audit") {
                status("unavailable", "Result unavailable. Check your connection and refresh the view.");
            } else {
                status("unknown", "Outcome unknown. Review current state and reconcile independently before acting again.");
            }
        } finally {
            finishSubmission(turn);
        }
    }

    function act(event) {
        const {id, disabled} = event.currentTarget;
        if (disabled || blocked(id) || !roles[userRole]?.includes(id)) return;
        const body = {operation:id};
        if (["draft","publish","resume","retry"].includes(id)) body.revision = review.revision;
        if (id === "retry") body.delivery_id = el("delivery").value;
        if (id === "publish" || id === "resume") {
            confirmation = Object.freeze({...body, digest:review.digest});
            text("approvalTitle", id === "publish" ? "Publish route?" : "Resume route?");
            text("confirmRevision", "Revision " + review.revision);
            text("confirmDigest", review.digest);
            el("approval").showModal();
            return;
        }
        void submit(body);
    }

    el("signin").addEventListener("submit", signin);
    el("logout").addEventListener("click", logout);
    el("delivery").addEventListener("input", controls);
    for (const button of document.querySelectorAll("[data-operation]")) button.addEventListener("click", act);
    el("confirm").addEventListener("click", () => { if (confirmation) void submit(confirmation); });
    el("cancel").addEventListener("click", cancel);
    el("approval").addEventListener("cancel", cancel);
    channel.onmessage = () => clearSession();
    window.addEventListener("pagehide", () => clearSession());
    window.addEventListener("pageshow", e => { if (e.persisted) clearSession(); });
    controls();
})();
