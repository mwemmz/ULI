// ULI PFP registration API: accounts, saved drafts, DPO Pay by Network checkout.
const enc = new TextEncoder();
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const rnd = (n = 32) => hex(crypto.getRandomValues(new Uint8Array(n)));
const now = () => Math.floor(Date.now() / 1000);

// Package prices per person, in USD. Confirm with ULI before going live.
const PACKAGES = {
  individual: { label: "Non-profit and individual", price: 1500, min: 1, max: 1 },
  group: { label: "Corporate or sponsored group (3 or more people from your organisation)", price: 1850, min: 1, max: 1 },
  corporate_single: { label: "Corporate or sponsored individual (fewer than 3 people from your organisation)", price: 2100, min: 1, max: 1 },
};
const CURRENCY = "USD";
const SESSION_DAYS = 30;

const json = (o, s = 200, h = {}) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store", ...h } });
const bad = (m, s = 400) => json({ error: m }, s);

async function pbkdf2(pw, salt) {
  const k = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", salt: enc.encode(salt), iterations: 100000, hash: "SHA-256" }, k, 256));
}
const sha = async (s) => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
const same = (a, b) => a.length === b.length && [...a].reduce((r, c, i) => r | (c.charCodeAt(0) ^ b.charCodeAt(i)), 0) === 0;

function cookie(token, maxAge) {
  return `uli_s=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}
async function user(req, env) {
  const m = /(?:^|;\s*)uli_s=([a-f0-9]+)/.exec(req.headers.get("cookie") || "");
  if (!m) return null;
  const row = await env.DB.prepare("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires>?").bind(await sha(m[1]), now()).first();
  return row || null;
}
const pub = (u) => ({ id: u.id, email: u.email, name: u.name, phone: u.phone || "", country: u.country || "" });
const clean = (s, n = 200) => String(s ?? "").trim().slice(0, n);
const okEmail = (e) => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e) && e.length <= 160;

async function startSession(env, uid) {
  const t = rnd(32);
  await env.DB.prepare("INSERT INTO sessions(token,user_id,expires) VALUES(?,?,?)").bind(await sha(t), uid, now() + SESSION_DAYS * 86400).run();
  return cookie(t, SESSION_DAYS * 86400);
}

// ---- DPO Pay by Network (API v6, XML)
const xmlEsc = (s) => String(s).replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\uFFFE\uFFFF]/g, "").replace(/[<>&'"]/g, (c) => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", "'": "&apos;", '"': "&quot;" }[c]));
const cleanKey = (v) => String(v == null ? "" : v).replace(/[^A-Za-z0-9-]/g, "");
const tag = (x, t) => (new RegExp(`<${t}>([\\s\\S]*?)</${t}>`).exec(x) || [])[1] || "";
async function dpo(env, xml) {
  const r = await fetch(env.DPO_API || "https://secure.3gdirectpay.com/API/v6/", { method: "POST", headers: { "content-type": "application/xml" }, body: xml });
  return r.text();
}
async function createToken(env, reg, u, origin) {
  const d = new Date().toISOString().slice(0, 16).replace("T", " ").replace(/-/g, "/");
  const nm = String(u.name || "").trim().split(/\s+/), first = nm[0] || "-", last = nm.slice(1).join(" ") || "-";
  const mk = (cust) => `<?xml version="1.0" encoding="utf-8"?><API3G><CompanyToken>${xmlEsc(cleanKey(env.DPO_COMPANY_TOKEN))}</CompanyToken><Request>createToken</Request><Transaction><PaymentAmount>${reg.amount.toFixed(2)}</PaymentAmount><PaymentCurrency>${CURRENCY}</PaymentCurrency><CompanyRef>${xmlEsc(reg.ref)}</CompanyRef><RedirectURL>${xmlEsc(origin + env.RETURN_PATH)}</RedirectURL><BackURL>${xmlEsc(origin + env.RETURN_PATH + "?cancelled=1")}</BackURL><CompanyRefUnique>1</CompanyRefUnique><PTL>30</PTL>${cust ? `<customerFirstName>${xmlEsc(first)}</customerFirstName><customerLastName>${xmlEsc(last)}</customerLastName><customerEmail>${xmlEsc(u.email)}</customerEmail>` : ""}</Transaction><Services><Service><ServiceType>${xmlEsc(cleanKey(env.DPO_SERVICE_TYPE))}</ServiceType><ServiceDescription>${xmlEsc("Presencing Foundation Programme 2027, " + reg.ref)}</ServiceDescription><ServiceDate>${d}</ServiceDate></Service></Services></API3G>`;
  let out = await dpo(env, mk(true));
  if (tag(out, "Result") === "804") out = await dpo(env, mk(false));
  if (tag(out, "Result") !== "000") throw new Error("DPO createToken " + tag(out, "Result") + " " + tag(out, "ResultExplanation") + " (token " + String(env.DPO_COMPANY_TOKEN || "").length + "/" + cleanKey(env.DPO_COMPANY_TOKEN).length + " chars, service " + String(env.DPO_SERVICE_TYPE || "").length + "/" + cleanKey(env.DPO_SERVICE_TYPE).length + " chars)");
  return { token: tag(out, "TransToken"), ref: tag(out, "TransRef") };
}
async function verifyToken(env, token) {
  const xml = `<?xml version="1.0" encoding="utf-8"?><API3G><CompanyToken>${xmlEsc(cleanKey(env.DPO_COMPANY_TOKEN))}</CompanyToken><Request>verifyToken</Request><TransactionToken>${xmlEsc(token)}</TransactionToken></API3G>`;
  const out = await dpo(env, xml);
  return { code: tag(out, "Result"), explanation: tag(out, "ResultExplanation"), amount: parseFloat(tag(out, "TransactionAmount")) || 0, currency: tag(out, "TransactionCurrency"), ref: tag(out, "CompanyRef") };
}

// ---- email: uses a Cloudflare send_email binding named EMAIL when present, always logs to outbox
let ORIGIN = "";
const otp = () => String(100000 + (crypto.getRandomValues(new Uint32Array(1))[0] % 900000));
async function sendOtp(env, to, first, code) {
  await mail(env, to, "Your Ubuntu.Lab Institute confirmation code", `Hello ${first},\n\nYour confirmation code is ${code}. It works for 15 minutes.\n\nIf you did not create an account, you can ignore this email.\n\nUbuntu.Lab Institute`);
}
async function mail(env, to, subject, body, attach) {
  const r = await env.DB.prepare("INSERT INTO outbox(to_addr,subject,body,created) VALUES(?,?,?,?)").bind(to, subject, body, now()).run();
  try {
    if (env.RESEND_API_KEY && env.MAIL_FROM) {
      const res = await fetch("https://api.resend.com/emails", { method: "POST", headers: { authorization: "Bearer " + env.RESEND_API_KEY, "content-type": "application/json" }, body: JSON.stringify({ from: env.MAIL_FROM, to: [to], subject, text: body, ...(attach ? { attachments: [attach] } : {}) }) });
      if (!res.ok) throw new Error("resend " + res.status + " " + (await res.text()).slice(0, 200));
    } else if (env.EMAIL && env.MAIL_FROM) {
      await env.EMAIL.send({ to, from: env.MAIL_FROM, subject, text: body });
    } else return;
    await env.DB.prepare("UPDATE outbox SET sent=1 WHERE id=?").bind(r.meta.last_row_id).run();
  } catch (e) { console.log("mail failed", to, String(e)); }
}
const mgmtList = (env) => String(env.MGMT_EMAILS || "").split(/[,;\s]+/).filter(Boolean);
const money = (n) => CURRENCY + " " + Number(n).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const PROG = "Presencing Foundation Programme 2027, 14 to 17 March 2027, Safari Park Hotel & Casino, Nairobi";

// ---- instalment schedule: first part due today, last by the deadline, the rest spaced evenly between
function schedule(total, n, deadline) {
  const day = (d) => d.toISOString().slice(0, 10);
  const today = new Date(); today.setUTCHours(0, 0, 0, 0);
  let end = new Date(deadline + "T00:00:00Z"); if (end < today) end = today;
  const cents = Math.round(total * 100), base = Math.floor(cents / n), out = [];
  for (let i = 0; i < n; i++) {
    const amt = (i === n - 1 ? cents - base * (n - 1) : base) / 100;
    const due = n === 1 ? end : i === 0 ? today : i === n - 1 ? end : new Date(today.getTime() + ((end - today) * i) / (n - 1));
    out.push({ seq: i + 1, amount: amt, due: day(due) });
  }
  return out;
}
async function regView(env, reg) {
  const pays = (await env.DB.prepare("SELECT id,seq,amount,due,status,method,paid_at FROM payments WHERE reg_id=? ORDER BY seq").bind(reg.id).all()).results;
  const proofs = (await env.DB.prepare("SELECT id,filename,created FROM proofs WHERE reg_id=? ORDER BY id").bind(reg.id).all()).results;
  const invoices = (await env.DB.prepare("SELECT to_name,to_email,created FROM invoices WHERE reg_id=? ORDER BY id").bind(reg.id).all()).results;
  const paid = pays.filter((p) => p.status === "paid").reduce((a, p) => a + p.amount, 0);
  const d = JSON.parse(reg.data);
  return { ref: reg.ref, status: reg.status, package: PACKAGES[reg.package]?.label || reg.package, count: reg.count, amount: reg.amount, currency: reg.currency, paid, balance: Math.max(0, reg.amount - paid), payments: pays, proofs, invoices, people: (d.participants || []).map((x) => x.name), billing: d.billing || {} };
}
function summary(reg, data) {
  const p = PACKAGES[reg.package];
  const people = (data.participants || []).map((x, i) => `  ${i + 1}. ${x.name} (${x.email})${x.why ? "\n     Reason: " + x.why : ""}`).join("\n");
  return `Reference: ${reg.ref}\nProgramme: ${PROG}\nPackage: ${p.label}\nParticipants: ${reg.count}\n${people}\nOrganisation: ${data.organisation || "-"}\nSector: ${data.sector || "-"}\nTotal: ${money(reg.amount)}`;
}
const planText = (pays) => pays.map((p) => `  ${p.seq}. ${money(p.amount)} due ${p.due}${p.status === "paid" ? " (paid)" : ""}`).join("\n");
async function everyone(env, reg, u) {
  const data = JSON.parse(reg.data), who = new Map([[u.email.toLowerCase(), u.name]]);
  (data.participants || []).forEach((x) => who.set(x.email.toLowerCase(), x.name));
  return who;
}
async function notifyRegistered(env, reg, u) {
  const data = JSON.parse(reg.data), v = await regView(env, reg), s = summary(reg, data), mg = mgmtList(env);
  for (const [addr, nm] of await everyone(env, reg, u)) await mail(env, addr, "Your seat at the Presencing Foundation Programme 2027 is saved", `Dear ${nm},\n\nThank you for registering. Your seat is saved. Your registration is complete once the full amount has been paid.\n\n${s}\n\nPayment plan:\n${planText(v.payments)}\n\nYou can sign in at ${ORIGIN}${env.RETURN_PATH} at any time to pay, upload proof of payment or ask for an invoice.\n\nQuestions? Write to ${mg[0] || "info@ubuntulabinstitute.com"}.\n\nUbuntu.Lab Institute`);
  for (const a of mg) await mail(env, a, "New PFP 2027 registration: " + reg.ref, `A new registration for the PFP 2027 has been submitted.\n\nView it in the admin console: ${ORIGIN}/a/admin/\n\nRegistered by: ${u.name} <${u.email}>, ${u.phone || "no phone"}, ${u.country || "no country"}\n${s}\nBilling: ${data.billing?.name || "-"} <${data.billing?.email || "-"}>, ${data.billing?.country || "-"}\nHeard about us: ${data.heard || "-"}\n\nPayment plan:\n${planText(v.payments)}`);
}
// called whenever a payment row turns paid (online or confirmed by staff)
async function afterPaid(env, regId, pay) {
  const reg = await env.DB.prepare("SELECT * FROM registrations WHERE id=?").bind(regId).first();
  const u = await env.DB.prepare("SELECT * FROM users WHERE id=?").bind(reg.user_id).first();
  const v = await regView(env, reg), complete = v.balance <= 0.005, mg = mgmtList(env);
  await env.DB.prepare("UPDATE registrations SET status=?,paid_at=? WHERE id=?").bind(complete ? "paid" : "partial", complete ? now() : null, reg.id).run();
  const to = new Set([u.email.toLowerCase()]); const be = (JSON.parse(reg.data).billing || {}).email; if (be) to.add(be.toLowerCase());
  for (const a of to) await mail(env, a, complete ? "Your PFP 2027 registration is complete" : "Payment received for the PFP 2027", `Dear ${u.name},\n\nWe have received ${money(pay.amount)} for reference ${reg.ref}.\nPaid so far: ${money(v.paid)}\nBalance: ${money(v.balance)}\n\n${complete ? "Your registration is now complete. We will be in touch with practical details." : "Remaining payments:\n" + planText(v.payments)}\n\nUbuntu.Lab Institute`);
  if (complete) for (const [addr, nm] of await everyone(env, reg, u)) if (addr !== u.email.toLowerCase()) await mail(env, addr, "Your PFP 2027 registration is complete", `Dear ${nm},\n\nYour place at the ${PROG} is confirmed.\n\nUbuntu.Lab Institute`);
  for (const a of mg) await mail(env, a, (complete ? "Registration complete: " : "Payment received: ") + reg.ref, `${u.name} <${u.email}> paid ${money(pay.amount)} (instalment ${pay.seq}).\nPaid so far: ${money(v.paid)} of ${money(reg.amount)}. Balance: ${money(v.balance)}.\nStatus: ${complete ? "complete" : "partly paid"}\n\n${ORIGIN}/a/admin/`);
}

// ---- validation of the registration payload
function validate(d) {
  const e = [];
  if (!PACKAGES[d.package]) e.push("Choose how you wish to register.");
  const p = PACKAGES[d.package];
  const ps = Array.isArray(d.participants) ? d.participants : [];
  if (p && (ps.length < p.min || ps.length > p.max)) e.push(`This option needs ${p.min === p.max ? p.min : p.min + " to " + p.max} participant(s).`);
  ps.forEach((x, i) => { if (!clean(x.name) || !okEmail(clean(x.email))) e.push(`Participant ${i + 1} needs a name and a valid email.`); else if (!clean(x.why, 600)) e.push(`Participant ${i + 1} needs a reason for taking part.`); });
  if (!clean(d.organisation)) e.push("Organisation is required.");
  if (!clean(d.sector)) e.push("Sector is required.");
  if (!clean(d.heard)) e.push("Tell us how you heard about the programme.");
  if (!clean(d.billing?.name) || !okEmail(clean(d.billing?.email))) e.push("Billing name and a valid billing email are required.");
  const m = d.plan?.mode; if (m !== "full" && m !== "installments") e.push("Choose how you would like to pay."); else if (m === "installments" && !(d.plan.n >= 2 && d.plan.n <= 4)) e.push("Choose 2 to 4 instalments.");
  return e;
}

const iso = (t) => (t ? new Date(t * 1000).toISOString().slice(0, 16).replace("T", " ") : "");
async function adminData(env) {
  const regs = (await env.DB.prepare("SELECT r.*,u.name uname,u.email uemail FROM registrations r JOIN users u ON u.id=r.user_id ORDER BY r.id DESC").all()).results;
  const registrations = [], toConfirm = [];
  for (const r of regs) {
    const d = JSON.parse(r.data), v = await regView(env, r);
    registrations.push({ ref: r.ref, status: r.status, name: r.uname, email: r.uemail, organisation: d.organisation, sector: d.sector, heard: d.heard, package: v.package, count: r.count, people: (d.participants || []).map((x) => `${x.name} <${x.email}>`).join("; "), amount: r.amount, paid: v.paid, balance: v.balance, currency: r.currency, created: iso(r.created), plan: v.payments.map((p) => `${p.amount} by ${p.due}${p.status === "paid" ? " paid" : ""}`).join(" | "), proofs: v.proofs.length, invoices: v.invoices.length });
    if (v.proofs.length || v.invoices.length) v.payments.filter((p) => p.status !== "paid").forEach((p) => toConfirm.push({ id: p.id, ref: r.ref, name: r.uname, seq: p.seq, amount: p.amount, due: p.due, proofs: v.proofs.map((x) => ({ id: x.id, filename: x.filename })), invoiced: v.invoices.length > 0 }));
  }
  const drafts = (await env.DB.prepare("SELECT u.name,u.email,d.step,d.updated FROM drafts d JOIN users u ON u.id=d.user_id ORDER BY d.updated DESC").all()).results.map((x) => ({ name: x.name, email: x.email, step: x.step, updated: iso(x.updated) }));
  const accounts = (await env.DB.prepare("SELECT COUNT(*) c FROM users").first()).c;
  const enquiries = (await env.DB.prepare("SELECT name,email,topic,message,created FROM enquiries ORDER BY id DESC LIMIT 100").all()).results.map((x) => ({ ...x, created: iso(x.created) }));
  const by = {}; registrations.forEach((r) => { by[r.package] = (by[r.package] || 0) + r.count; });
  return { totals: { accounts, inProgress: drafts.length, registrations: registrations.length, participants: registrations.reduce((a, r) => a + r.count, 0), complete: registrations.filter((r) => r.status === "paid").length, partial: registrations.filter((r) => r.status === "partial").length, revenue: registrations.reduce((a, r) => a + r.paid, 0), outstanding: registrations.reduce((a, r) => a + r.balance, 0), currency: CURRENCY, byPackage: by }, registrations, toConfirm, drafts, enquiries };
}

async function api(req, env, url) {
  const path = url.pathname.replace(/^\/api/, "");
  const post = req.method === "POST" || req.method === "PUT";
  if (post) {
    const o = req.headers.get("origin");
    if (o && o !== url.origin) return bad("Blocked request.", 403);
  }
  const body = post ? await req.json().catch(() => ({})) : {};

  if (path === "/config" && req.method === "GET") return json({ currency: CURRENCY, packages: PACKAGES });

  if (path === "/contact" && post) {
    if (clean(body.website)) return json({ ok: true });
    const email = clean(body.email, 160).toLowerCase(), name = clean(body.name, 120), msg = clean(body.message, 4000), topic = clean(body.topic, 80) || "General question";
    if (!name || !okEmail(email) || msg.length < 3) return bad("Please add your name, a valid email and a message.");
    const n = await env.DB.prepare("SELECT COUNT(*) c FROM enquiries WHERE email=? AND created>?").bind(email, now() - 3600).first();
    if (n.c >= 5) return bad("Too many messages. Please try again later.", 429);
    await env.DB.prepare("INSERT INTO enquiries(name,email,topic,message,created) VALUES(?,?,?,?,?)").bind(name, email, topic, msg, now()).run();
    const mgmt = String(env.MGMT_EMAILS || "").split(/[,;\s]+/).filter(Boolean);
    for (const a of mgmt) await mail(env, a, `Website enquiry: ${topic}`, `From: ${name} <${email}>\nTopic: ${topic}\n\n${msg}`);
    await mail(env, email, "We have received your message", `Dear ${name},\n\nThank you for writing to Ubuntu.Lab Institute. We have your message and will reply soon.\n\nUbuntu.Lab Institute`);
    return json({ ok: true });
  }
  if (path === "/members" && !post) {
    const rs = await env.DB.prepare("SELECT lower(trim(u.country)) c, COUNT(DISTINCT u.id) n FROM users u JOIN registrations r ON r.user_id=u.id WHERE u.country IS NOT NULL AND trim(u.country)<>'' GROUP BY lower(trim(u.country))").all();
    return json({ countries: (rs.results || []).map(x => ({ country: x.c, count: x.n })) }, 200, { "cache-control": "public, max-age=300" });
  }
  if (path === "/signup" && post) {
    const email = clean(body.email, 160).toLowerCase(), first = clean(body.first, 60), last = clean(body.last, 60), pw = String(body.password || "");
    if (!first || !last || !okEmail(email)) return bad("Enter your first name, last name and a valid email.");
    if (pw.length < 8) return bad("Use a password of at least 8 characters.");
    if (pw !== String(body.confirm || "")) return bad("The two passwords do not match.");
    if (await env.DB.prepare("SELECT 1 FROM users WHERE email=?").bind(email).first()) return bad("That email already has an account. Sign in instead.", 409);
    const old = await env.DB.prepare("SELECT created FROM pending WHERE email=?").bind(email).first();
    if (old && now() - old.created < 30) return bad("A code was just sent. Please wait a moment before trying again.", 429);
    const salt = rnd(16), hash = await pbkdf2(pw, salt), code = otp();
    await env.DB.prepare("INSERT OR REPLACE INTO pending(email,name,salt,hash,otp,expires,tries,created) VALUES(?,?,?,?,?,?,0,?)").bind(email, first + " " + last, salt, hash, await sha(code + email), now() + 900, now()).run();
    await sendOtp(env, email, first, code);
    return json({ pending: true, email, ...(env.OTP_ON_SCREEN === "1" ? { devCode: code } : {}) });
  }
  if (path === "/resend-otp" && post) {
    const email = clean(body.email, 160).toLowerCase();
    const row = await env.DB.prepare("SELECT * FROM pending WHERE email=?").bind(email).first();
    if (!row) return bad("Create your account first.", 404);
    if (now() - row.created < 30) return bad("A code was just sent. Please wait a moment before trying again.", 429);
    const code = otp();
    await env.DB.prepare("UPDATE pending SET otp=?,expires=?,tries=0,created=? WHERE email=?").bind(await sha(code + email), now() + 900, now(), email).run();
    await sendOtp(env, email, row.name.split(" ")[0], code);
    return json({ pending: true, email, ...(env.OTP_ON_SCREEN === "1" ? { devCode: code } : {}) });
  }
  if (path === "/verify-email" && post) {
    const email = clean(body.email, 160).toLowerCase(), code = clean(body.code, 12);
    const row = await env.DB.prepare("SELECT * FROM pending WHERE email=?").bind(email).first();
    if (!row || row.expires < now()) return bad("That code has expired. Ask for a new one.", 400);
    if (row.tries >= 5) return bad("Too many wrong codes. Ask for a new one.", 429);
    if (!same(await sha(code + email), row.otp)) { await env.DB.prepare("UPDATE pending SET tries=tries+1 WHERE email=?").bind(email).run(); return bad("That code is not right.", 400); }
    if (await env.DB.prepare("SELECT 1 FROM users WHERE email=?").bind(email).first()) return bad("That email already has an account. Sign in instead.", 409);
    const r = await env.DB.prepare("INSERT INTO users(email,name,phone,country,salt,hash,created) VALUES(?,?,?,?,?,?,?)").bind(email, row.name, "", "", row.salt, row.hash, now()).run();
    await env.DB.prepare("DELETE FROM pending WHERE email=?").bind(email).run();
    const u = await env.DB.prepare("SELECT * FROM users WHERE id=?").bind(r.meta.last_row_id).first();
    return json({ user: pub(u) }, 200, { "set-cookie": await startSession(env, u.id) });
  }
  if (path === "/login" && post) {
    const email = clean(body.email, 160).toLowerCase();
    const recent = await env.DB.prepare("SELECT COUNT(*) c FROM attempts WHERE email=? AND at>?").bind(email, now() - 900).first();
    if (recent.c >= 8) return bad("Too many attempts. Try again in 15 minutes.", 429);
    const u = await env.DB.prepare("SELECT * FROM users WHERE email=?").bind(email).first();
    const ok = u && same(await pbkdf2(String(body.password || ""), u.salt), u.hash);
    if (!u && await env.DB.prepare("SELECT 1 FROM pending WHERE email=?").bind(email).first()) return json({ error: "Please confirm your email first. We can send you a new code.", needsVerify: true, email }, 403);
    if (!ok) { await env.DB.prepare("INSERT INTO attempts(email,at) VALUES(?,?)").bind(email, now()).run(); return bad("Email or password is not right.", 401); }
    return json({ user: pub(u) }, 200, { "set-cookie": await startSession(env, u.id) });
  }
  if (path === "/logout" && post) {
    const m = /(?:^|;\s*)uli_s=([a-f0-9]+)/.exec(req.headers.get("cookie") || "");
    if (m) await env.DB.prepare("DELETE FROM sessions WHERE token=?").bind(await sha(m[1])).run();
    return json({ ok: true }, 200, { "set-cookie": cookie("", 0) });
  }

  const u = await user(req, env);
  if (path === "/me" && req.method === "GET") {
    if (!u) return json({ user: null });
    const d = await env.DB.prepare("SELECT step,data FROM drafts WHERE user_id=?").bind(u.id).first();
    const reg = await env.DB.prepare("SELECT * FROM registrations WHERE user_id=? ORDER BY id DESC LIMIT 1").bind(u.id).first();
    return json({ user: pub(u), draft: d ? { step: d.step, data: JSON.parse(d.data) } : null, registration: reg ? await regView(env, reg) : null, deadline: env.PAYMENT_DEADLINE || "2027-02-28" });
  }
  if (!u) return bad("Sign in to continue.", 401);

  const admin = String(env.ADMIN_EMAILS || "").toLowerCase().split(/[,;\s]+/).includes(u.email.toLowerCase());
  if (path === "/admin/summary" && req.method === "GET") {
    if (!admin) return bad("This page is for the Ubuntu.Lab team.", 403);
    return json(await adminData(env));
  }
  if (path === "/admin/export.csv" && req.method === "GET") {
    if (!admin) return bad("This page is for the Ubuntu.Lab team.", 403);
    const d = await adminData(env), q = (x) => '"' + String(x ?? "").replace(/"/g, '""') + '"';
    const rows = [["Reference", "Status", "Registered by", "Email", "Organisation", "Sector", "Package", "Participants", "Participant details", "Total", "Paid", "Balance", "Currency", "Payment plan", "Heard about us", "Created"].map(q).join(",")];
    d.registrations.forEach((r) => rows.push([r.ref, r.status, r.name, r.email, r.organisation, r.sector, r.package, r.count, r.people, r.amount, r.paid, r.balance, r.currency, r.plan, r.heard, r.created].map(q).join(",")));
    return new Response(rows.join("\n"), { headers: { "content-type": "text/csv; charset=utf-8", "content-disposition": 'attachment; filename="pfp-2027-registrations.csv"', "cache-control": "no-store" } });
  }
  if (path === "/admin/confirm" && post) {
    if (!admin) return bad("This page is for the Ubuntu.Lab team.", 403);
    const pay = await env.DB.prepare("SELECT * FROM payments WHERE id=?").bind(body.payment_id | 0).first();
    if (!pay) return bad("Payment not found.", 404);
    const r = await env.DB.prepare("UPDATE payments SET status='paid',method='manual',paid_at=? WHERE id=? AND status!='paid'").bind(now(), pay.id).run();
    if (r.meta.changes) await afterPaid(env, pay.reg_id, pay);
    return json({ ok: true });
  }
  if (path.startsWith("/admin/proof/") && req.method === "GET") {
    if (!admin) return bad("This page is for the Ubuntu.Lab team.", 403);
    const p = await env.DB.prepare("SELECT * FROM proofs WHERE id=?").bind(path.split("/").pop() | 0).first();
    if (!p) return bad("Not found.", 404);
    const bin = Uint8Array.from(atob(p.data), (c) => c.charCodeAt(0));
    return new Response(bin, { headers: { "content-type": p.mime, "content-disposition": `attachment; filename="${p.filename}"`, "cache-control": "no-store" } });
  }
  if (path === "/profile" && post) {
    await env.DB.prepare("UPDATE users SET name=?,phone=?,country=? WHERE id=?").bind(clean(body.name, 120) || u.name, clean(body.phone, 40), clean(body.country, 80), u.id).run();
    return json({ ok: true });
  }
  if (path === "/draft" && post) {
    const raw = JSON.stringify(body.data || {});
    if (raw.length > 20000) return bad("Draft too large.");
    await env.DB.prepare("INSERT INTO drafts(user_id,step,data,updated) VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET step=excluded.step,data=excluded.data,updated=excluded.updated").bind(u.id, Math.max(0, Math.min(5, body.step | 0)), raw, now()).run();
    return json({ saved: now() });
  }
  const myReg = async () => env.DB.prepare("SELECT * FROM registrations WHERE user_id=? ORDER BY id DESC LIMIT 1").bind(u.id).first();
  if (path === "/register" && post) {
    const d = body.data || {};
    if (await myReg()) return bad("You are already registered. Sign in to the form to manage your payments.", 409);
    const errs = validate(d);
    if (errs.length) return json({ error: errs[0], errors: errs }, 400);
    const p = PACKAGES[d.package], count = d.participants.length;
    const ref = "PFP27-" + rnd(4).toUpperCase();
    const data = { ...d, participants: d.participants.map((x) => ({ name: clean(x.name, 120), email: clean(x.email, 160).toLowerCase(), phone: clean(x.phone, 40), why: clean(x.why, 600) })), organisation: clean(d.organisation), sector: clean(d.sector), heard: clean(d.heard, 300), plan: { mode: d.plan.mode, n: d.plan.mode === "installments" ? d.plan.n | 0 : 1 }, billing: { name: clean(d.billing.name, 120), email: clean(d.billing.email, 160), country: clean(d.billing.country, 80) } };
    const amount = p.price * count;
    const r = await env.DB.prepare("INSERT INTO registrations(user_id,ref,package,count,amount,currency,status,data,created) VALUES(?,?,?,?,?,?,'registered',?,?)").bind(u.id, ref, d.package, count, amount, CURRENCY, JSON.stringify(data), now()).run();
    for (const s of schedule(amount, data.plan.n, env.PAYMENT_DEADLINE || "2027-02-28")) await env.DB.prepare("INSERT INTO payments(reg_id,seq,amount,due) VALUES(?,?,?,?)").bind(r.meta.last_row_id, s.seq, s.amount, s.due).run();
    await env.DB.prepare("DELETE FROM drafts WHERE user_id=?").bind(u.id).run();
    const reg = await myReg();
    await notifyRegistered(env, reg, u);
    return json({ registration: await regView(env, reg) });
  }
  if (path === "/pay" && post) {
    const reg = await myReg();
    if (!reg) return bad("Register first.", 404);
    const pay = await env.DB.prepare("SELECT * FROM payments WHERE id=? AND reg_id=?").bind(body.payment_id | 0, reg.id).first();
    if (!pay) return bad("We could not find that payment.", 404);
    if (pay.status === "paid") return bad("That payment is already made.");
    const cref = `${reg.ref}-${pay.seq}-${rnd(2)}`;
    let t;
    try { t = await createToken(env, { ref: cref, amount: pay.amount }, u, url.origin); } catch (e) { console.log(String(e)); return bad(env.OTP_ON_SCREEN === "1" ? "Test mode: " + String((e && e.message) || e) : "We could not start the payment. Please try again in a moment.", 502); }
    await env.DB.prepare("UPDATE payments SET trans_token=?,cref=?,status='due' WHERE id=?").bind(t.token, cref, pay.id).run();
    return json({ url: (env.DPO_PAY_URL || "https://secure.3gdirectpay.com/payv3.php") + "?ID=" + encodeURIComponent(t.token) });
  }
  if (path === "/verify" && post) {
    const token = clean(body.token, 80), reg = await myReg();
    const pay = reg && (await env.DB.prepare("SELECT * FROM payments WHERE trans_token=? AND reg_id=?").bind(token, reg.id).first());
    if (!pay) return bad("We could not find that payment.", 404);
    if (pay.status === "paid") return json({ status: "paid", registration: await regView(env, reg) });
    const v = await verifyToken(env, token);
    if (v.code === "000" && v.ref === pay.cref && v.amount >= pay.amount && (!v.currency || v.currency === reg.currency)) {
      const r = await env.DB.prepare("UPDATE payments SET status='paid',method='dpo',paid_at=? WHERE id=? AND status!='paid'").bind(now(), pay.id).run();
      if (r.meta.changes) await afterPaid(env, reg.id, pay);
      return json({ status: "paid", registration: await regView(env, await myReg()) });
    }
    if (v.code !== "900") {
      const r = await env.DB.prepare("UPDATE payments SET status='failed' WHERE id=? AND status='due'").bind(pay.id).run();
      if (r.meta.changes) {
        await mail(env, u.email, "Your PFP 2027 payment was not successful", `Dear ${u.name},\n\nYour payment of ${money(pay.amount)} for reference ${reg.ref} did not go through. No money was taken. You can try again at ${ORIGIN}${env.RETURN_PATH}.\n\nUbuntu.Lab Institute`);
        for (const a of mgmtList(env)) await mail(env, a, "Payment unsuccessful: " + reg.ref, `${u.name} <${u.email}> tried to pay ${money(pay.amount)} (instalment ${pay.seq}) and it was not successful.\nReason: ${v.explanation || "not given"}`);
      }
    }
    return json({ status: v.code === "900" ? "pending" : "failed", message: v.explanation, registration: await regView(env, reg) });
  }
  if (path === "/proof" && post) {
    const reg = await myReg();
    if (!reg) return bad("Register first.", 404);
    const mime = clean(body.mime, 60), data = String(body.data || ""), fn = clean(body.filename, 120).replace(/[^\w.\- ]/g, "_") || "proof";
    if (!["image/png", "image/jpeg", "application/pdf"].includes(mime)) return bad("Upload a PDF, PNG or JPG file.");
    if (!data || data.length > 1400000 || !/^[A-Za-z0-9+/=]+$/.test(data)) return bad("That file is too large. Please keep it under 1 MB.");
    await env.DB.prepare("INSERT INTO proofs(reg_id,filename,mime,data,note,created) VALUES(?,?,?,?,?,?)").bind(reg.id, fn, mime, data, clean(body.note, 500), now()).run();
    await mail(env, u.email, "We have received your proof of payment", `Dear ${u.name},\n\nWe have received your proof of payment for reference ${reg.ref}. The Ubuntu.Lab team will confirm it shortly and update your balance.\n\nUbuntu.Lab Institute`);
    for (const a of mgmtList(env)) await mail(env, a, "Proof of payment uploaded: " + reg.ref, `${u.name} <${u.email}> uploaded proof of payment for ${reg.ref}.\nNote: ${clean(body.note, 500) || "-"}\nReview and confirm it in the admin console: ${ORIGIN}/a/admin/`, { filename: fn, content: data });
    return json({ registration: await regView(env, reg) });
  }
  if (path === "/invoice" && post) {
    const reg = await myReg();
    if (!reg) return bad("Register first.", 404);
    const nm = clean(body.to_name, 120), em = clean(body.to_email, 160).toLowerCase();
    if (!nm || !okEmail(em)) return bad("Enter who the invoice is for and a valid email.");
    await env.DB.prepare("INSERT INTO invoices(reg_id,to_name,to_email,note,created) VALUES(?,?,?,?,?)").bind(reg.id, nm, em, clean(body.note, 500), now()).run();
    const v = await regView(env, reg), d = JSON.parse(reg.data);
    const inv = `INVOICE ${reg.ref}\nDate: ${new Date().toISOString().slice(0, 10)}\nBilled to: ${nm} <${em}>\n\nDescription: ${PROG}\nPackage: ${v.package}\nParticipants: ${v.count} (${(d.participants || []).map((x) => x.name).join(", ")})\nUnit price: ${money(PACKAGES[reg.package].price)}\nTotal: ${money(reg.amount)}\nPaid so far: ${money(v.paid)}\nBalance: ${money(v.balance)}\n\nPayment plan:\n${planText(v.payments)}\n\nTo pay by card or mobile money, sign in at ${ORIGIN}${env.RETURN_PATH}. For other ways to pay, reply to ${mgmtList(env)[0] || "info@ubuntulabinstitute.com"} quoting ${reg.ref}.`;
    await mail(env, em, "Invoice " + reg.ref + " for the Presencing Foundation Programme 2027", `Dear ${nm},\n\nThis is the invoice requested for the registration below.\n\n${inv}\n\nUbuntu.Lab Institute`);
    for (const a of mgmtList(env)) await mail(env, a, "Invoice requested: " + reg.ref, `${u.name} <${u.email}> asked for an invoice to ${nm} <${em}>.\n\n${inv}`);
    return json({ registration: await regView(env, reg) });
  }
  return bad("Not found.", 404);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url); ORIGIN = url.origin;
    if (!url.pathname.startsWith("/api/")) {
      const r = await env.ASSETS.fetch(req);
      if (!url.pathname.startsWith("/a/admin")) return r;
      const h = new Headers(r.headers); h.set("x-robots-tag", "noindex, nofollow");
      return new Response(r.body, { status: r.status, headers: h });
    }
    try { return await api(req, env, url); } catch (e) { console.log(String(e), e.stack); return bad("Something went wrong. Please try again.", 500); }
  },
};
