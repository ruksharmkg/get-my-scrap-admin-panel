// Get My Scrap Admin Panel — standalone deploy for Railway (Node only, no dependencies).
// Serves index.html and a tiny JSON API backed by data.json on disk.
// - Login only for mobile 9389842723. No password is hardcoded anywhere:
//   on first run the owner sets the admin password on the setup screen;
//   it is stored only as a SHA-256 hash in data.json.
// - Bookings / rates / blog / settings are stored in data.json (local JSON
//   file on the server, not in Muse). Bookings start empty; record them
//   from the panel itself ("Record a booking") or receive them from the
//   customer app / APK via POST /api/booking (checked against the saved
//   Connection Key when one is set, then re-priced server-side from the
//   panel's own rates, so a client-edited price is rejected). CORS is open
//   for /api/booking so the customer app on another domain can POST to it.
//   Login and booking are rate-limited per IP (in-memory).
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const root = __dirname;
const DATA_FILE = path.join(root, "data.json");
const ADMIN_MOBILE = "9389842723";

const types = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".json": "application/json", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp", ".png": "image/png", ".svg": "image/svg+xml" };

function hashPw(pw) { return crypto.createHash("sha256").update(String(pw)).digest("hex"); }
function loadData() {
  try { return JSON.parse(fs.readFileSync(DATA_FILE, "utf8")); }
  catch (e) {
    return { passwordHash: null, rates: [], blog: [], bookings: [], settings: { connectionKey: "", googleTag: "" } };
  }
}
function saveData(d) { fs.writeFileSync(DATA_FILE, JSON.stringify(d, null, 2)); }

// In-memory session tokens (token -> expiry ms). Tokens die on restart.
const sessions = new Map();
function newToken() { const t = crypto.randomBytes(32).toString("hex"); sessions.set(t, Date.now() + 24 * 3600 * 1000); return t; }
function validToken(t) { const exp = sessions.get(t); if (!exp) return false; if (exp < Date.now()) { sessions.delete(t); return false; } return true; }

// ---- In-memory rate limiting (per IP; resets on restart) ----
// Login: at most 10 failed attempts per 15 minutes per IP, then 429.
// Booking: at most 30 POSTs per hour per IP, then 429.
const rateLimits = new Map();
function clientIp(req) {
  const xff = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim();
  return xff || (req.socket && req.socket.remoteAddress) || "unknown";
}
function isRateLimited(key, limit, windowMs) {
  const rec = rateLimits.get(key);
  if (!rec) return false;
  if (Date.now() - rec.start > windowMs) { rateLimits.delete(key); return false; }
  return rec.count >= limit;
}
function recordRateHit(key, windowMs) {
  const now = Date.now();
  let rec = rateLimits.get(key);
  if (!rec || now - rec.start > windowMs) { rec = { count: 0, start: now }; rateLimits.set(key, rec); }
  rec.count += 1;
}

function sendJson(res, code, obj) {
  res.writeHead(code, {
    "Content-Type": "application/json",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
  });
  res.end(JSON.stringify(obj));
}
function readBody(req) {
  return new Promise((resolve) => {
    let b = "";
    req.on("data", (c) => { b += c; if (b.length > 2e6) req.destroy(); });
    req.on("end", () => { try { resolve(JSON.parse(b || "{}")); } catch (e) { resolve({}); } });
  });
}

const server = http.createServer(async (req, res) => {
  const url = decodeURIComponent(req.url.split("?")[0]);

  // ---- CORS preflight for the JSON API ----
  if (req.method === "OPTIONS" && url.startsWith("/api/")) {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Content-Type",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
    });
    return res.end();
  }

  // ---- JSON API ----
  if (url === "/api/status" && req.method === "GET") {
    const d = loadData();
    return sendJson(res, 200, { setupRequired: !d.passwordHash, adminMobile: ADMIN_MOBILE });
  }
  if (url === "/api/setup" && req.method === "POST") {
    const body = await readBody(req);
    const d = loadData();
    if (d.passwordHash) return sendJson(res, 400, { ok: false, error: "Password already set. Use Change Password inside the panel." });
    if (String(body.mobile || "") !== ADMIN_MOBILE) return sendJson(res, 403, { ok: false, error: "Admin Panel is only for the number 9389842723" });
    if (!body.password || String(body.password).length < 6) return sendJson(res, 400, { ok: false, error: "Password must be at least 6 characters." });
    d.passwordHash = hashPw(body.password);
    saveData(d);
    return sendJson(res, 200, { ok: true, token: newToken() });
  }
  if (url === "/api/login" && req.method === "POST") {
    const body = await readBody(req);
    const loginKey = "login:" + clientIp(req);
    if (isRateLimited(loginKey, 10, 15 * 60 * 1000)) {
      return sendJson(res, 429, { ok: false, error: "Too many failed login attempts. Please try again in 15 minutes." });
    }
    const d = loadData();
    if (!d.passwordHash) return sendJson(res, 400, { ok: false, error: "No password set yet. Set it on the setup screen first." });
    if (String(body.mobile || "") !== ADMIN_MOBILE) { recordRateHit(loginKey, 15 * 60 * 1000); return sendJson(res, 403, { ok: false, error: "Admin Panel is only for the number 9389842723" }); }
    if (hashPw(body.password || "") !== d.passwordHash) { recordRateHit(loginKey, 15 * 60 * 1000); return sendJson(res, 401, { ok: false, error: "Wrong password." }); }
    rateLimits.delete(loginKey);
    return sendJson(res, 200, { ok: true, token: newToken() });
  }
  if (url === "/api/changepassword" && req.method === "POST") {
    const body = await readBody(req);
    if (!validToken(body.token)) return sendJson(res, 401, { ok: false, error: "Session expired. Log in again." });
    const d = loadData();
    if (hashPw(body.currentPassword || "") !== d.passwordHash) return sendJson(res, 401, { ok: false, error: "Current password is wrong." });
    if (!body.newPassword || String(body.newPassword).length < 6) return sendJson(res, 400, { ok: false, error: "New password must be at least 6 characters." });
    d.passwordHash = hashPw(body.newPassword);
    saveData(d);
    return sendJson(res, 200, { ok: true });
  }
  if (url === "/api/data" && req.method === "GET") {
    const token = new URL(req.url, "http://x").searchParams.get("token") || "";
    if (!validToken(token)) return sendJson(res, 401, { ok: false, error: "Session expired. Log in again." });
    const d = loadData();
    return sendJson(res, 200, { ok: true, rates: d.rates, blog: d.blog, bookings: d.bookings, settings: d.settings });
  }
  if (url === "/api/save" && req.method === "POST") {
    const body = await readBody(req);
    if (!validToken(body.token)) return sendJson(res, 401, { ok: false, error: "Session expired. Log in again." });
    const d = loadData();
    if (Array.isArray(body.rates)) d.rates = body.rates;
    if (Array.isArray(body.blog)) d.blog = body.blog;
    if (Array.isArray(body.bookings)) d.bookings = body.bookings;
    if (body.settings && typeof body.settings === "object") d.settings = { ...d.settings, ...body.settings };
    saveData(d);
    return sendJson(res, 200, { ok: true });
  }

  // ---- Customer-facing booking receive (no admin token needed) ----
  // POST /api/booking { connectKey, booking: { id/pickupId, name, mobile,
  //   address, pincode, date, slot/timeSlot, payment/paymentMethod,
  //   items: [{name, qty, rate}], total, weight } }
  // The customer app / APK calls this when a booking is confirmed, so the
  // booking appears in this panel. When a Connection Key is set in the
  // panel settings, the sent key must match it (case-insensitive, trimmed);
  // when no key is set yet, the booking is accepted and marked unlinked.
  // A retry with the same Pickup ID returns ok without creating a duplicate.
  if (url === "/api/booking-health" && req.method === "GET") {
    return sendJson(res, 200, { ok: true });
  }
  // ---- Public rates (no token, no Connection Key needed) ----
  // Rates are public — they are shown to every customer in the app.
  // The customer app / APK fetches this on load so an Admin Panel rate
  // change shows there automatically. Rates only: never the password
  // hash, settings, bookings or customers.
  if (url === "/api/rates" && req.method === "GET") {
    const d = loadData();
    const rates = (Array.isArray(d.rates) ? d.rates : []).map((r) => ({
      id: String(r.id || ""),
      name: String(r.name || ""),
      note: String(r.note || ""),
      rate: Number(r.rate || 0),
      strike: r.strike == null ? null : Number(r.strike),
      unit: String(r.unit || "kg"),
      category: String(r.category || ""),
      group: String(r.group || "")
    }));
    return sendJson(res, 200, { ok: true, rates });
  }
  if (url === "/api/booking" && req.method === "POST") {
    const body = await readBody(req);
    const bookKey = "booking:" + clientIp(req);
    if (isRateLimited(bookKey, 30, 60 * 60 * 1000)) {
      return sendJson(res, 429, { ok: false, error: "Too many booking attempts. Please try again in an hour." });
    }
    recordRateHit(bookKey, 60 * 60 * 1000);
    const d = loadData();
    const savedKey = String((d.settings && d.settings.connectionKey) || "").trim();
    const sentKey = String(body.connectKey || "").trim();
    if (savedKey) {
      if (!sentKey || sentKey.toUpperCase() !== savedKey.toUpperCase()) {
        return sendJson(res, 403, { ok: false, error: "Connection Key does not match the Admin Panel key. Paste the same key in the customer app (My Profile > Connect to Admin Panel)." });
      }
    }
    const b = (body.booking && typeof body.booking === "object") ? body.booking : body;
    // Prefer the customer app's Pickup ID (e.g. SU1001) over its internal
    // numeric id: the panel list and search show b.id, so storing the
    // numeric id here is why a synced booking showed only "1" and could
    // not be found by its Pickup ID.
    const id = String(b.pickupId || b.id || b.pickup_id || "").trim();
    const mobile = String(b.mobile || b.phone || b.customerMobile || "").trim();
    const name = String(b.name || b.customerName || "").trim();
    const rawAddress = String(b.address || b.fullAddress || "").trim();
    const items = Array.isArray(b.items) ? b.items : [];
    if (!id) return sendJson(res, 400, { ok: false, error: "Booking needs a Pickup ID." });
    if (!mobile) return sendJson(res, 400, { ok: false, error: "Booking needs a mobile number." });
    if (!name) return sendJson(res, 400, { ok: false, error: "Booking needs a customer name." });
    if (!rawAddress) return sendJson(res, 400, { ok: false, error: "Booking needs a pickup address." });
    if (!items.length) return sendJson(res, 400, { ok: false, error: "Booking needs at least one item." });
    // ---- Server-side price validation: never trust the client total ----
    // Every item is re-priced from the Admin Panel's own rates, so editing
    // a price to ₹1 in browser dev tools, or sending a fake total, is
    // rejected here. The stored total is always the recalculated one.
    const rates = Array.isArray(d.rates) ? d.rates : [];
    const byId = new Map();
    const byName = new Map();
    rates.forEach((r) => {
      if (r.id) byId.set(String(r.id).trim().toLowerCase(), r);
      if (r.name) byName.set(String(r.name).trim().toLowerCase(), r);
    });
    let recalculatedTotal = 0;
    const validatedItems = [];
    for (const it of items) {
      const itId = String(it.id || "").trim().toLowerCase();
      const itName = String(it.name || "").trim().toLowerCase();
      const adminRate = byId.get(itId) || byName.get(itName);
      if (!adminRate) return sendJson(res, 400, { ok: false, error: "Unknown item in booking: " + String(it.name || it.id || "") });
      const qty = Number(it.qty != null ? it.qty : it.quantity);
      if (!Number.isFinite(qty) || qty <= 0) return sendJson(res, 400, { ok: false, error: "Invalid quantity for " + adminRate.name + ": quantity must be more than 0." });
      const sentRate = (it.rate != null || it.price != null) ? Number(it.rate != null ? it.rate : it.price) : null;
      if (sentRate !== null && (!Number.isFinite(sentRate) || Math.abs(sentRate - Number(adminRate.rate)) > 0.01)) {
        return sendJson(res, 400, { ok: false, error: "Rate for " + adminRate.name + " does not match the Admin Panel rate (₹" + adminRate.rate + ")." });
      }
      if (it.lineTotal != null) {
        const lt = Number(it.lineTotal);
        if (!Number.isFinite(lt) || Math.abs(lt - Number(adminRate.rate) * qty) > 0.01) {
          return sendJson(res, 400, { ok: false, error: "Line total for " + adminRate.name + " does not match the Admin Panel rate." });
        }
      }
      recalculatedTotal += Number(adminRate.rate) * qty;
      validatedItems.push({ id: String(adminRate.id || ""), name: String(adminRate.name || ""), qty, rate: Number(adminRate.rate) });
    }
    if (!(recalculatedTotal > 0)) return sendJson(res, 400, { ok: false, error: "Booking total must be more than ₹0." });
    const sentTotal = (b.total != null ? Number(b.total) : (b.estimatedTotal != null ? Number(b.estimatedTotal) : null));
    if (sentTotal !== null && (!Number.isFinite(sentTotal) || Math.abs(sentTotal - recalculatedTotal) > 0.01)) {
      return sendJson(res, 400, { ok: false, error: "Booking total (₹" + sentTotal + ") does not match the Admin Panel rates (₹" + recalculatedTotal + ")." });
    }
    // A numeric weight, when sent, must be positive. (The app's estWeight
    // is a text band like "10–25 kg", not a number, so text bands are fine.)
    const sentWeight = (b.weight != null ? Number(b.weight) : (b.totalWeight != null ? Number(b.totalWeight) : null));
    if (sentWeight !== null && (!Number.isFinite(sentWeight) || sentWeight <= 0)) {
      return sendJson(res, 400, { ok: false, error: "Booking weight must be more than 0." });
    }
    if (!Array.isArray(d.bookings)) d.bookings = [];
    if (d.bookings.some((x) => String(x.id) === id)) {
      return sendJson(res, 200, { ok: true, id, duplicate: true });
    }
    const address = String(b.address || "");
    const pincode = String(b.pincode || "");
    const fullAddress = address && pincode && !address.includes(pincode)
      ? address + ", " + pincode
      : (address || pincode || rawAddress);
    const norm = {
      id,
      name,
      mobile,
      address: fullAddress,
      date: String(b.date || b.pickupDate || ""),
      slot: String(b.slot || b.timeSlot || ""),
      payment: String(b.payment || b.paymentMethod || ""),
      items: validatedItems,
      status: "scheduled",
      connectKey: savedKey || sentKey,
      linked: !!savedKey,
      createdAt: new Date().toISOString(),
      total: recalculatedTotal
    };
    if (sentWeight !== null) norm.weight = sentWeight;
    if (typeof b.estWeight === "string" && b.estWeight.trim()) norm.estWeight = b.estWeight.trim();
    if (typeof b.estimatedWeight === "string" && b.estimatedWeight.trim()) norm.estWeight = b.estimatedWeight.trim();
    d.bookings.unshift(norm);
    saveData(d);
    return sendJson(res, 200, { ok: true, id });
  }

  // ---- Static files ----
  // Never serve data.json (or any .json) as a static file: it holds the
  // admin password hash, the Connection Key and all bookings/customers,
  // and it used to be readable by anyone at /data.json with no login.
  // The panel reads that data only through /api/data with a valid token.
  if (url === "/data.json" || path.extname(url) === ".json") {
    res.writeHead(404);
    return res.end("Not found");
  }
  // Never serve dotfiles (.env, .git/config, or any hidden file): they can
  // hold secrets, and the static handler must not expose them.
  if (url.split("/").some((seg) => seg.length > 1 && seg.startsWith("."))) {
    res.writeHead(404);
    return res.end("Not found");
  }
  let file = path.join(root, url === "/" ? "index.html" : url);
  if (!file.startsWith(root)) { res.writeHead(403); return res.end(); }
  fs.readFile(file, (err, data) => {
    if (err) {
      fs.readFile(path.join(root, "index.html"), (e2, d2) => {
        if (e2) { res.writeHead(404); return res.end("Not found"); }
        res.writeHead(200, { "Content-Type": "text/html" }); res.end(d2);
      });
      return;
    }
    res.writeHead(200, { "Content-Type": types[path.extname(file)] || "application/octet-stream" });
    res.end(data);
  });
});

const port = process.env.PORT || 3000;
server.listen(port, () => console.log("Get My Scrap Admin Panel listening on " + port));
