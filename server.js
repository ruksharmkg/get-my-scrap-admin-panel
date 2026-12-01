// Get My Scrap Admin Panel — standalone deploy for Railway (Node only, no dependencies).
// Serves index.html and a tiny JSON API backed by data.json on disk.
// - Login only for mobile 9389842723. No password is hardcoded anywhere:
//   on first run the owner sets the admin password on the setup screen;
//   it is stored only as a SHA-256 hash in data.json.
// - Bookings / rates / blog / settings are stored in data.json (local JSON
//   file on the server, not in Muse). Bookings start empty; record them
//   from the panel itself ("Record a booking").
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

function sendJson(res, code, obj) {
  res.writeHead(code, { "Content-Type": "application/json" });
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
    const d = loadData();
    if (!d.passwordHash) return sendJson(res, 400, { ok: false, error: "No password set yet. Set it on the setup screen first." });
    if (String(body.mobile || "") !== ADMIN_MOBILE) return sendJson(res, 403, { ok: false, error: "Admin Panel is only for the number 9389842723" });
    if (hashPw(body.password || "") !== d.passwordHash) return sendJson(res, 401, { ok: false, error: "Wrong password." });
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

  // ---- Static files ----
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
