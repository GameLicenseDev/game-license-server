const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Access-Control-Expose-Headers": "Content-Length, Content-Disposition",
};

function response(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...corsHeaders,
    },
  });
}

async function hashKey(value) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);

  return Array.from(new Uint8Array(digest))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }

  const x = new TextEncoder().encode(a);
  const y = new TextEncoder().encode(b);

  if (x.length !== y.length) return false;

  let result = 0;

  for (let i = 0; i < x.length; i++) {
    result |= x[i] ^ y[i];
  }

  return result === 0;
}

function adminToken(env) {
  const raw = env && env.ADMIN_TOKEN;
  return typeof raw === "string" ? raw.trim() : "";
}

function isAdmin(request, env) {
  const expected = adminToken(env);
  if (!expected) return false;

  let supplied = request.headers.get("Authorization") || "";
  if (supplied.toLowerCase().startsWith("bearer ")) {
    supplied = supplied.slice(7);
  }
  supplied = supplied.trim();

  if (!supplied) {
    supplied = (request.headers.get("X-Admin-Token") || "").trim();
  }

  return safeEqual(supplied, expected);
}

// 16 characters: A-Z and 1-9
function createLicenseKey() {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456789";
  const length = 16;
  const result = [];
  const limit = Math.floor(256 / alphabet.length) * alphabet.length;

  while (result.length < length) {
    const bytes = crypto.getRandomValues(new Uint8Array(32));

    for (const byte of bytes) {
      if (byte >= limit) continue;

      result.push(alphabet[byte % alphabet.length]);

      if (result.length === length) break;
    }
  }

  return result.join("");
}

function decodeBase64(value) {
  const binary = atob(value);

  return Uint8Array.from(
    binary,
    c => c.charCodeAt(0)
  );
}

function encodeBase64(bytes) {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary);
}

async function getEncryptionKey(env, usage) {
  if (!env.LICENSE_ENCRYPTION_KEY) {
    throw new Error("Encryption key is missing");
  }

  const rawKey = decodeBase64(env.LICENSE_ENCRYPTION_KEY);

  if (rawKey.length !== 32) {
    throw new Error("Encryption key must be 32 bytes");
  }

  return crypto.subtle.importKey(
    "raw",
    rawKey,
    { name: "AES-GCM" },
    false,
    [usage]
  );
}

async function encryptLicenseKey(value, env) {
  const cryptoKey = await getEncryptionKey(env, "encrypt");

  const iv = crypto.getRandomValues(new Uint8Array(12));

  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    cryptoKey,
    new TextEncoder().encode(value)
  );

  const combined = new Uint8Array(
    iv.length + encrypted.byteLength
  );

  combined.set(iv, 0);
  combined.set(new Uint8Array(encrypted), iv.length);

  return encodeBase64(combined);
}

async function decryptLicenseKey(value, env) {
  if (!value) return null;

  const cryptoKey = await getEncryptionKey(env, "decrypt");
  const combined = decodeBase64(value);

  if (combined.length < 29) {
    throw new Error("Invalid encrypted key");
  }

  const iv = combined.slice(0, 12);
  const encrypted = combined.slice(12);

  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    cryptoKey,
    encrypted
  );

  return new TextDecoder().decode(decrypted);
}

function formatRemaining(expiresAt, now) {
  if (expiresAt === null) return "Lifetime";

  const remaining = expiresAt - now;

  if (remaining <= 0) return "Expired";

  if (remaining >= 86400) {
    return Math.floor(remaining / 86400) + "Days";
  }

  if (remaining >= 3600) {
    return Math.floor(remaining / 3600) + "Hours";
  }

  return Math.ceil(remaining / 60) + "Minutes";
}

function formatDuration(duration, unit) {
  const labels = {
    minutes: "Minutes",
    hours: "Hours",
    days: "Days",
  };

  return duration + labels[unit];
}

async function readBody(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

// Validate a license and bind the requesting device before serving the Library.
async function authorizeLibraryDownload(env, body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { error: response({ ok: false, message: "Invalid request body" }, 400) };
  }

  const licenseKey = body.licenseKey;
  const deviceId = body.deviceId;

  if (
    typeof licenseKey !== "string" ||
    licenseKey.trim().length < 8 ||
    licenseKey.trim().length > 255
  ) {
    return { error: response({ ok: false, message: "Invalid license key" }, 400) };
  }

  if (
    typeof deviceId !== "string" ||
    !/^[A-Za-z0-9._:-]{16,128}$/.test(deviceId)
  ) {
    return { error: response({ ok: false, message: "Invalid device ID" }, 400) };
  }

  const keyHash = await hashKey(licenseKey.trim().toUpperCase());
  const license = await env.DB
    .prepare(
      `SELECT id, status, expires_at, max_devices
       FROM licenses
       WHERE key_hash = ?
       LIMIT 1`
    )
    .bind(keyHash)
    .first();

  if (!license || license.status !== "active") {
    return { error: response({ ok: false, message: "License invalid or inactive" }, 403) };
  }

  const now = Math.floor(Date.now() / 1000);
  if (license.expires_at !== null && license.expires_at <= now) {
    return { error: response({ ok: false, message: "License expired" }, 403) };
  }

  let device = await env.DB
    .prepare(
      `SELECT id
       FROM license_devices
       WHERE license_id = ? AND device_id = ?
       LIMIT 1`
    )
    .bind(license.id, deviceId)
    .first();

  if (!device) {
    const inserted = await env.DB
      .prepare(
        `INSERT OR IGNORE INTO license_devices
         (license_id, device_id, bound_at)
         SELECT ?, ?, ?
         WHERE
           (SELECT COUNT(*)
            FROM license_devices
            WHERE license_id = ?) <
           (SELECT max_devices
            FROM licenses
            WHERE id = ?)`
      )
      .bind(license.id, deviceId, now, license.id, license.id)
      .run();

    if (inserted.meta.changes === 0) {
      device = await env.DB
        .prepare(
          `SELECT id
           FROM license_devices
           WHERE license_id = ? AND device_id = ?
           LIMIT 1`
        )
        .bind(license.id, deviceId)
        .first();

      if (!device) {
        return {
          error: response({
            ok: false,
            message: "Device limit reached",
            maxDevices: license.max_devices,
          }, 403),
        };
      }
    }
  }

  return { ok: true, licenseId: license.id };
}

const ADMIN_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Game License Manager</title>

<style>
* {
  box-sizing: border-box;
}

body {
  margin: 0;
  background: #f4f6fa;
  color: #202938;
  font-family: Arial, sans-serif;
}

button, input, select {
  font: inherit;
}

header {
  background: white;
  padding: 18px 24px;
  border-bottom: 1px solid #e4e8ef;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
}

header h2 {
  margin: 0;
  font-size: 20px;
}

.container {
  max-width: 1250px;
  margin: 28px auto;
  padding: 0 18px;
}

.card {
  background: white;
  border: 1px solid #e5e9f0;
  border-radius: 12px;
  padding: 20px;
  margin-bottom: 20px;
}

h3 {
  margin-top: 0;
}

input, select {
  width: 100%;
  padding: 11px;
  border: 1px solid #dce1e9;
  border-radius: 7px;
  background: white;
  margin: 6px 0 12px;
}

button {
  border: 0;
  padding: 10px 14px;
  border-radius: 7px;
  background: #2563eb;
  color: white;
  cursor: pointer;
  margin: 3px;
}

button:hover {
  opacity: .88;
}

button.secondary {
  background: #64748b;
}

button.danger {
  background: #dc2626;
}

button.success {
  background: #16a34a;
}

button.warning {
  background: #d97706;
}

.hidden {
  display: none !important;
}

.stats {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 12px;
}

.stat {
  background: white;
  border: 1px solid #e5e9f0;
  padding: 18px;
  border-radius: 10px;
}

.stat span {
  color: #64748b;
  font-size: 13px;
}

.stat strong {
  display: block;
  font-size: 26px;
  margin-top: 8px;
}

.table-wrap {
  overflow-x: auto;
}

table {
  border-collapse: collapse;
  width: 100%;
  min-width: 850px;
}

th, td {
  border-bottom: 1px solid #edf0f4;
  text-align: left;
  padding: 12px 10px;
  font-size: 13px;
  vertical-align: middle;
}

th {
  background: #f8fafc;
  color: #526174;
}

.status {
  padding: 5px 9px;
  border-radius: 20px;
  font-size: 11px;
  font-weight: bold;
}

.active {
  background: #dcfce7;
  color: #15803d;
}

.inactive {
  background: #fee2e2;
  color: #b91c1c;
}

.expired {
  background: #fef3c7;
  color: #92400e;
}

.actions {
  min-width: 210px;
}

.actions button {
  font-size: 11px;
  padding: 7px 9px;
}

.message {
  padding: 12px;
  border-radius: 7px;
  margin: 12px 0;
  display: none;
  overflow-wrap: anywhere;
}

.message.error {
  display: block;
  background: #fee2e2;
  color: #991b1b;
}

.message.ok {
  display: block;
  background: #dcfce7;
  color: #166534;
}

.grid {
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 12px;
}

small {
  color: #64748b;
}

#login {
  max-width: 430px;
  margin: 100px auto;
}

#login h2 {
  margin-top: 0;
}

.device {
  padding: 9px;
  background: #f8fafc;
  border-radius: 6px;
  margin: 5px 0;
  overflow-wrap: anywhere;
  font-size: 12px;
}

@media(max-width:700px) {
  .stats {
    grid-template-columns: repeat(2, 1fr);
  }

  .grid {
    grid-template-columns: 1fr;
  }

  header {
    padding: 15px;
  }
}
</style>
</head>

<body>

<header>
  <h2>Game License Manager</h2>
  <button id="logout" class="danger hidden">Logout</button>
</header>

<div class="container">

  <section id="login" class="card">
    <h2>Administrator Login</h2>
    <p><small>Enter your administrator token to continue.</small></p>

    <input
      id="token"
      type="password"
      placeholder="ADMIN_TOKEN"
      autocomplete="off"
    >

    <button onclick="login()">Login</button>

    <div id="loginMessage" class="message"></div>
  </section>

  <section id="dashboard" class="hidden">

    <div class="stats">
      <div class="stat">
        <span>Total Licenses</span>
        <strong id="totalCount">0</strong>
      </div>

      <div class="stat">
        <span>Active</span>
        <strong id="activeCount">0</strong>
      </div>

      <div class="stat">
        <span>Inactive</span>
        <strong id="inactiveCount">0</strong>
      </div>

      <div class="stat">
        <span>Expired</span>
        <strong id="expiredCount">0</strong>
      </div>
    </div>

    <div class="card">
      <h3>Create License</h3>

      <div class="grid">
        <div>
          <label>Duration</label>
          <input id="duration" type="number" min="1" placeholder="Leave empty for Lifetime">
        </div>

        <div>
          <label>Time Unit</label>
          <select id="unit">
            <option value="minutes">Minutes</option>
            <option value="hours">Hours</option>
            <option value="days" selected>Days</option>
          </select>
        </div>

        <div>
          <label>Maximum Devices</label>
          <input id="devices" type="number" min="1" value="1">
        </div>
      </div>

      <button onclick="createLicense()">Create License</button>
      <div id="createMessage" class="message"></div>
    </div>

    <div class="card">
      <h3>License Management</h3>

      <input
        id="search"
        placeholder="Search by ID, License Key or Hash..."
        oninput="renderLicenses()"
      >

      <button class="secondary" onclick="loadLicenses()">Refresh</button>

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>License Key</th>
              <th>Hash</th>
              <th>Status</th>
              <th>Remaining</th>
              <th>Devices</th>
              <th>Actions</th>
            </tr>
          </thead>

          <tbody id="licenseRows"></tbody>
        </table>
      </div>

      <div id="listMessage" class="message"></div>
    </div>

    <div id="details" class="card hidden">
      <h3>License Details</h3>
      <div id="detailsContent"></div>
      <button class="secondary" onclick="closeDetails()">Close</button>
    </div>

  </section>

</div>

<script>
let adminToken = "";
let licenses = [];

const $ = id => document.getElementById(id);

function showMessage(id, text, type) {
  const element = $(id);
  element.textContent = text;
  element.className = "message " + type;
}

async function api(path, body) {
  const result = await fetch(path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Authorization": "Bearer " + adminToken
    },
    body: JSON.stringify(body || {})
  });

  const data = await result.json().catch(() => ({}));

  if (!result.ok) {
    throw new Error(data.message || "Request failed");
  }

  return data;
}

async function login() {
  const token = $("token").value.trim();

  if (!token) {
    showMessage("loginMessage", "Token is required", "error");
    return;
  }

  adminToken = token;

  try {
    await loadLicenses();

    $("login").classList.add("hidden");
    $("dashboard").classList.remove("hidden");
    $("logout").classList.remove("hidden");
    $("token").value = "";

  } catch (error) {
    adminToken = "";
    showMessage("loginMessage", error.message, "error");
  }
}

function logout() {
  adminToken = "";
  licenses = [];

  $("dashboard").classList.add("hidden");
  $("login").classList.remove("hidden");
  $("logout").classList.add("hidden");
  $("licenseRows").innerHTML = "";
  $("details").classList.add("hidden");
  $("token").value = "";
}

$("logout").addEventListener("click", logout);

async function loadLicenses() {
  try {
    const data = await api("/admin/list-licenses");

    licenses = data.licenses || [];

    updateStats();
    renderLicenses();

    showMessage(
      "listMessage",
      "Licenses loaded successfully",
      "ok"
    );

  } catch (error) {
    showMessage("listMessage", error.message, "error");
    throw error;
  }
}

function updateStats() {
  $("totalCount").textContent = licenses.length;

  $("activeCount").textContent =
    licenses.filter(x => x.status === "active" &&
      x.remainingTime !== "Expired").length;

  $("inactiveCount").textContent =
    licenses.filter(x => x.status !== "active").length;

  $("expiredCount").textContent =
    licenses.filter(x => x.remainingTime === "Expired").length;
}

function escapeHTML(value) {
  return String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[char]);
}

function renderLicenses() {
  const query = $("search").value.toLowerCase();

  const filtered = licenses.filter(item => {
    return [
      item.id,
      item.licenseKey,
      item.keyHash,
      item.status,
      item.remainingTime
    ].join(" ").toLowerCase().includes(query);
  });

  $("licenseRows").innerHTML = filtered.map(item => {
    const statusClass =
      item.status === "active" ? "active" : "inactive";

    const key = item.licenseKey || "Unavailable";

    return \`
      <tr>
        <td>\${item.id}</td>
        <td>\${escapeHTML(key)}</td>
        <td>\${escapeHTML(item.keyHash)}</td>
        <td>
          <span class="status \${statusClass}">
            \${escapeHTML(item.status)}
          </span>
        </td>
        <td>\${escapeHTML(item.remainingTime)}</td>
        <td>\${item.devicesUsed}/\${item.maxDevices}</td>
        <td class="actions">
          <button onclick="showDetails(\${item.id})">Details</button>
          <button class="warning" onclick="extendLicense(\${item.id})">Extend</button>
          <button class="secondary" onclick="resetDevices(\${item.id})">Reset Devices</button>
          <button class="danger" onclick="deleteByHash(\${item.id})">Delete</button>
          <button class="success" onclick="changeStatus(\${item.id}, 'activate')">Activate</button>
          <button class="secondary" onclick="changeStatus(\${item.id}, 'deactivate')">Deactivate</button>
        </td>
      </tr>
    \`;
  }).join("");
}

async function createLicense() {
  const durationText = $("duration").value.trim();
  const devices = Number($("devices").value);

  const body = {
    devices: devices
  };

  if (durationText !== "") {
    body.duration = Number(durationText);
    body.unit = $("unit").value;
  }

  try {
    const data = await api("/admin/create-license", body);

    showMessage(
      "createMessage",
      "License created: " + data.licenseKey +
      " | Validity: " + data.validity,
      "ok"
    );

    $("duration").value = "";
    $("devices").value = "1";

    await loadLicenses();

  } catch (error) {
    showMessage("createMessage", error.message, "error");
  }
}

async function changeStatus(id, action) {
  const item = licenses.find(x => x.id === id);
  if (!item) return;

  if (!confirm("Are you sure?")) return;

  const path = action === "activate"
    ? "/admin/activate-license"
    : "/admin/deactivate-license";

  try {
    await api(path, { licenseKey: item.licenseKey });

    alert("Operation successful");
    await loadLicenses();

  } catch (error) {
    alert(error.message);
  }
}

async function deleteByHash(id) {
  const item = licenses.find(x => x.id === id);
  if (!item) return;

  if (!confirm("Permanently delete this license and its devices?")) {
    return;
  }

  try {
    await api("/admin/delete-license-by-hash", {
      keyHash: item.keyHash
    });

    alert("License deleted");
    await loadLicenses();

  } catch (error) {
    alert(error.message);
  }
}

async function extendLicense(id) {
  const duration = Number(
    prompt("How much time do you want to add?")
  );

  if (!Number.isSafeInteger(duration) || duration < 1) {
    return;
  }

  const unit = prompt(
    "Enter unit: minutes, hours or days",
    "days"
  );

  if (!["minutes", "hours", "days"].includes(unit)) {
    alert("Invalid time unit");
    return;
  }

  try {
    const data = await api("/admin/extend-license", {
      licenseId: id,
      duration,
      unit
    });

    alert(data.message);
    await loadLicenses();

  } catch (error) {
    alert(error.message);
  }
}

async function resetDevices(id) {
  if (!confirm(
    "Reset all registered devices for this license?"
  )) {
    return;
  }

  try {
    const data = await api("/admin/reset-devices", {
      licenseId: id
    });

    alert(data.message);
    await loadLicenses();

  } catch (error) {
    alert(error.message);
  }
}

function showDetails(id) {
  const item = licenses.find(x => x.id === id);
  if (!item) return;

  let devicesHTML = "";

  if (item.devices && item.devices.length) {
    devicesHTML = item.devices.map(device => {
      return '<div class="device">' +
        escapeHTML(device.deviceId) +
        '</div>';
    }).join("");
  } else {
    devicesHTML = "<p>No registered devices</p>";
  }

  $("detailsContent").innerHTML = \`
    <p><b>ID:</b> \${item.id}</p>
    <p><b>License Key:</b> \${escapeHTML(item.licenseKey || "Unavailable")}</p>
    <p><b>Hash:</b> \${escapeHTML(item.keyHash)}</p>
    <p><b>Status:</b> \${escapeHTML(item.status)}</p>
    <p><b>Remaining:</b> \${escapeHTML(item.remainingTime)}</p>
    <p><b>Maximum Devices:</b> \${item.maxDevices}</p>
    <p><b>Connected Devices:</b> \${item.devicesUsed}</p>
    <h4>Registered Devices</h4>
    \${devicesHTML}
  \`;

  $("details").classList.remove("hidden");
}

function closeDetails() {
  $("details").classList.add("hidden");
}
</script>

</body>
</html>`;

function d1BlobToBytes(content) {
  if (content == null) return new Uint8Array(0);
  if (content instanceof Uint8Array) return content;
  if (content instanceof ArrayBuffer) return new Uint8Array(content);
  if (ArrayBuffer.isView(content)) return new Uint8Array(content.buffer, content.byteOffset, content.byteLength);
  if (Array.isArray(content)) return Uint8Array.from(content, (v) => Number(v) & 0xff);
  if (typeof content === "string") {
    try {
      const bin = atob(content);
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      return u8;
    } catch (_) {
      return new TextEncoder().encode(content);
    }
  }
  return new Uint8Array(0);
}

// D1 returns BLOB columns as plain number arrays in some runtimes and as
// ArrayBuffer/typed arrays in others. Reading hex(content) in SQL avoids all
// of that marshalling ambiguity and gives us a stable hex string to decode.
function hexToBytes(hex) {
  if (typeof hex !== "string") return new Uint8Array(0);
  const clean = hex.trim();
  if (clean.length < 2 || (clean.length % 2) !== 0) return new Uint8Array(0);
  if (!/^[0-9a-fA-F]+$/.test(clean)) return new Uint8Array(0);
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.substring(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function isValidZipBytes(bytes) {
  return bytes instanceof Uint8Array &&
    bytes.byteLength >= 22 &&
    bytes[0] === 0x50 && bytes[1] === 0x4b &&
    bytes[2] === 0x03 && bytes[3] === 0x04;
}

async function readLibraryFromD1(env) {
  try {
    if (!env.DB) return null;
    const row = await env.DB
      .prepare(
        `SELECT filename, length(content) AS size, hex(content) AS content_hex
         FROM library_files
         ORDER BY id DESC
         LIMIT 1`
      )
      .first();

    if (!row || typeof row.content_hex !== "string" || row.content_hex.length < 44) {
      return null;
    }

    const bytes = hexToBytes(row.content_hex);
    if (!isValidZipBytes(bytes)) return null;

    return { bytes, source: "d1", size: bytes.byteLength };
  } catch (error) {
    console.error("D1 library read failed:", error);
    return null;
  }
}

async function readLibraryFromAssets(env) {
  try {
    if (!env.ASSETS) return null;
    const asset = await env.ASSETS.fetch(
      "https://assets.local/library/library.zip"
    );
    if (!asset.ok) return null;
    const raw = await asset.arrayBuffer();
    const bytes = new Uint8Array(raw);
    if (!isValidZipBytes(bytes)) return null;
    return { bytes, source: "assets", size: bytes.byteLength };
  } catch (error) {
    console.error("ASSETS library read failed:", error);
    return null;
  }
}

async function loadLibraryBytes(env) {
  const fromD1 = await readLibraryFromD1(env);
  if (fromD1) return fromD1;
  const fromAssets = await readLibraryFromAssets(env);
  if (fromAssets) return fromAssets;
  return null;
}

export default {
  async fetch(request, env) {

    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "OPTIONS") {
      return new Response(null, {
        headers: corsHeaders
      });
    }

    // Serve admin panel
    if (path === "/" && request.method === "GET") {
      return new Response(ADMIN_HTML, {
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
        },
      });
    }

    // Unauthenticated health/diagnostics for deployment checks.
    // Only reports configuration booleans, never secret values.
    if (path === "/health" && request.method === "GET") {
      return response({
        ok: true,
        worker: "game-license-server",
        adminConfigured: Boolean(adminToken(env)),
        dbBound: Boolean(env.DB),
        assetsBound: Boolean(env.ASSETS),
        verifyLimiter: Boolean(env.VERIFY_RATE_LIMITER),
        adminLimiter: Boolean(env.ADMIN_RATE_LIMITER),
        libraryLimiter: Boolean(env.LIBRARY_RATE_LIMITER),
      });
    }

    if (request.method !== "POST") {
      return response({
        ok: false,
        message: "Method not allowed",
      }, 405);
    }

    try {

      // Download the Library after checking storage and authorizing the device.
      if (path === "/library/download") {
        const clientIp = request.headers.get("CF-Connecting-IP") || "missing-ip";
        const { success } = await env.LIBRARY_RATE_LIMITER.limit({ key: clientIp });

        if (!success) {
          return response({
            ok: false,
            message: "Too many Library download attempts. Please try again later.",
          }, 429);
        }

        // Load and validate the ZIP before binding a device to the license.
        // The SQL query reads hex(content) so this works whether the runtime
        // returns D1 BLOBs as number[], ArrayBuffer or Uint8Array. If D1 does
        // not contain a valid ZIP, fall back to the deployed asset file.
        const library = await loadLibraryBytes(env);

        if (!library) {
          return response({
            ok: false,
            message: "Library zip is missing or invalid in D1 and ASSETS",
          }, 503);
        }

        const body = await readBody(request);
        const authorization = await authorizeLibraryDownload(env, body);

        if (authorization.error) {
          return authorization.error;
        }

        const headers = new Headers(corsHeaders);
        headers.set("Content-Type", "application/zip");
        headers.set("Content-Disposition",
          'attachment; filename="library.zip"');
        headers.set("Cache-Control", "private, no-store, max-age=0");
        headers.set("X-Content-Type-Options", "nosniff");
        headers.set("Content-Length", String(library.bytes.byteLength));
        headers.set("X-Library-Source", library.source);

        return new Response(library.bytes, {
          status: 200,
          headers,
        });
      }

      // Verify license and bind device
      if (path === "/verify") {

        const clientIp = request.headers.get("CF-Connecting-IP") || "missing-ip";
        const { success } = await env.VERIFY_RATE_LIMITER.limit({ key: clientIp });

        if (!success) {
          return response({
            ok: false,
            message: "Too many verification attempts. Please try again later.",
          }, 429);
        }

        const body = await readBody(request);

        if (!body) {
          return response({
            ok: false,
            message: "Invalid request body",
          }, 400);
        }

        const licenseKey = body.licenseKey;
        const deviceId = body.deviceId;

        if (
          typeof licenseKey !== "string" ||
          licenseKey.trim().length < 8 ||
          licenseKey.trim().length > 255
        ) {
          return response({
            ok: false,
            message: "Invalid license key",
          }, 400);
        }

        if (
          typeof deviceId !== "string" ||
          !/^[A-Za-z0-9._:-]{16,128}$/.test(deviceId)
        ) {
          return response({
            ok: false,
            message: "Invalid device ID",
          }, 400);
        }

        const keyHash = await hashKey(
          licenseKey.trim().toUpperCase()
        );

        const now = Math.floor(Date.now() / 1000);

        const license = await env.DB
          .prepare(
            `SELECT id, status, expires_at, max_devices, (CASE WHEN expires_at IS NOT NULL THEN expires_at - ? ELSE NULL END) AS remaining_s
             FROM licenses
             WHERE key_hash = ?
             LIMIT 1`
          )
          .bind(now, keyHash)
          .first();

        if (!license || license.status !== "active") {
          return response({
            ok: false,
            message: "License invalid or inactive",
          }, 403);
        }

        if (
          license.expires_at !== null &&
          license.expires_at <= now
        ) {
          return response({
            ok: false,
            message: "License expired",
          }, 403);
        }

        let device = await env.DB
          .prepare(
            `SELECT id
             FROM license_devices
             WHERE license_id = ? AND device_id = ?
             LIMIT 1`
          )
          .bind(license.id, deviceId)
          .first();

        if (!device) {
          const inserted = await env.DB
            .prepare(
              `INSERT OR IGNORE INTO license_devices
               (license_id, device_id, bound_at)
               SELECT ?, ?, ?
               WHERE
                 (SELECT COUNT(*)
                  FROM license_devices
                  WHERE license_id = ?) <
                 (SELECT max_devices
                  FROM licenses
                  WHERE id = ?)`
            )
            .bind(
              license.id,
              deviceId,
              now,
              license.id,
              license.id
            )
            .run();

          if (inserted.meta.changes === 0) {
            device = await env.DB
              .prepare(
                `SELECT id
                 FROM license_devices
                 WHERE license_id = ? AND device_id = ?
                 LIMIT 1`
              )
              .bind(license.id, deviceId)
              .first();

            if (!device) {
              return response({
                ok: false,
                message: "Device limit reached",
                maxDevices: license.max_devices,
              }, 403);
            }
          }
        }

        const countResult = await env.DB
          .prepare(
            `SELECT COUNT(*) AS total
             FROM license_devices
             WHERE license_id = ?`
          )
          .bind(license.id)
          .first();

        return response({
          ok: true,
          message: "License accepted",
          maxDevices: license.max_devices,
          devicesUsed: countResult.total,
          expiry_ms: license.expires_at === null
            ? 0
            : Math.max(0, (license.expires_at - now) * 1000),
        });
      }

      // All admin endpoints are rate-limited and require ADMIN_TOKEN
      if (path.startsWith("/admin/")) {

        const clientIp = request.headers.get("CF-Connecting-IP") || "missing-ip";
        const { success } = await env.ADMIN_RATE_LIMITER.limit({ key: clientIp });

        if (!success) {
          return response({
            ok: false,
            message: "Too many admin requests. Please try again later.",
          }, 429);
        }

        if (!isAdmin(request, env)) {
          return response({
            ok: false,
            message: adminToken(env)
              ? "Unauthorized: Authorization header did not match ADMIN_TOKEN"
              : "Unauthorized: ADMIN_TOKEN secret is not configured on this Worker",
          }, 401);
        }

        // Diagnostic endpoint: check what the server actually stores/serves.
        if (path === "/admin/library-status") {
          const status = { d1: null, assets: null };

          try {
            const row = await env.DB
              .prepare(
                `SELECT filename, length(content) AS size,
                        substr(hex(content), 1, 8) AS prefix
                 FROM library_files
                 ORDER BY id DESC
                 LIMIT 1`
              )
              .first();
            status.d1 = row || null;
          } catch (error) {
            status.d1 = { error: String(error) };
          }

          try {
            if (env.ASSETS) {
              const asset = await env.ASSETS.fetch(
                "https://assets.local/library/library.zip"
              );
              const raw = await asset.arrayBuffer();
              const bytes = new Uint8Array(raw);
              status.assets = {
                ok: asset.ok,
                size: bytes.byteLength,
                prefix: Array.from(bytes.slice(0, 4))
                  .map((b) => b.toString(16).padStart(2, "0"))
                  .join(""),
                validZip: isValidZipBytes(bytes),
              };
            }
          } catch (error) {
            status.assets = { error: String(error) };
          }

          return response({ ok: true, status });
        }

        // Binary upload endpoint must be handled BEFORE the JSON body parser
        // (readBody), because the request body is the raw zip file.
        if (path === "/admin/upload-library") {
          const raw = await request.arrayBuffer();

          if (!raw || raw.byteLength < 100) {
            return response({
              ok: false,
              message: "Body is too small to be a library",
            }, 400);
          }

          if (raw.byteLength > 10 * 1024 * 1024) {
            return response({
              ok: false,
              message: "File too large (max 10MB)",
            }, 413);
          }

          const zipBytes = new Uint8Array(raw);
          if (
            zipBytes[0] !== 0x50 ||
            zipBytes[1] !== 0x4b ||
            zipBytes[2] !== 0x03 ||
            zipBytes[3] !== 0x04
          ) {
            return response({
              ok: false,
              message: "Uploaded body is not a ZIP archive (PK magic expected)",
            }, 400);
          }

          const uploadedAt = Math.floor(Date.now() / 1000);

          async function storeAndVerify(value) {
            await env.DB
              .prepare(`DELETE FROM library_files`)
              .run();

            await env.DB
              .prepare(
                `INSERT INTO library_files
                 (filename, content, uploaded_at)
                 VALUES (?, ?, ?)`
              )
              .bind(
                "library.zip",
                value,
                uploadedAt
              )
              .run();

            const stored = await env.DB
              .prepare(
                `SELECT length(content) AS size, hex(content) AS content_hex
                 FROM library_files
                 ORDER BY id DESC
                 LIMIT 1`
              )
              .first();

            if (!stored || typeof stored.content_hex !== "string") {
              return { ok: false, size: 0 };
            }

            const bytes = hexToBytes(stored.content_hex);
            if (!isValidZipBytes(bytes) || bytes.byteLength !== zipBytes.byteLength) {
              return { ok: false, size: bytes.byteLength };
            }

            return { ok: true, size: bytes.byteLength };
          }

          let stored = await storeAndVerify(zipBytes);
          if (!stored.ok) {
            // Some runtimes mishandle typed-array binds; retry with ArrayBuffer.
            stored = await storeAndVerify(raw);
          }

          if (!stored.ok) {
            try {
              await env.DB.prepare(`DELETE FROM library_files`).run();
            } catch (_) {}
            return response({
              ok: false,
              message: "Library upload stored incorrectly in D1",
              storedSize: stored.size,
              expectedSize: raw.byteLength,
            }, 500);
          }

          return response({
            ok: true,
            message: "Library uploaded",
            size: raw.byteLength,
            storedSize: stored.size,
          });
        }

        const body = await readBody(request);

        if (!body) {
          return response({
            ok: false,
            message: "Invalid request body",
          }, 400);
        }

        // List all licenses
        if (path === "/admin/list-licenses") {

          const result = await env.DB
            .prepare(
              `SELECT
                 id,
                 key_hash,
                 license_key_encrypted,
                 status,
                 expires_at,
                 max_devices
               FROM licenses
               ORDER BY id DESC`
            )
            .all();

          const rows = result.results || [];
          const now = Math.floor(Date.now() / 1000);

          const licenses = [];

          for (const item of rows) {

            const deviceResult = await env.DB
              .prepare(
                `SELECT device_id, bound_at
                 FROM license_devices
                 WHERE license_id = ?
                 ORDER BY id ASC`
              )
              .bind(item.id)
              .all();

            let licenseKey = null;

            if (item.license_key_encrypted) {
              try {
                licenseKey = await decryptLicenseKey(
                  item.license_key_encrypted,
                  env
                );
              } catch {
                licenseKey = null;
              }
            }

            const devices = deviceResult.results || [];

            licenses.push({
              id: item.id,
              licenseKey,
              keyHash: item.key_hash,
              status: item.status,
              remainingTime: formatRemaining(
                item.expires_at,
                now
              ),
              maxDevices: item.max_devices,
              devicesUsed: devices.length,
              devices: devices.map(device => ({
                deviceId: device.device_id,
                boundAt: device.bound_at,
              })),
            });
          }

          return response({
            ok: true,
            total: licenses.length,
            licenses,
          });
        }

        // Create license
        if (path === "/admin/create-license") {

          const duration = body.duration;
          const unit = body.unit;
          const devices = body.devices ?? 1;

          if (
            !Number.isSafeInteger(devices) ||
            devices < 1 ||
            devices > 1000
          ) {
            return response({
              ok: false,
              message: "Invalid devices value",
            }, 400);
          }

          let expiresAt = null;
          let validity = "Lifetime";

          if (duration !== undefined && duration !== null) {

            if (
              !Number.isSafeInteger(duration) ||
              duration < 1
            ) {
              return response({
                ok: false,
                message: "Invalid duration value",
              }, 400);
            }

            const unitSeconds = {
              minutes: 60,
              hours: 3600,
              days: 86400,
            };

            if (!Object.hasOwn(unitSeconds, unit)) {
              return response({
                ok: false,
                message: "Invalid time unit",
              }, 400);
            }

            const seconds = duration * unitSeconds[unit];
            const maxSeconds = 3650 * 86400;

            if (
              !Number.isSafeInteger(seconds) ||
              seconds > maxSeconds
            ) {
              return response({
                ok: false,
                message: "Maximum validity is 3650 days",
              }, 400);
            }

            const now = Math.floor(Date.now() / 1000);

            expiresAt = now + seconds;
            validity = formatDuration(duration, unit);
          }

          const licenseKey = createLicenseKey();
          const keyHash = await hashKey(licenseKey);

          const encryptedKey = await encryptLicenseKey(
            licenseKey,
            env
          );

          const now = Math.floor(Date.now() / 1000);

          await env.DB
            .prepare(
              `INSERT INTO licenses
               (key_hash, license_key_encrypted, status,
                created_at, expires_at, max_devices)
               VALUES (?, ?, 'active', ?, ?, ?)`
            )
            .bind(
              keyHash,
              encryptedKey,
              now,
              expiresAt,
              devices
            )
            .run();

          return response({
            ok: true,
            licenseKey,
            validity,
            maxDevices: devices,
            message: "License created",
          }, 201);
        }

        // Extend license validity
        if (path === "/admin/extend-license") {

          const licenseId = body.licenseId;
          const duration = body.duration;
          const unit = body.unit;

          if (
            !Number.isSafeInteger(licenseId) ||
            licenseId < 1
          ) {
            return response({
              ok: false,
              message: "Invalid license ID",
            }, 400);
          }

          if (
            !Number.isSafeInteger(duration) ||
            duration < 1
          ) {
            return response({
              ok: false,
              message: "Invalid duration",
            }, 400);
          }

          const unitSeconds = {
            minutes: 60,
            hours: 3600,
            days: 86400,
          };

          if (!Object.hasOwn(unitSeconds, unit)) {
            return response({
              ok: false,
              message: "Invalid time unit",
            }, 400);
          }

          const seconds = duration * unitSeconds[unit];

          if (
            !Number.isSafeInteger(seconds) ||
            seconds > 3650 * 86400
          ) {
            return response({
              ok: false,
              message: "Maximum extension is 3650 days",
            }, 400);
          }

          const license = await env.DB
            .prepare(
              `SELECT id, expires_at
               FROM licenses
               WHERE id = ?
               LIMIT 1`
            )
            .bind(licenseId)
            .first();

          if (!license) {
            return response({
              ok: false,
              message: "License not found",
            }, 404);
          }

          if (license.expires_at === null) {
            return response({
              ok: false,
              message: "Lifetime license cannot be extended",
            }, 400);
          }

          const now = Math.floor(Date.now() / 1000);

          const baseTime = Math.max(
            license.expires_at,
            now
          );

          const newExpiresAt = baseTime + seconds;

          await env.DB
            .prepare(
              `UPDATE licenses
               SET expires_at = ?
               WHERE id = ?`
            )
            .bind(newExpiresAt, licenseId)
            .run();

          return response({
            ok: true,
            message: "License extended successfully",
            added: formatDuration(duration, unit),
            remainingTime: formatRemaining(
              newExpiresAt,
              now
            ),
          });
        }

        // Reset registered devices
        if (path === "/admin/reset-devices") {

          const licenseId = body.licenseId;

          if (
            !Number.isSafeInteger(licenseId) ||
            licenseId < 1
          ) {
            return response({
              ok: false,
              message: "Invalid license ID",
            }, 400);
          }

          const license = await env.DB
            .prepare(
              `SELECT id
               FROM licenses
               WHERE id = ?
               LIMIT 1`
            )
            .bind(licenseId)
            .first();

          if (!license) {
            return response({
              ok: false,
              message: "License not found",
            }, 404);
          }

          const result = await env.DB
            .prepare(
              `DELETE FROM license_devices
               WHERE license_id = ?`
            )
            .bind(licenseId)
            .run();

          return response({
            ok: true,
            message: "Devices reset successfully",
            removedDevices: result.meta.changes,
          });
        }

        // Delete license by SHA-256 hash
        if (path === "/admin/delete-license-by-hash") {

          const keyHash = body.keyHash;

          if (
            typeof keyHash !== "string" ||
            !/^[a-fA-F0-9]{64}$/.test(keyHash)
          ) {
            return response({
              ok: false,
              message: "Invalid SHA-256 hash",
            }, 400);
          }

          const existing = await env.DB
            .prepare(
              `SELECT id
               FROM licenses
               WHERE key_hash = ?
               LIMIT 1`
            )
            .bind(keyHash.toLowerCase())
            .first();

          if (!existing) {
            return response({
              ok: false,
              message: "License not found",
            }, 404);
          }

          await env.DB.batch([
            env.DB.prepare(
              `DELETE FROM license_devices
               WHERE license_id = ?`
            ).bind(existing.id),

            env.DB.prepare(
              `DELETE FROM licenses
               WHERE id = ?`
            ).bind(existing.id),
          ]);

          return response({
            ok: true,
            message: "License deleted by hash",
          });
        }

        // Activate, deactivate or delete by license key
        if (
          path === "/admin/deactivate-license" ||
          path === "/admin/activate-license" ||
          path === "/admin/delete-license"
        ) {

          const licenseKey = body.licenseKey;

          if (
            typeof licenseKey !== "string" ||
            licenseKey.trim().length < 8 ||
            licenseKey.trim().length > 255
          ) {
            return response({
              ok: false,
              message: "Invalid license key",
            }, 400);
          }

          const keyHash = await hashKey(
            licenseKey.trim().toUpperCase()
          );

          if (path === "/admin/delete-license") {

            const existing = await env.DB
              .prepare(
                `SELECT id
                 FROM licenses
                 WHERE key_hash = ?
                 LIMIT 1`
              )
              .bind(keyHash)
              .first();

            if (!existing) {
              return response({
                ok: false,
                message: "License not found",
              }, 404);
            }

            await env.DB.batch([
              env.DB.prepare(
                `DELETE FROM license_devices
                 WHERE license_id = ?`
              ).bind(existing.id),

              env.DB.prepare(
                `DELETE FROM licenses
                 WHERE id = ?`
              ).bind(existing.id),
            ]);

            return response({
              ok: true,
              message: "License deleted",
            });
          }

          const newStatus =
            path === "/admin/activate-license"
              ? "active"
              : "inactive";

          const result = await env.DB
            .prepare(
              `UPDATE licenses
               SET status = ?
               WHERE key_hash = ?`
            )
            .bind(newStatus, keyHash)
            .run();

          if (result.meta.changes === 0) {
            return response({
              ok: false,
              message: "License not found",
            }, 404);
          }

          return response({
            ok: true,
            status: newStatus,
            message:
              newStatus === "active"
                ? "License activated"
                : "License deactivated",
          });
        }

        return response({
          ok: false,
          message: "Admin endpoint not found",
        }, 404);
      }

      return response({
        ok: false,
        message: "Not found",
      }, 404);

    } catch (error) {

      console.error("Worker error:", error);

      return response({
        ok: false,
        message: "Server error",
      }, 500);
    }
  },
};
