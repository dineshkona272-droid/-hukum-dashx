require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const cookieParser = require("cookie-parser");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const Database = require("better-sqlite3");
const multer = require("multer");
const {
  Client, GatewayIntentBits, ChannelType, PermissionFlagsBits
} = require("discord.js");
const {
  joinVoiceChannel, getVoiceConnection, createAudioPlayer,
  createAudioResource, AudioPlayerStatus, VoiceConnectionStatus,
  entersState, StreamType
} = require("@discordjs/voice");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
const ENC_KEY = process.env.TOKEN_ENCRYPTION_KEY;
if (!JWT_SECRET || !ENC_KEY || !/^[a-fA-F0-9]{64}$/.test(ENC_KEY)) {
  console.error("Set JWT_SECRET and TOKEN_ENCRYPTION_KEY (64 hex characters) in environment.");
  process.exit(1);
}
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, "public")));
app.use("/api/", rateLimit({ windowMs: 60_000, limit: 120 }));

const db = new Database(path.join(__dirname, "hukum.db"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users(
 id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
 password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','user','reseller')),
 bot_limit INTEGER NOT NULL DEFAULT 0, announcement_enabled INTEGER NOT NULL DEFAULT 0,
 held INTEGER NOT NULL DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS bots(
 id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER NOT NULL,
 name TEXT NOT NULL, token_enc TEXT NOT NULL, token_iv TEXT NOT NULL,
 token_tag TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(owner_id) REFERENCES users(id)
);
`);
const q = (sql) => db.prepare(sql);
const clients = new Map();
const players = new Map();
const uploadsDir = path.join(__dirname, "uploads");
fs.mkdirSync(uploadsDir, { recursive: true });
const upload = multer({
  dest: uploadsDir,
  limits: { fileSize: 20 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    const ok = /\.(mp3|wav|ogg|m4a)$/i.test(file.originalname);
    cb(ok ? null : new Error("Only MP3, WAV, OGG or M4A audio files are allowed."), ok);
  }
});

function encryptToken(token) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", Buffer.from(ENC_KEY, "hex"), iv);
  const data = Buffer.concat([cipher.update(token, "utf8"), cipher.final()]);
  return { enc: data.toString("hex"), iv: iv.toString("hex"), tag: cipher.getAuthTag().toString("hex") };
}
function decryptToken(row) {
  const decipher = crypto.createDecipheriv("aes-256-gcm", Buffer.from(ENC_KEY, "hex"), Buffer.from(row.token_iv, "hex"));
  decipher.setAuthTag(Buffer.from(row.token_tag, "hex"));
  return Buffer.concat([decipher.update(Buffer.from(row.token_enc, "hex")), decipher.final()]).toString("utf8");
}
function createToken(user) {
  return jwt.sign({ id: user.id, role: user.role }, JWT_SECRET, { expiresIn: "12h" });
}
function auth(req, res, next) {
  try {
    const token = req.cookies.hukum_session || (req.headers.authorization || "").replace(/^Bearer /, "");
    req.user = jwt.verify(token, JWT_SECRET);
    const user = q("SELECT * FROM users WHERE id=?").get(req.user.id);
    if (!user || user.held) return res.status(403).json({ error: "Account is unavailable." });
    req.account = user;
    next();
  } catch { res.status(401).json({ error: "Please log in." }); }
}
const adminOnly = (req, res, next) => req.account.role === "admin" ? next() : res.status(403).json({ error: "Admin only." });

function ensureOwner() {
  const username = process.env.OWNER_USERNAME || "admin";
  const password = process.env.OWNER_PASSWORD;
  if (!password || password.length < 12) {
    throw new Error("Set OWNER_PASSWORD in Render Environment (minimum 12 characters).");
  }
  const hash = bcrypt.hashSync(password, 12);
  const existing = q("SELECT id FROM users WHERE username=?").get(username);
  if (!existing) {
    q("INSERT INTO users(username,password_hash,role,bot_limit,announcement_enabled) VALUES(?,?, 'admin',500,1)")
      .run(username, hash);
  } else {
    // Render environment credentials are authoritative for the owner account.
    q("UPDATE users SET password_hash=?, role='admin', held=0 WHERE id=?").run(hash, existing.id);
  }
}
ensureOwner();

app.post("/api/login", rateLimit({ windowMs: 15 * 60_000, limit: 10 }), (req, res) => {
  const { username, password } = req.body || {};
  const user = q("SELECT * FROM users WHERE username=?").get(String(username || ""));
  if (!user || user.held || !bcrypt.compareSync(String(password || ""), user.password_hash))
    return res.status(401).json({ error: "Invalid login or account held." });
  res.cookie("hukum_session", createToken(user), { httpOnly: true, sameSite: "strict", secure: process.env.NODE_ENV === "production", maxAge: 12 * 60 * 60 * 1000 });
  res.json({ username: user.username, role: user.role });
});
app.post("/api/logout", (_req, res) => { res.clearCookie("hukum_session"); res.json({ ok: true }); });
app.get("/api/me", auth, (req, res) => res.json({
  id: req.account.id, username: req.account.username, role: req.account.role,
  botLimit: req.account.bot_limit, announcementEnabled: !!req.account.announcement_enabled
}));

app.get("/api/accounts", auth, adminOnly, (_req, res) => {
  const rows = q(`SELECT u.id,u.username,u.role,u.bot_limit,u.announcement_enabled,u.held,u.created_at,
    (SELECT COUNT(*) FROM bots b WHERE b.owner_id=u.id) AS bot_count
    FROM users u ORDER BY u.id`).all();
  res.json(rows);
});
app.post("/api/accounts", auth, adminOnly, (req, res) => {
  const { username, password, role, botLimit, announcementEnabled } = req.body || {};
  if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(username || "") || String(password || "").length < 10)
    return res.status(400).json({ error: "Username 3-32 chars; password at least 10 chars." });
  if (!["user","reseller"].includes(role)) return res.status(400).json({ error: "Choose user or reseller." });
  const limit = Math.max(0, Math.min(100, Number(botLimit) || 0));
  try {
    q("INSERT INTO users(username,password_hash,role,bot_limit,announcement_enabled) VALUES(?,?,?,?,?)")
      .run(username, bcrypt.hashSync(password, 12), role, limit, announcementEnabled ? 1 : 0);
    res.json({ ok: true });
  } catch { res.status(409).json({ error: "Username already exists." }); }
});
app.patch("/api/accounts/:id", auth, adminOnly, (req, res) => {
  const id = Number(req.params.id);
  if (id === req.account.id) return res.status(400).json({ error: "You cannot hold or delete your own admin account." });
  const row = q("SELECT * FROM users WHERE id=?").get(id);
  if (!row) return res.status(404).json({ error: "Account not found." });
  if (req.body.action === "hold") q("UPDATE users SET held=1 WHERE id=?").run(id);
  else if (req.body.action === "unhold") q("UPDATE users SET held=0 WHERE id=?").run(id);
  else if (req.body.action === "delete") {
    q("DELETE FROM bots WHERE owner_id=?").run(id);
    q("DELETE FROM users WHERE id=?").run(id);
  } else if (req.body.action === "limit") {
    const n = Math.max(0, Math.min(100, Number(req.body.botLimit) || 0));
    if (n < q("SELECT COUNT(*) AS n FROM bots WHERE owner_id=?").get(id).n)
      return res.status(400).json({ error: "Limit cannot be lower than current bot count." });
    q("UPDATE users SET bot_limit=? WHERE id=?").run(n, id);
  } else if (req.body.action === "announcement") {
    q("UPDATE users SET announcement_enabled=? WHERE id=?").run(req.body.enabled ? 1 : 0, id);
  } else return res.status(400).json({ error: "Unknown action." });
  res.json({ ok: true });
});

app.get("/api/bots", auth, (req, res) => {
  const rows = req.account.role === "admin"
    ? q("SELECT b.id,b.name,b.owner_id,u.username FROM bots b JOIN users u ON u.id=b.owner_id ORDER BY b.id").all()
    : q("SELECT id,name,owner_id FROM bots WHERE owner_id=? ORDER BY id").all(req.account.id);
  res.json(rows.map(b => ({ ...b, online: clients.has(b.id) })));
});
app.post("/api/bots", auth, (req, res) => {
  const { name, token } = req.body || {};
  if (!name || !token || typeof token !== "string" || token.length > 300) return res.status(400).json({ error: "Bot name and token are required." });
  const count = q("SELECT COUNT(*) AS n FROM bots WHERE owner_id=?").get(req.account.id).n;
  if (count >= req.account.bot_limit) return res.status(403).json({ error: "Your assigned bot limit has been reached." });
  const enc = encryptToken(token.trim());
  try {
    const result = q("INSERT INTO bots(owner_id,name,token_enc,token_iv,token_tag) VALUES(?,?,?,?,?)")
      .run(req.account.id, String(name).slice(0,60), enc.enc, enc.iv, enc.tag);
    res.json({ id: result.lastInsertRowid, ok: true });
  } catch (e) { res.status(500).json({ error: "Could not save bot." }); }
});
function getBotForUser(req, res, id) {
  const bot = q("SELECT * FROM bots WHERE id=?").get(id);
  if (!bot || (req.account.role !== "admin" && bot.owner_id !== req.account.id)) {
    res.status(404).json({ error: "Bot not found." }); return null;
  }
  return bot;
}
async function connectBot(bot) {
  if (clients.has(bot.id)) return clients.get(bot.id);
  const client = new Client({ intents: [GatewayIntentBits.Guilds, GatewayIntentBits.GuildVoiceStates] });
  await client.login(decryptToken(bot));
  clients.set(bot.id, client);
  client.once("ready", () => console.log(`Bot ready: ${client.user.tag}`));
  client.on("error", e => console.error("Discord client error:", e.message));
  return client;
}
app.post("/api/bots/:id/connect", auth, async (req, res) => {
  const bot = getBotForUser(req, res, Number(req.params.id)); if (!bot) return;
  try { const c = await connectBot(bot); res.json({ ok: true, tag: c.user.tag }); }
  catch (e) { res.status(400).json({ error: "Discord login failed. Check the bot token and Developer Portal settings." }); }
});
app.post("/api/bots/:id/disconnect", auth, async (req, res) => {
  const bot = getBotForUser(req, res, Number(req.params.id)); if (!bot) return;
  const c = clients.get(bot.id);
  if (c) { for (const [guildId] of c.guilds.cache) { const conn = getVoiceConnection(guildId); if (conn) conn.destroy(); } c.destroy(); clients.delete(bot.id); }
  res.json({ ok: true });
});
app.delete("/api/bots/:id", auth, (req, res) => {
  const bot = getBotForUser(req, res, Number(req.params.id)); if (!bot) return;
  const c = clients.get(bot.id); if (c) { c.destroy(); clients.delete(bot.id); }
  q("DELETE FROM bots WHERE id=?").run(bot.id); res.json({ ok: true });
});
app.get("/api/bots/:id/guilds", auth, async (req, res) => {
  const bot = getBotForUser(req, res, Number(req.params.id)); if (!bot) return;
  try {
    const c = await connectBot(bot);
    res.json(c.guilds.cache.map(g => ({ id: g.id, name: g.name })));
  } catch { res.status(400).json({ error: "Connect the bot first and check its token." }); }
});
app.get("/api/bots/:id/guilds/:guildId/channels", auth, async (req, res) => {
  const bot = getBotForUser(req, res, Number(req.params.id)); if (!bot) return;
  try {
    const c = await connectBot(bot), guild = await c.guilds.fetch(req.params.guildId);
    const me = await guild.members.fetchMe();
    if (!me.permissions.has(PermissionFlagsBits.ViewChannel)) return res.status(403).json({ error: "Bot needs View Channel permission." });
    const channels = await guild.channels.fetch();
    res.json(channels.filter(ch => ch && [ChannelType.GuildVoice, ChannelType.GuildStageVoice].includes(ch.type))
      .map(ch => ({ id: ch.id, name: ch.name, type: ch.type })));
  } catch { res.status(400).json({ error: "Could not load voice channels." }); }
});
// Announcement channels are fetched separately from voice channels so the UI
// never accidentally offers a voice channel as an announcement destination.
app.get("/api/bots/:id/guilds/:guildId/text-channels", auth, async (req, res) => {
  const bot = getBotForUser(req, res, Number(req.params.id)); if (!bot) return;
  try {
    const c = await connectBot(bot);
    const guild = await c.guilds.fetch(req.params.guildId);
    const me = await guild.members.fetchMe();
    const channels = await guild.channels.fetch();
    const textChannels = channels
      .filter(ch => ch && [ChannelType.GuildText, ChannelType.GuildAnnouncement].includes(ch.type))
      .filter(ch => {
        const perms = ch.permissionsFor(me);
        return perms?.has(PermissionFlagsBits.ViewChannel) && perms?.has(PermissionFlagsBits.SendMessages);
      })
      .map(ch => ({ id: ch.id, name: ch.name, type: ch.type }));
    res.json(textChannels);
  } catch (e) {
    res.status(400).json({ error: "Could not load text channels. Check the bot's server access and View Channel permission." });
  }
});

app.post("/api/bots/:id/voice/join", auth, async (req, res) => {
  const bot = getBotForUser(req, res, Number(req.params.id)); if (!bot) return;
  try {
    const c = await connectBot(bot), guild = await c.guilds.fetch(req.body.guildId);
    const channel = await guild.channels.fetch(req.body.channelId);
    if (!channel || ![ChannelType.GuildVoice, ChannelType.GuildStageVoice].includes(channel.type)) throw new Error("Invalid voice channel.");
    const me = await guild.members.fetchMe();
    const perms = channel.permissionsFor(me);
    if (!perms?.has(PermissionFlagsBits.Connect) || !perms?.has(PermissionFlagsBits.Speak)) throw new Error("Bot needs Connect and Speak permissions.");
    const old = getVoiceConnection(guild.id); if (old) old.destroy();
    const conn = joinVoiceChannel({ channelId: channel.id, guildId: guild.id, adapterCreator: guild.voiceAdapterCreator, selfDeaf: false });
    await entersState(conn, VoiceConnectionStatus.Ready, 15_000);
    res.json({ ok: true });
  } catch (e) { res.status(400).json({ error: e.message || "Could not join voice channel." }); }
});
app.post("/api/bots/:id/voice/leave", auth, (req, res) => {
  const bot = getBotForUser(req, res, Number(req.params.id)); if (!bot) return;
  const conn = getVoiceConnection(String(req.body.guildId || ""));
  if (conn) conn.destroy();
  players.delete(bot.id); res.json({ ok: true });
});
app.post("/api/bots/:id/music/upload", auth, upload.single("audio"), async (req, res) => {
  const bot = getBotForUser(req, res, Number(req.params.id)); if (!bot) { if(req.file) fs.unlinkSync(req.file.path); return; }
  const guildId = String(req.body.guildId || "");
  const conn = getVoiceConnection(guildId);
  if (!conn || !req.file) return res.status(400).json({ error: "Join a voice channel first and select an audio file." });
  try {
    const player = players.get(bot.id) || createAudioPlayer();
    players.set(bot.id, player); conn.subscribe(player);
    const resource = createAudioResource(fs.createReadStream(req.file.path), { inputType: StreamType.Arbitrary, inlineVolume: true });
    resource.volume?.setVolume(Math.max(0.1, Math.min(1, Number(req.body.volume || 100) / 100)));
    player.play(resource);
    player.once(AudioPlayerStatus.Idle, () => { try { fs.unlinkSync(req.file.path); } catch {} });
    res.json({ ok: true, message: "Audio playback started." });
  } catch { res.status(400).json({ error: "Audio playback failed." }); }
});
app.post("/api/bots/:id/music/url", auth, async (req, res) => {
  const bot = getBotForUser(req, res, Number(req.params.id)); if (!bot) return;
  const url = String(req.body.url || "");
  if (!/^https:\/\//i.test(url)) return res.status(400).json({ error: "Use a direct HTTPS audio stream URL. YouTube page URLs are not direct audio streams." });
  res.status(501).json({ error: "YouTube extraction is not included in this starter build. Use an authorized direct audio stream or uploaded audio file." });
});
app.post("/api/bots/:id/announcement", auth, async (req, res) => {
  const bot = getBotForUser(req, res, Number(req.params.id)); if (!bot) return;
  if (!req.account.announcement_enabled) return res.status(403).json({ error: "Announcement permission was not assigned by admin." });
  const { guildId, channelId, message } = req.body || {};
  if (!message || String(message).length > 1800) return res.status(400).json({ error: "Message must be 1-1800 characters." });
  try {
    const c = await connectBot(bot);
    const guild = await c.guilds.fetch(String(guildId || ""));
    const channel = await guild.channels.fetch(String(channelId || ""));
    if (!channel || ![ChannelType.GuildText, ChannelType.GuildAnnouncement].includes(channel.type))
      throw new Error("Select a valid text or announcement channel.");
    const me = await guild.members.fetchMe();
    const perms = channel.permissionsFor(me);
    if (!perms?.has(PermissionFlagsBits.ViewChannel)) throw new Error("Bot needs View Channel permission.");
    if (!perms?.has(PermissionFlagsBits.SendMessages)) throw new Error("Bot needs Send Messages permission.");
    await channel.send({ content: String(message), allowedMentions: { parse: [] } });
    res.json({ ok: true });
  } catch (e) { res.status(400).json({ error: e.message || "Announcement failed." }); }
});

app.get("*", (_req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));
app.listen(PORT, () => console.log(`HUKUM Dashboard listening on ${PORT}`));
process.on("SIGTERM", () => { for (const c of clients.values()) c.destroy(); process.exit(0); });
