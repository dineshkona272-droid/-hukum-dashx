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
const { spawn } = require("child_process");
const ffmpegPath = require("ffmpeg-static") || process.env.FFMPEG_PATH || "ffmpeg";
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

const dbPath = process.env.DB_PATH || path.join(__dirname, "hukum.db");
fs.mkdirSync(path.dirname(dbPath), { recursive: true });
const db = new Database(dbPath);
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
CREATE TABLE IF NOT EXISTS announcement_settings(
 user_id INTEGER PRIMARY KEY, message TEXT NOT NULL DEFAULT '', repeat_count INTEGER NOT NULL DEFAULT 1,
 delay_seconds INTEGER NOT NULL DEFAULT 5, updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS announcement_jobs(
 id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, status TEXT NOT NULL, total INTEGER NOT NULL,
 sent INTEGER NOT NULL DEFAULT 0, details TEXT NOT NULL DEFAULT '[]', created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);
const q = (sql) => db.prepare(sql);
const clients = new Map();
const players = new Map();
const playbackProcesses = new Map();
const announcementJobs = new Map();
const uploadsDir = process.env.UPLOADS_DIR || path.join(__dirname, "uploads");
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
  if (c) { for (const [guildId] of c.guilds.cache) { const conn = getVoiceConnection(guildId, String(bot.id)); if (conn) conn.destroy(); } c.destroy(); clients.delete(bot.id); }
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
app.post("/api/bots/:id/voice/join", auth, async (req, res) => {
  const bot = getBotForUser(req, res, Number(req.params.id)); if (!bot) return;
  try {
    const c = await connectBot(bot), guild = await c.guilds.fetch(req.body.guildId);
    const channel = await guild.channels.fetch(req.body.channelId);
    if (!channel || ![ChannelType.GuildVoice, ChannelType.GuildStageVoice].includes(channel.type)) throw new Error("Invalid voice channel.");
    const me = await guild.members.fetchMe();
    const perms = channel.permissionsFor(me);
    if (!perms?.has(PermissionFlagsBits.Connect) || !perms?.has(PermissionFlagsBits.Speak)) throw new Error("Bot needs Connect and Speak permissions.");
    const group = String(bot.id);
    const old = getVoiceConnection(guild.id, group); if (old) old.destroy();
    const conn = joinVoiceChannel({ channelId: channel.id, guildId: guild.id, adapterCreator: guild.voiceAdapterCreator, selfDeaf: false, group });
    await entersState(conn, VoiceConnectionStatus.Ready, 15_000);
    res.json({ ok: true });
  } catch (e) { res.status(400).json({ error: e.message || "Could not join voice channel." }); }
});
app.post("/api/bots/:id/voice/leave", auth, (req, res) => {
  const bot = getBotForUser(req, res, Number(req.params.id)); if (!bot) return;
  const conn = getVoiceConnection(String(req.body.guildId || ""), String(bot.id));
  if (conn) conn.destroy();
  stopPlayback(bot.id); players.delete(bot.id); res.json({ ok: true });
});
function stopPlayback(botId) {
  const active = playbackProcesses.get(botId);
  if (active) {
    for (const proc of active.processes || []) {
      try { proc.kill("SIGKILL"); } catch {}
    }
    playbackProcesses.delete(botId);
  }
  const player = players.get(botId);
  if (player) { try { player.stop(true); } catch {} }
}
function makeFfmpeg(inputArgs) {
  if (!ffmpegPath) throw new Error("FFmpeg binary is unavailable. Check the ffmpeg-static installation.");
  return spawn(ffmpegPath, [
    "-hide_banner", "-loglevel", "error", ...inputArgs,
    "-vn", "-map_metadata", "-1", "-c:a", "libopus", "-b:a", "128k",
    "-ar", "48000", "-ac", "2", "-f", "ogg", "pipe:1"
  ], { stdio: ["pipe", "pipe", "pipe"] });
}
function waitForAudioOutput(stream, processes) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const clean = () => {
      stream.off("data", onData);
      for (const p of processes) p.off("close", onClose);
      for (const p of processes) p.off("error", onError);
    };
    const fail = (err) => { if (settled) return; settled = true; clean(); reject(err); };
    const onData = (chunk) => {
      if (settled) return;
      settled = true; stream.pause(); stream.unshift(chunk); clean(); resolve();
    };
    const onClose = (code) => { if (code !== 0) fail(new Error("Audio conversion/source failed. Check the audio file or public YouTube URL.")); };
    const onError = () => fail(new Error("Could not start the audio playback process."));
    stream.once("data", onData);
    for (const p of processes) { p.once("close", onClose); p.once("error", onError); }
    stream.once("error", onError);
  });
}
async function playConvertedAudio(bot, guildId, ffmpeg, processes, cleanupFiles = [], requestedVolume = 70) {
  const conn = getVoiceConnection(guildId, String(bot.id));
  if (!conn) throw new Error("Join the bot to a voice channel first.");
  await entersState(conn, VoiceConnectionStatus.Ready, 10_000);
  await waitForAudioOutput(ffmpeg.stdout, processes);
  const player = players.get(bot.id) || createAudioPlayer();
  stopPlayback(bot.id);
  players.set(bot.id, player);
  const resource = createAudioResource(ffmpeg.stdout, { inputType: StreamType.OggOpus, inlineVolume: true });
  const numericVolume = Number(requestedVolume);
  const safeVolume = Number.isFinite(numericVolume) ? Math.max(10, Math.min(200, numericVolume)) : 70;
  resource.volume?.setVolume(safeVolume / 100);
  conn.subscribe(player);
  const active = { processes, cleanupFiles };
  playbackProcesses.set(bot.id, active);
  const cleanup = () => {
    if (playbackProcesses.get(bot.id) === active) playbackProcesses.delete(bot.id);
    for (const proc of processes) { try { if (proc.exitCode === null) proc.kill("SIGKILL"); } catch {} }
    for (const file of cleanupFiles) { try { fs.unlinkSync(file); } catch {} }
  };
  player.once(AudioPlayerStatus.Idle, cleanup);
  player.once("error", cleanup);
  player.play(resource);
  return { ok: true, message: "Audio playback started.", volume: safeVolume };
}
app.post("/api/bots/:id/music/upload", auth, upload.single("audio"), async (req, res) => {
  const bot = getBotForUser(req, res, Number(req.params.id));
  if (!bot) { if (req.file) try { fs.unlinkSync(req.file.path); } catch {} return; }
  if (!req.file) return res.status(400).json({ error: "Choose an MP3, WAV, OGG or M4A file." });
  const guildId = String(req.body.guildId || "");
  const conn = getVoiceConnection(guildId, String(bot.id));
  if (!conn) { try { fs.unlinkSync(req.file.path); } catch {} return res.status(400).json({ error: "Join a voice channel first." }); }
  let ffmpeg;
  try {
    stopPlayback(bot.id);
    ffmpeg = makeFfmpeg(["-i", req.file.path]);
    const requestedVolume = Number(req.body.volume ?? 70);
    const safeVolume = Number.isFinite(requestedVolume) ? Math.max(10, Math.min(200, requestedVolume)) : 70;
    const result = await playConvertedAudio(bot, guildId, ffmpeg, [ffmpeg], [req.file.path], safeVolume);
    res.json(result);
  } catch (e) {
    if (ffmpeg) try { ffmpeg.kill("SIGKILL"); } catch {}
    try { fs.unlinkSync(req.file.path); } catch {}
    res.status(400).json({ error: e.message || "Audio playback failed." });
  }
});
app.post("/api/bots/:id/music/url", auth, async (req, res) => {
  const bot = getBotForUser(req, res, Number(req.params.id)); if (!bot) return;
  const url = String(req.body.url || "").trim();
  let parsed;
  try { parsed = new URL(url); } catch { return res.status(400).json({ error: "Paste a valid YouTube URL." }); }
  const host = parsed.hostname.toLowerCase().replace(/^www\./, "");
  if (parsed.protocol !== "https:" || !["youtube.com", "m.youtube.com", "youtu.be", "music.youtube.com"].includes(host))
    return res.status(400).json({ error: "Only public YouTube or youtu.be URLs are supported here." });
  const guildId = String(req.body.guildId || "");
  if (!getVoiceConnection(guildId, String(bot.id))) return res.status(400).json({ error: "Join the bot to a voice channel first." });
  let ytdlp, ffmpeg;
  try {
    stopPlayback(bot.id);
    ytdlp = spawn(process.env.PYTHON_BIN || "python3", ["-m", "yt_dlp", "--no-playlist", "--no-warnings", "--quiet", "--format", "bestaudio/best", "--output", "-", url], { stdio: ["ignore", "pipe", "pipe"] });
    ffmpeg = makeFfmpeg(["-i", "pipe:0"]);
    ytdlp.stdout.pipe(ffmpeg.stdin);
    const requestedVolume = Number(req.body.volume ?? 70);
    const safeVolume = Number.isFinite(requestedVolume) ? Math.max(10, Math.min(200, requestedVolume)) : 70;
    const result = await playConvertedAudio(bot, guildId, ffmpeg, [ytdlp, ffmpeg], [], safeVolume);
    res.json(result);
  } catch (e) {
    for (const proc of [ytdlp, ffmpeg]) if (proc) try { proc.kill("SIGKILL"); } catch {}
    res.status(400).json({ error: e.message || "Could not play this YouTube URL. It may be private, age-restricted or unavailable." });
  }
});
app.post("/api/bots/:id/announcement", auth, async (req, res) => {
  const bot = getBotForUser(req, res, Number(req.params.id)); if (!bot) return;
  if (!req.account.announcement_enabled) return res.status(403).json({ error: "Announcement permission was not assigned by admin." });
  const { guildId, channelId, message } = req.body || {};
  if (!message || String(message).length > 1800) return res.status(400).json({ error: "Message must be 1-1800 characters." });
  try {
    const c = await connectBot(bot), channel = await c.channels.fetch(channelId);
    if (!channel || channel.guildId !== guildId || !channel.isTextBased()) throw new Error("Invalid text channel.");
    const me = await channel.guild.members.fetchMe();
    if (!channel.permissionsFor(me)?.has(PermissionFlagsBits.SendMessages)) throw new Error("Bot needs Send Messages permission.");
    await channel.send({ content: String(message), allowedMentions: { parse: [] } });
    res.json({ ok: true });
  } catch (e) { res.status(400).json({ error: e.message || "Announcement failed." }); }
});


// Dedicated text-channel endpoint: voice channels are never returned here.
app.get("/api/bots/:id/guilds/:guildId/text-channels", auth, async (req, res) => {
  const bot = getBotForUser(req, res, Number(req.params.id)); if (!bot) return;
  try {
    const c = await connectBot(bot), guild = await c.guilds.fetch(req.params.guildId);
    const me = await guild.members.fetchMe(), channels = await guild.channels.fetch();
    const usable = channels.filter(ch => ch && [ChannelType.GuildText, ChannelType.GuildAnnouncement].includes(ch.type))
      .filter(ch => { const p = ch.permissionsFor(me); return p?.has(PermissionFlagsBits.ViewChannel) && p?.has(PermissionFlagsBits.SendMessages); })
      .map(ch => ({ id: ch.id, name: ch.name, type: ch.type }));
    res.json(usable);
  } catch { res.status(400).json({ error: "Could not load permitted text channels. Check bot access." }); }
});
function getSelectedBots(req, res, ids) {
  if (!Array.isArray(ids) || !ids.length || ids.length > 100) { res.status(400).json({error:"Select at least one bot."}); return null; }
  const out=[];
  for (const raw of ids) { const id=Number(raw); if(!Number.isSafeInteger(id)||id<1){res.status(400).json({error:"Invalid bot selection."});return null;} const b=getBotForUser(req,res,id); if(!b)return null; out.push(b); }
  return [...new Map(out.map(b=>[b.id,b])).values()];
}
const sleep = ms => new Promise(resolve => setTimeout(resolve,ms));
app.post("/api/multi/voice/join", auth, async (req,res) => {
  const bots=getSelectedBots(req,res,req.body?.botIds); if(!bots)return;
  const {guildId,channelId}=req.body; if(!/^\d{17,20}$/.test(String(guildId||""))||!/^\d{17,20}$/.test(String(channelId||"")))return res.status(400).json({error:"Choose a server and voice channel."});
  const results=[];
  for(const bot of bots){try{const c=await connectBot(bot),g=await c.guilds.fetch(guildId),ch=await g.channels.fetch(channelId),me=await g.members.fetchMe();if(!ch||![ChannelType.GuildVoice,ChannelType.GuildStageVoice].includes(ch.type))throw Error("Invalid voice channel");const p=ch.permissionsFor(me);if(!p?.has(PermissionFlagsBits.Connect)||!p?.has(PermissionFlagsBits.Speak))throw Error("Missing Connect/Speak permission");const group=String(bot.id),old=getVoiceConnection(g.id,group);if(old&&old.joinConfig.channelId===ch.id){results.push({botId:bot.id,name:bot.name,ok:true,status:"already connected"});continue;}if(old)old.destroy();const conn=joinVoiceChannel({channelId:ch.id,guildId:g.id,adapterCreator:g.voiceAdapterCreator,selfDeaf:false,group});await entersState(conn,VoiceConnectionStatus.Ready,15000);results.push({botId:bot.id,name:bot.name,ok:true});}catch(e){results.push({botId:bot.id,name:bot.name,ok:false,error:e.message});}}
  res.json({ok:results.some(x=>x.ok),results});
});
app.post("/api/multi/voice/disconnect", auth, async (req,res) => {
  const bots=getSelectedBots(req,res,req.body?.botIds); if(!bots)return; const guildId=String(req.body.guildId||"");const results=[];
  for(const bot of bots){const c=clients.get(bot.id);let found=0;if(c){for(const [gid] of c.guilds.cache){if(guildId&&gid!==guildId)continue;const conn=getVoiceConnection(gid,String(bot.id));if(conn){conn.destroy();found++;}}}results.push({botId:bot.id,name:bot.name,disconnected:found});}
  res.json({ok:true,results});
});
app.get("/api/announcements/settings", auth, (req,res)=>{const x=q("SELECT message,repeat_count,delay_seconds FROM announcement_settings WHERE user_id=?").get(req.account.id);res.json(x||{message:"",repeat_count:1,delay_seconds:5});});
app.put("/api/announcements/settings", auth, (req,res)=>{const {message,repeatCount,delay}=req.body||{};if(typeof message!=="string"||message.length<1||message.length>1800||!Number.isInteger(Number(repeatCount))||Number(repeatCount)<1||Number(repeatCount)>10||!Number.isInteger(Number(delay))||Number(delay)<1||Number(delay)>60)return res.status(400).json({error:"Message 1-1800 chars, count 1-10, delay 1-60 seconds."});q(`INSERT INTO announcement_settings(user_id,message,repeat_count,delay_seconds) VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET message=excluded.message,repeat_count=excluded.repeat_count,delay_seconds=excluded.delay_seconds,updated_at=CURRENT_TIMESTAMP`).run(req.account.id,message,Number(repeatCount),Number(delay));res.json({ok:true});});
app.post("/api/announcements/start", auth, async (req,res)=>{
  if(!req.account.announcement_enabled)return res.status(403).json({error:"Announcement permission was not assigned by admin."});
  const bots=getSelectedBots(req,res,req.body?.botIds);if(!bots)return;const {guildId,channelId,message}=req.body;const count=Number(req.body.repeatCount),delay=Number(req.body.delay);
  if(typeof message!=="string"||!message.trim()||message.length>1800||!Number.isInteger(count)||count<1||count>10||!Number.isInteger(delay)||delay<1||delay>60||!/^[0-9]{17,20}$/.test(String(guildId||""))||!/^[0-9]{17,20}$/.test(String(channelId||"")))return res.status(400).json({error:"Invalid message, server, channel, repeat count or delay."});
  const key=String(req.account.id);if(announcementJobs.has(key)&&announcementJobs.get(key).status==="running")return res.status(409).json({error:"You already have an active announcement job."});
  const id=crypto.randomUUID(),job={id,userId:req.account.id,status:"running",total:count*bots.length,sent:0,details:[],cancelled:false};announcementJobs.set(key,job);q("INSERT INTO announcement_jobs(id,user_id,status,total,sent,details) VALUES(?,?, 'running',?,0,'[]')").run(id,req.account.id,job.total);
  res.json({ok:true,jobId:id,total:job.total});
  (async()=>{try{for(const bot of bots){if(job.cancelled)break;let channel;try{const c=await connectBot(bot),g=await c.guilds.fetch(guildId);channel=await g.channels.fetch(channelId);if(!channel||channel.guildId!==guildId||![ChannelType.GuildText,ChannelType.GuildAnnouncement].includes(channel.type))throw Error("Invalid text channel");const me=await g.members.fetchMe(),p=channel.permissionsFor(me);if(!p?.has(PermissionFlagsBits.ViewChannel)||!p?.has(PermissionFlagsBits.SendMessages))throw Error("Missing channel permissions");}catch(e){job.details.push({botId:bot.id,name:bot.name,error:e.message});continue;}
    for(let i=0;i<count&&!job.cancelled;i++){try{await channel.send({content:message,allowedMentions:{parse:[]}});job.sent++;job.details.push({botId:bot.id,name:bot.name,send:i+1,ok:true});}catch(e){job.details.push({botId:bot.id,name:bot.name,send:i+1,error:e.message});if(e.status===429)await sleep(Math.min(60000,Number(e.retry_after||5)*1000));}q("UPDATE announcement_jobs SET sent=?,details=? WHERE id=?").run(job.sent,JSON.stringify(job.details),id);if(i<count-1&&!job.cancelled){for(let waited=0;waited<delay*1000&&!job.cancelled;waited+=100)await sleep(100);}}
  }job.status=job.cancelled?"cancelled":"completed";}catch(e){job.status="failed";job.details.push({error:e.message});}finally{q("UPDATE announcement_jobs SET status=?,sent=?,details=? WHERE id=?").run(job.status,job.sent,JSON.stringify(job.details),id);}})();
});
app.post("/api/announcements/cancel", auth, (req,res)=>{const job=announcementJobs.get(String(req.account.id));if(!job||job.status!=="running")return res.status(404).json({error:"No active job."});job.cancelled=true;job.status="cancelling";res.json({ok:true});});
app.get("/api/announcements/status", auth, (req,res)=>{const job=announcementJobs.get(String(req.account.id));if(job)return res.json({id:job.id,status:job.status,total:job.total,sent:job.sent,remaining:Math.max(0,job.total-job.sent),progress:job.total?Math.round(job.sent/job.total*100):0,details:job.details});const row=q("SELECT * FROM announcement_jobs WHERE user_id=? ORDER BY created_at DESC LIMIT 1").get(req.account.id);res.json(row?{id:row.id,status:row.status,total:row.total,sent:row.sent,remaining:Math.max(0,row.total-row.sent),progress:row.total?Math.round(row.sent/row.total*100):0,details:JSON.parse(row.details)}:{status:"idle",total:0,sent:0,remaining:0,progress:0,details:[]});});

app.get("*", (_req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));
app.listen(PORT, () => console.log(`HUKUM Dashboard listening on ${PORT}`));
process.on("SIGTERM", () => { for (const c of clients.values()) c.destroy(); process.exit(0); });
