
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
  Client,
  GatewayIntentBits,
  ChannelType,
  PermissionFlagsBits
} = require("discord.js");

const {
  joinVoiceChannel,
  createAudioPlayer,
  createAudioResource,
  AudioPlayerStatus,
  VoiceConnectionStatus,
  entersState,
  StreamType
} = require("@discordjs/voice");

const app = express();
const PORT = Number(process.env.PORT || 3000);

const JWT_SECRET = process.env.JWT_SECRET;
const ENC_KEY = process.env.TOKEN_ENCRYPTION_KEY;

if (
  !JWT_SECRET ||
  !ENC_KEY ||
  !/^[a-fA-F0-9]{64}$/.test(ENC_KEY)
) {
  console.error("Missing JWT_SECRET or TOKEN_ENCRYPTION_KEY.");
  process.exit(1);
}

app.disable("x-powered-by");

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(cookieParser());

app.use(
  "/api/",
  rateLimit({
    windowMs: 60000,
    limit: 120
  })
);

app.use(express.static(path.join(__dirname, "public")));

const db = new Database(
  process.env.DATABASE_PATH ||
  path.join(__dirname, "hukum.db")
);

db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
CREATE TABLE IF NOT EXISTS users(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT UNIQUE NOT NULL,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('admin','user','reseller')),
 bot_limit INTEGER NOT NULL DEFAULT 0,
 announcement_enabled INTEGER NOT NULL DEFAULT 0,
 held INTEGER NOT NULL DEFAULT 0,
 created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS bots(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 owner_id INTEGER NOT NULL,
 name TEXT NOT NULL,
 token_enc TEXT NOT NULL,
 token_iv TEXT NOT NULL,
 token_tag TEXT NOT NULL,
 created_at TEXT DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(owner_id) REFERENCES users(id)
);
`);

const q = sql => db.prepare(sql);

const clients = new Map();
const voiceStates = new Map();
const players = new Map();
const uploadsDir = path.join(__dirname, "uploads");

fs.mkdirSync(uploadsDir, { recursive: true });

function stateKey(botId, guildId) {
  return `${botId}:${guildId}`;
}

function encryptToken(token) {
  const iv = crypto.randomBytes(12);

  const cipher = crypto.createCipheriv(
    "aes-256-gcm",
    Buffer.from(ENC_KEY, "hex"),
    iv
  );

  const data = Buffer.concat([
    cipher.update(token, "utf8"),
    cipher.final()
  ]);

  return {
    enc: data.toString("hex"),
    iv: iv.toString("hex"),
    tag: cipher.getAuthTag().toString("hex")
  };
}

function decryptToken(row) {
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    Buffer.from(ENC_KEY, "hex"),
    Buffer.from(row.token_iv, "hex")
  );

  decipher.setAuthTag(
    Buffer.from(row.token_tag, "hex")
  );

  return Buffer.concat([
    decipher.update(Buffer.from(row.token_enc, "hex")),
    decipher.final()
  ]).toString("utf8");
}

function createToken(user) {
  return jwt.sign(
    { id: user.id, role: user.role },
    JWT_SECRET,
    { expiresIn: "12h" }
  );
}

function auth(req, res, next) {
  try {
    const token =
      req.cookies.hukum_session ||
      (req.headers.authorization || "").replace(/^Bearer /, "");

    const decoded = jwt.verify(token, JWT_SECRET);

    const user = q(
      "SELECT * FROM users WHERE id=?"
    ).get(decoded.id);

    if (!user || user.held) {
      return res.status(403).json({
        error: "Account unavailable."
      });
    }

    req.user = decoded;
    req.account = user;

    next();
  } catch {
    res.status(401).json({
      error: "Please log in."
    });
  }
}

function adminOnly(req, res, next) {
  if (req.account.role !== "admin") {
    return res.status(403).json({
      error: "Admin only."
    });
  }

  next();
}

function getBotForUser(req, res, id) {
  const bot = q(
    "SELECT * FROM bots WHERE id=?"
  ).get(id);

  if (
    !bot ||
    (
      req.account.role !== "admin" &&
      bot.owner_id !== req.account.id
    )
  ) {
    res.status(404).json({
      error: "Bot not found."
    });

    return null;
  }

  return bot;
}

function ensureOwner() {
  const username = process.env.OWNER_USERNAME || "admin";
  const password = process.env.OWNER_PASSWORD;

  if (!password || password.length < 12) {
    throw new Error(
      "Set OWNER_PASSWORD in Render. Minimum 12 characters."
    );
  }

  const hash = bcrypt.hashSync(password, 12);

  const existing = q(
    "SELECT id FROM users WHERE username=?"
  ).get(username);

  if (!existing) {
    q(`
      INSERT INTO users
      (username,password_hash,role,bot_limit,announcement_enabled)
      VALUES(?,?,'admin',500,1)
    `).run(username, hash);
  } else {
    q(`
      UPDATE users
      SET password_hash=?,role='admin',held=0
      WHERE id=?
    `).run(hash, existing.id);
  }
}

ensureOwner();

/* AUTHENTICATION */

app.post(
  "/api/login",
  rateLimit({ windowMs: 900000, limit: 10 }),
  (req, res) => {
    const username = String(req.body.username || "");
    const password = String(req.body.password || "");

    const user = q(
      "SELECT * FROM users WHERE username=?"
    ).get(username);

    if (
      !user ||
      user.held ||
      !bcrypt.compareSync(password, user.password_hash)
    ) {
      return res.status(401).json({
        error: "Invalid login."
      });
    }

    res.cookie(
      "hukum_session",
      createToken(user),
      {
        httpOnly: true,
        sameSite: "strict",
        secure: process.env.NODE_ENV === "production",
        maxAge: 12 * 60 * 60 * 1000
      }
    );

    res.json({
      username: user.username,
      role: user.role
    });
  }
);

app.post("/api/logout", (_req, res) => {
  res.clearCookie("hukum_session");
  res.json({ ok: true });
});

app.get("/api/me", auth, (req, res) => {
  res.json({
    id: req.account.id,
    username: req.account.username,
    role: req.account.role,
    botLimit: req.account.bot_limit,
    announcementEnabled:
      !!req.account.announcement_enabled
  });
});

/* ACCOUNT MANAGER */

app.get("/api/accounts", auth, adminOnly, (_req, res) => {
  const rows = q(`
    SELECT u.id,u.username,u.role,u.bot_limit,
    u.announcement_enabled,u.held,u.created_at,
    (SELECT COUNT(*) FROM bots b
    WHERE b.owner_id=u.id) AS bot_count
    FROM users u ORDER BY u.id
  `).all();

  res.json(rows);
});

app.post("/api/accounts", auth, adminOnly, (req, res) => {
  const {
    username,
    password,
    role,
    botLimit,
    announcementEnabled
  } = req.body;

  if (
    !/^[a-zA-Z0-9_.-]{3,32}$/.test(username || "") ||
    String(password || "").length < 10
  ) {
    return res.status(400).json({
      error: "Invalid username or password."
    });
  }

  if (!["user", "reseller"].includes(role)) {
    return res.status(400).json({
      error: "Invalid role."
    });
  }

  try {
    q(`
      INSERT INTO users
      (username,password_hash,role,bot_limit,announcement_enabled)
      VALUES(?,?,?,?,?)
    `).run(
      username,
      bcrypt.hashSync(password, 12),
      role,
      Math.max(0, Math.min(100, Number(botLimit) || 0)),
      announcementEnabled ? 1 : 0
    );

    res.json({ ok: true });
  } catch {
    res.status(409).json({
      error: "Username already exists."
    });
  }
});

app.patch("/api/accounts/:id", auth, adminOnly, (req, res) => {
  const id = Number(req.params.id);

  if (id === req.account.id) {
    return res.status(400).json({
      error: "Cannot modify your own admin account."
    });
  }

  const user = q(
    "SELECT * FROM users WHERE id=?"
  ).get(id);

  if (!user) {
    return res.status(404).json({
      error: "Account not found."
    });
  }

  const action = req.body.action;

  if (action === "hold" || action === "unhold") {
    q("UPDATE users SET held=? WHERE id=?")
      .run(action === "hold" ? 1 : 0, id);
  } else if (action === "delete") {
    q("DELETE FROM bots WHERE owner_id=?").run(id);
    q("DELETE FROM users WHERE id=?").run(id);
  } else if (action === "announcement") {
    q(
      "UPDATE users SET announcement_enabled=? WHERE id=?"
    ).run(req.body.enabled ? 1 : 0, id);
  } else if (action === "limit") {
    const limit = Math.max(
      0,
      Math.min(100, Number(req.body.botLimit) || 0)
    );

    const count = q(
      "SELECT COUNT(*) AS n FROM bots WHERE owner_id=?"
    ).get(id).n;

    if (limit < count) {
      return res.status(400).json({
        error: "Limit below current bot count."
      });
    }

    q("UPDATE users SET bot_limit=? WHERE id=?")
      .run(limit, id);
  } else {
    return res.status(400).json({
      error: "Unknown action."
    });
  }

  res.json({ ok: true });
});

/* BOT MANAGER */

app.get("/api/bots", auth, (req, res) => {
  const rows = req.account.role === "admin"
    ? q(`
        SELECT b.id,b.name,b.owner_id,u.username
        FROM bots b JOIN users u ON u.id=b.owner_id
        ORDER BY b.id
      `).all()
    : q(`
        SELECT id,name,owner_id FROM bots
        WHERE owner_id=? ORDER BY id
      `).all(req.account.id);

  res.json(rows.map(bot => ({
    ...bot,
    online: clients.has(bot.id)
  })));
});

app.post("/api/bots", auth, (req, res) => {
  const name = String(req.body.name || "").trim();
  const token = String(req.body.token || "").trim();

  if (!name || !token || token.length > 300) {
    return res.status(400).json({
      error: "Bot name and valid token required."
    });
  }

  const count = q(
    "SELECT COUNT(*) AS n FROM bots WHERE owner_id=?"
  ).get(req.account.id).n;

  if (count >= req.account.bot_limit) {
    return res.status(403).json({
      error: "Bot limit reached."
    });
  }

  const encrypted = encryptToken(token);

  try {
    const result = q(`
      INSERT INTO bots
      (owner_id,name,token_enc,token_iv,token_tag)
      VALUES(?,?,?,?,?)
    `).run(
      req.account.id,
      name.slice(0, 60),
      encrypted.enc,
      encrypted.iv,
      encrypted.tag
    );

    res.json({
      ok: true,
      id: result.lastInsertRowid
    });
  } catch {
    res.status(500).json({
      error: "Could not save bot."
    });
  }
});

async function connectBot(bot) {
  if (clients.has(bot.id)) {
    const existing = clients.get(bot.id);

    if (existing.isReady()) return existing;
    await existing.isReady();

    return existing;
  }

  const client = new Client({
    intents: [
      GatewayIntentBits.Guilds,
      GatewayIntentBits.GuildVoiceStates
    ]
  });

  clients.set(bot.id, client);

  client.on("error", error => {
    console.error("Discord client error:", error.message);
  });

  try {
    await client.login(decryptToken(bot));
    await client.isReady();

    console.log("Bot ready:", client.user.tag);

    return client;
  } catch (error) {
    clients.delete(bot.id);
    client.destroy();
    throw error;
  }
}

app.post("/api/bots/:id/connect", auth, async (req, res) => {
  const bot = getBotForUser(
    req, res, Number(req.params.id)
  );

  if (!bot) return;

  try {
    const client = await connectBot(bot);

    res.json({
      ok: true,
      tag: client.user.tag
    });
  } catch {
    res.status(400).json({
      error: "Discord login failed. Check bot token."
    });
  }
});

async function disconnectBot(botId) {
  for (const [key, state] of voiceStates) {
    if (state.botId === botId) {
      state.connection.destroy();
      voiceStates.delete(key);
    }
  }

  const playerEntries = [...players.entries()];

  for (const [key, player] of playerEntries) {
    if (key.startsWith(`${botId}:`)) {
      player.stop(true);
      players.delete(key);
    }
  }

  const client = clients.get(botId);

  if (client) {
    client.destroy();
    clients.delete(botId);
  }
}

app.post("/api/bots/:id/disconnect", auth, async (req, res) => {
  const bot = getBotForUser(
    req, res, Number(req.params.id)
  );

  if (!bot) return;

  await disconnectBot(bot.id);

  res.json({ ok: true });
});

app.delete("/api/bots/:id", auth, async (req, res) => {
  const bot = getBotForUser(
    req, res, Number(req.params.id)
  );

  if (!bot) return;

  await disconnectBot(bot.id);

  q("DELETE FROM bots WHERE id=?").run(bot.id);

  res.json({ ok: true });
});

/* SERVER LIST */

app.get("/api/bots/:id/guilds", auth, async (req, res) => {
  const bot = getBotForUser(
    req, res, Number(req.params.id)
  );

  if (!bot) return;

  try {
    const client = await connectBot(bot);

    const guilds = await client.guilds.fetch();

    res.json(
      guilds.map(guild => ({
        id: guild.id,
        name: guild.name
      }))
    );
  } catch {
    res.status(400).json({
      error: "Could not load servers."
    });
  }
});

/* CHANNEL LISTS */

async function getGuild(req, res) {
  const bot = getBotForUser(
    req, res, Number(req.params.id)
  );

  if (!bot) return null;

  const client = await connectBot(bot);

  const guild = await client.guilds.fetch(
    req.params.guildId
  );

  return { bot, client, guild };
}

app.get(
  "/api/bots/:id/guilds/:guildId/voice-channels",
  auth,
  async (req, res) => {
    try {
      const result = await getGuild(req, res);
      if (!result) return;

      const channels = await result.guild.channels.fetch();

      res.json(
        channels
          .filter(ch =>
            ch &&
            [
              ChannelType.GuildVoice,
              ChannelType.GuildStageVoice
            ].includes(ch.type)
          )
          .map(ch => ({
            id: ch.id,
            name: ch.name,
            type: ch.type
          }))
      );
    } catch {
      res.status(400).json({
        error: "Could not load voice channels."
      });
    }
  }
);

app.get(
  "/api/bots/:id/guilds/:guildId/text-channels",
  auth,
  async (req, res) => {
    try {
      const result = await getGuild(req, res);
      if (!result) return;

      const channels = await result.guild.channels.fetch();
      const me = await result.guild.members.fetchMe();

      const available = channels.filter(ch => {
        if (!ch || ![
          ChannelType.GuildText,
          ChannelType.GuildAnnouncement
        ].includes(ch.type)) return false;

        const permissions = ch.permissionsFor(me);

        return permissions?.has(
          PermissionFlagsBits.ViewChannel
        ) && permissions?.has(
          PermissionFlagsBits.SendMessages
        );
      });

      res.json(
        available.map(ch => ({
          id: ch.id,
          name: ch.name,
          type: ch.type
        }))
      );
    } catch {
      res.status(400).json({
        error: "Could not load text channels."
      });
    }
  }
);

/* VOICE MANAGER */

app.post("/api/bots/:id/voice/join", auth, async (req, res) => {
  const bot = getBotForUser(
    req, res, Number(req.params.id)
  );

  if (!bot) return;

  try {
    const client = await connectBot(bot);
    const guild = await client.guilds.fetch(req.body.guildId);
    const channel = await guild.channels.fetch(req.body.channelId);

    if (
      !channel ||
      ![
        ChannelType.GuildVoice,
        ChannelType.GuildStageVoice
      ].includes(channel.type)
    ) {
      throw new Error("Invalid voice channel.");
    }

    const me = await guild.members.fetchMe();
    const permissions = channel.permissionsFor(me);

    if (
      !permissions?.has(PermissionFlagsBits.Connect) ||
      !permissions?.has(PermissionFlagsBits.Speak)
    ) {
      throw new Error("Bot needs Connect and Speak permissions.");
    }

    const key = stateKey(bot.id, guild.id);
    const previous = voiceStates.get(key);

    if (
      previous &&
      previous.channelId === channel.id &&
      previous.connection.state.status === VoiceConnectionStatus.Ready
    ) {
      return res.json({
        ok: true,
        reused: true
      });
    }

    if (previous) {
      previous.connection.destroy();
      voiceStates.delete(key);
    }

    const connection = joinVoiceChannel({
      channelId: channel.id,
      guildId: guild.id,
      adapterCreator: guild.voiceAdapterCreator,
      group: String(bot.id),
      selfDeaf: false
    });

    connection.on("error", error => {
      console.error("Voice connection error:", error.message);
    });

    await entersState(
      connection,
      VoiceConnectionStatus.Ready,
      20000
    );

    voiceStates.set(key, {
      botId: bot.id,
      guildId: guild.id,
      channelId: channel.id,
      connection
    });

    res.json({
      ok: true,
      channel: channel.name,
      status: "READY"
    });
  } catch (error) {
    res.status(400).json({
      error: error.message || "Voice join failed."
    });
  }
});

app.post("/api/bots/:id/voice/leave", auth, (req, res) => {
  const bot = getBotForUser(
    req, res, Number(req.params.id)
  );

  if (!bot) return;

  const key = stateKey(
    bot.id,
    String(req.body.guildId || "")
  );

  const state = voiceStates.get(key);

  if (state) {
    state.connection.destroy();
    voiceStates.delete(key);
  }

  const player = players.get(key);

  if (player) {
    player.stop(true);
    players.delete(key);
  }

  res.json({ ok: true });
});

app.get("/api/bots/:id/voice/status", auth, (req, res) => {
  const bot = getBotForUser(
    req, res, Number(req.params.id)
  );

  if (!bot) return;

  const state = voiceStates.get(
    stateKey(bot.id, req.query.guildId)
  );

  res.json({
    connected: !!state &&
      state.connection.state.status === VoiceConnectionStatus.Ready,
    channelId: state?.channelId || null,
    status: state?.connection.state.status || "DISCONNECTED"
  });
});

/* MUSIC PLAYER */

function getPlayer(botId, guildId, connection) {
  const key = stateKey(botId, guildId);

  let player = players.get(key);

  if (!player) {
    player = createAudioPlayer();

    player.on("error", error => {
      console.error("Audio player error:", error.message);
    });

    players.set(key, player);
  }

  connection.subscribe(player);

  return player;
}

function getVoice(req, res, botId) {
  const guildId = String(req.body.guildId || "");
  const state = voiceStates.get(
    stateKey(botId, guildId)
  );

  if (!state) {
    res.status(400).json({
      error: "Join a voice channel first."
    });

    return null;
  }

  if (
    state.connection.state.status !==
    VoiceConnectionStatus.Ready
  ) {
    res.status(400).json({
      error: "Voice connection is not ready."
    });

    return null;
  }

  return {
    state,
    key: stateKey(botId, guildId)
  };
}

const upload = multer({
  dest: uploadsDir,
  limits: {
    fileSize: 20 * 1024 * 1024
  },
  fileFilter: (_req, file, cb) => {
    const valid = /\.(mp3|wav|ogg)$/i.test(
      file.originalname
    );

    cb(
      valid ? null : new Error("Only MP3, WAV and OGG allowed."),
      valid
    );
  }
});

app.post(
  "/api/bots/:id/music/upload",
  auth,
  upload.single("audio"),
  async (req, res) => {
    const bot = getBotForUser(
      req, res, Number(req.params.id)
    );

    if (!bot) {
      if (req.file) fs.unlinkSync(req.file.path);
      return;
    }

    if (!req.file) {
      return res.status(400).json({
        error: "Choose an audio file."
      });
    }

    try {
      const voice = getVoice(req, res, bot.id);

      if (!voice) {
        fs.unlinkSync(req.file.path);
        return;
      }

      const player = getPlayer(
        bot.id,
        req.body.guildId,
        voice.state.connection
      );

      const resource = createAudioResource(
        fs.createReadStream(req.file.path),
        {
          inputType: StreamType.Arbitrary,
          inlineVolume: true
        }
      );

      resource.volume.setVolume(
        Math.max(
          0,
          Math.min(1, Number(req.body.volume || 100) / 100)
        )
      );

      const cleanup = () => {
        try {
          fs.unlinkSync(req.file.path);
        } catch {}
      };

      player.once(AudioPlayerStatus.Idle, cleanup);
      player.play(resource);

      res.json({
        ok: true,
        status: "PLAYING"
      });
    } catch (error) {
      try {
        fs.unlinkSync(req.file.path);
      } catch {}

      res.status(400).json({
        error: error.message || "Audio playback failed."
      });
    }
  }
);

app.post("/api/bots/:id/music/pause", auth, (req, res) => {
  const bot = getBotForUser(
    req, res, Number(req.params.id)
  );

  if (!bot) return;

  const player = players.get(
    stateKey(bot.id, req.body.guildId)
  );

  if (!player || !player.pause()) {
    return res.status(400).json({
      error: "Nothing is playing."
    });
  }

  res.json({ ok: true });
});

app.post("/api/bots/:id/music/resume", auth, (req, res) => {
  const bot = getBotForUser(
    req, res, Number(req.params.id)
  );

  if (!bot) return;

  const player = players.get(
    stateKey(bot.id, req.body.guildId)
  );

  if (!player || !player.unpause()) {
    return res.status(400).json({
      error: "Nothing is paused."
    });
  }

  res.json({ ok: true });
});

app.post("/api/bots/:id/music/stop", auth, (req, res) => {
  const bot = getBotForUser(
    req, res, Number(req.params.id)
  );

  if (!bot) return;

  const player = players.get(
    stateKey(bot.id, req.body.guildId)
  );

  if (player) player.stop(true);

  res.json({ ok: true });
});

app.post("/api/bots/:id/music/volume", auth, (req, res) => {
  const bot = getBotForUser(
    req, res, Number(req.params.id)
  );

  if (!bot) return;

  const volume = Number(req.body.volume);

  if (!Number.isFinite(volume) || volume < 0 || volume > 100) {
    return res.status(400).json({
      error: "Volume must be 0-100."
    });
  }

  res.status(501).json({
    error: "Volume control requires the active resource to be tracked. Not applied."
  });
});

app.get("/api/bots/:id/music/status", auth, (req, res) => {
  const bot = getBotForUser(
    req, res, Number(req.params.id)
  );

  if (!bot) return;

  const player = players.get(
    stateKey(bot.id, req.query.guildId)
  );

  res.json({
    status: player?.state.status || "IDLE"
  });
});

/*
 * Optional compliant audio provider.
 *
 * Configure MUSIC_PROVIDER_URL to a provider you are
 * authorized to use. Provider must return JSON:
 *
 * Search: { "results": [{ "title": "...", "url": "https://..." }] }
 * Resolve: { "url": "https://direct-audio-stream..." }
 *
 * This dashboard does not extract YouTube streams itself.
 */

async function providerRequest(endpoint) {
  if (!process.env.MUSIC_PROVIDER_URL) {
    throw new Error("Audio provider is not configured.");
  }

  const base = process.env.MUSIC_PROVIDER_URL.replace(/\/$/, "");
  const response = await fetch(base + endpoint, {
    headers: process.env.MUSIC_PROVIDER_KEY
      ? { Authorization: `Bearer ${process.env.MUSIC_PROVIDER_KEY}` }
      : {},
    signal: AbortSignal.timeout(15000)
  });

  if (!response.ok) {
    throw new Error("Audio provider request failed.");
  }

  return response.json();
}

app.get("/api/bots/:id/music/search", auth, async (req, res) => {
  const bot = getBotForUser(
    req, res, Number(req.params.id)
  );

  if (!bot) return;

  const query = String(req.query.q || "").trim();

  if (!query || query.length > 200) {
    return res.status(400).json({
      error: "Enter a valid search query."
    });
  }

  try {
    const result = await providerRequest(
      `/search?q=${encodeURIComponent(query)}`
    );

    res.json(result);
  } catch (error) {
    res.status(503).json({
      error: error.message
    });
  }
});

app.post("/api/bots/:id/music/url", auth, async (req, res) => {
  const bot = getBotForUser(
    req, res, Number(req.params.id)
  );

  if (!bot) return;

  const url = String(req.body.url || "").trim();

  if (!/^https:\/\//i.test(url) || url.length > 2000) {
    return res.status(400).json({
      error: "Enter a valid HTTPS URL."
    });
  }

  try {
    const resolved = await providerRequest(
      `/resolve?url=${encodeURIComponent(url)}`
    );

    if (
      !resolved.url ||
      !/^https:\/\//i.test(resolved.url)
    ) {
      throw new Error("Provider did not return an audio stream.");
    }

    res.json({
      ok: true,
      resolvedUrl: resolved.url
    });
  } catch (error) {
    res.status(503).json({
      error: error.message
    });
  }
});

/* ANNOUNCEMENTS */

app.post(
  "/api/bots/:id/announcement",
  auth,
  async (req, res) => {
    const bot = getBotForUser(
      req, res, Number(req.params.id)
    );

    if (!bot) return;

    if (!req.account.announcement_enabled) {
      return res.status(403).json({
        error: "Announcement permission not assigned."
      });
    }

    const guildId = String(req.body.guildId || "");
    const channelId = String(req.body.channelId || "");
    const message = String(req.body.message || "").trim();

    if (!message || message.length > 1800) {
      return res.status(400).json({
        error: "Message must contain 1-1800 characters."
      });
    }

    try {
      const client = await connectBot(bot);
      const channel = await client.channels.fetch(channelId);

      if (
        !channel ||
        channel.guildId !== guildId ||
        ![
          ChannelType.GuildText,
          ChannelType.GuildAnnouncement
        ].includes(channel.type)
      ) {
        throw new Error("Select a valid text channel.");
      }

      const me = await channel.guild.members.fetchMe();
      const permissions = channel.permissionsFor(me);

      if (
        !permissions?.has(PermissionFlagsBits.ViewChannel) ||
        !permissions?.has(PermissionFlagsBits.SendMessages)
      ) {
        throw new Error("Bot needs View Channel and Send Messages permissions.");
      }

      const sent = await channel.send({
        content: message,
        allowedMentions: {
          parse: [],
          repliedUser: false
        }
      });

      res.json({
        ok: true,
        messageId: sent.id
      });
    } catch (error) {
      res.status(400).json({
        error: error.message || "Announcement failed."
      });
    }
  }
);

/* HEALTH */

app.get("/health", (_req, res) => {
  res.json({
    status: "ok",
    service: "HUKUM DASHBOARD",
    uptime: Math.floor(process.uptime())
  });
});

/* ERROR HANDLING */

app.use((error, _req, res, _next) => {
  console.error(error.message);

  if (error instanceof multer.MulterError) {
    return res.status(400).json({
      error: error.message
    });
  }

  res.status(400).json({
    error: error.message || "Request failed."
  });
});

app.get("*", (_req, res) => {
  res.sendFile(
    path.join(__dirname, "public", "index.html")
  );
});

const server = app.listen(PORT, () => {
  console.log(`HUKUM DASHBOARD running on ${PORT}`);
});

async function shutdown() {
  server.close();

  for (const botId of clients.keys()) {
    await disconnectBot(botId);
  }

  db.close();
  process.exit(0);
}

process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
