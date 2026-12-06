
"use strict";

/* =====================================
   HUKUM DASHBOARD - BIG DADDY SYSTEM
   FRONTEND APPLICATION
===================================== */

const $ = id => document.getElementById(id);

let currentUser = null;
let selectedBot = null;
let botList = [];
let resolvedAudioUrl = null;

async function api(url, options = {}) {
  const response = await fetch(url, {
    credentials: "same-origin",
    ...options,
    headers: {
      ...(options.body instanceof FormData
        ? {}
        : { "Content-Type": "application/json" }),
      ...options.headers
    }
  });

  let data;

  try {
    data = await response.json();
  } catch {
    data = {};
  }

  if (!response.ok) {
    throw new Error(data.error || `Request failed (${response.status})`);
  }

  return data;
}

function post(url, data = {}) {
  return api(url, {
    method: "POST",
    body: JSON.stringify(data)
  });
}

function showMessage(id, message, success = false) {
  const el = $(id);
  if (!el) return;

  el.textContent = message;
  el.className = success ? "msg success" : "msg error";
}

function clearMessage(id) {
  if ($(id)) $(id).textContent = "";
}

function escapeHTML(value) {
  return String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#039;"
  })[char]);
}

/* =====================================
   AUTHENTICATION
===================================== */

async function login() {
  const username = $("username").value.trim();
  const password = $("password").value;

  if (!username || !password) {
    return showMessage("loginMsg", "Enter username and password.");
  }

  try {
    await post("/api/login", { username, password });

    $("password").value = "";

    await initializeDashboard();

  } catch (error) {
    showMessage("loginMsg", error.message);
  }
}

async function logout() {
  try {
    await post("/api/logout");
  } finally {
    currentUser = null;
    selectedBot = null;

    $("app").hidden = true;
    $("login").hidden = false;
    $("botDetail").hidden = true;
  }
}

async function initializeDashboard() {
  try {
    currentUser = await api("/api/me");

    $("login").hidden = true;
    $("app").hidden = false;

    await loadBots();

    if (currentUser.role === "admin") {
      await loadAccounts();
      document.querySelector('[data-tab="accounts"]').hidden = false;
    } else {
      document.querySelector('[data-tab="accounts"]').hidden = true;
    }

  } catch {
    $("login").hidden = false;
    $("app").hidden = true;
  }
}

/* =====================================
   NAVIGATION
===================================== */

function showTab(name) {
  document.querySelectorAll(".view").forEach(view => {
    view.hidden = view.id !== name;
  });

  document.querySelectorAll(".tab").forEach(button => {
    button.classList.toggle(
      "active",
      button.dataset.tab === name
    );
  });

  $("botDetail").hidden = true;
}

function openModal(id) {
  $(id).style.display = "flex";
}

function closeModal(id) {
  $(id).style.display = "none";
}

function openBotDetail(bot) {
  selectedBot = bot;

  $("botTitle").textContent = bot.name;
  $("selectedBotStatus").textContent =
    bot.online ? "Connected" : "Disconnected";

  $("botDetail").hidden = false;

  document.querySelectorAll(".view").forEach(v => {
    v.hidden = true;
  });

  loadGuilds();
}

function closeDetail() {
  $("botDetail").hidden = true;
  $("bots").hidden = false;
  selectedBot = null;
}

/* =====================================
   BOT MANAGER
===================================== */

async function loadBots() {
  try {
    botList = await api("/api/bots");

    const container = $("botList");
    container.innerHTML = "";

    if (!botList.length) {
      container.innerHTML =
        '<p class="muted">No bots registered.</p>';
      return;
    }

    botList.forEach(bot => {
      const card = document.createElement("div");
      card.className = "panel bot-card";

      const title = document.createElement("h3");
      title.textContent = bot.name;

      const status = document.createElement("p");
      status.className = "muted";
      status.textContent = bot.online ? "ONLINE" : "OFFLINE";

      const open = document.createElement("button");
      open.textContent = "OPEN CONTROL";
      open.onclick = () => openBotDetail(bot);

      const remove = document.createElement("button");
      remove.textContent = "DELETE BOT";
      remove.className = "danger";
      remove.onclick = () => deleteBot(bot.id);

      card.append(title, status, open, remove);

      if (currentUser.role === "admin" && bot.username) {
        const owner = document.createElement("p");
        owner.className = "muted";
        owner.textContent = "Owner: " + bot.username;
        card.append(owner);
      }

      container.append(card);
    });

  } catch (error) {
    console.error("Bot loading:", error);
  }
}

async function addBot() {
  const name = $("botName").value.trim();
  const token = $("botToken").value.trim();

  if (!name || !token) {
    return showMessage("botMsg", "Enter bot name and token.");
  }

  try {
    await post("/api/bots", { name, token });

    $("botName").value = "";
    $("botToken").value = "";

    closeModal("botModal");

    await loadBots();

    showMessage("botMsg", "Bot saved successfully.", true);

  } catch (error) {
    showMessage("botMsg", error.message);
  }
}

async function deleteBot(id) {
  if (!confirm("Delete this registered bot?")) return;

  try {
    await api(`/api/bots/${id}`, {
      method: "DELETE"
    });

    if (selectedBot?.id === id) {
      closeDetail();
    }

    await loadBots();

  } catch (error) {
    alert(error.message);
  }
}

async function connectSelectedBot() {
  if (!selectedBot) return;

  try {
    const result = await post(
      `/api/bots/${selectedBot.id}/connect`
    );

    $("selectedBotStatus").textContent =
      "Connected: " + result.tag;

    await loadBots();

  } catch (error) {
    showMessage("selectedBotStatus", error.message);
  }
}

async function disconnectSelectedBot() {
  if (!selectedBot) return;

  try {
    await post(
      `/api/bots/${selectedBot.id}/disconnect`
    );

    $("selectedBotStatus").textContent = "Disconnected";

    $("voiceStatus").textContent = "Disconnected";

    await loadBots();

  } catch (error) {
    alert(error.message);
  }
}

/* =====================================
   SERVER MANAGER
===================================== */

async function loadGuilds() {
  if (!selectedBot) return;

  try {
    const guilds = await api(
      `/api/bots/${selectedBot.id}/guilds`
    );

    populateSelect(
      "guildSelect",
      guilds,
      "Select Server"
    );

    populateSelect(
      "announcementGuild",
      guilds,
      "Select Server"
    );

    clearSelect("channelSelect", "Select Voice Channel");
    clearSelect("announcementChannel", "Select Text Channel");

  } catch (error) {
    showMessage("voiceStatus", error.message);
  }
}

function populateSelect(id, items, placeholder) {
  const select = $(id);

  select.innerHTML = "";

  const option = document.createElement("option");
  option.value = "";
  option.textContent = placeholder;

  select.append(option);

  items.forEach(item => {
    const opt = document.createElement("option");
    opt.value = item.id;
    opt.textContent = item.name;

    select.append(opt);
  });
}

function clearSelect(id, placeholder) {
  const select = $(id);
  select.innerHTML = "";

  const option = document.createElement("option");
  option.value = "";
  option.textContent = placeholder;

  select.append(option);
}

/* =====================================
   VOICE CHANNELS
===================================== */

async function loadChannels() {
  if (!selectedBot) return;

  const guildId = $("guildSelect").value;

  clearSelect("channelSelect", "Select Voice Channel");

  if (!guildId) return;

  try {
    const channels = await api(
      `/api/bots/${selectedBot.id}/guilds/${guildId}/voice-channels`
    );

    populateSelect(
      "channelSelect",
      channels,
      "Select Voice Channel"
    );

  } catch (error) {
    showMessage("voiceStatus", error.message);
  }
}

async function voiceAction(action) {
  if (!selectedBot) {
    return showMessage("voiceStatus", "Select a bot first.");
  }

  const guildId = $("guildSelect").value;
  const channelId = $("channelSelect").value;

  if (!guildId) {
    return showMessage("voiceStatus", "Select a server.");
  }

  if (action === "join" && !channelId) {
    return showMessage("voiceStatus", "Select a voice channel.");
  }

  try {
    const result = await post(
      `/api/bots/${selectedBot.id}/voice/${action}`,
      {
        guildId,
        channelId
      }
    );

    showMessage(
      "voiceStatus",
      action === "join"
        ? "Connected to " + result.channel
        : "Disconnected from voice channel.",
      true
    );

  } catch (error) {
    showMessage("voiceStatus", error.message);
  }
}

/* =====================================
   ANNOUNCEMENT TEXT CHANNELS
===================================== */

async function loadAnnouncementChannels() {
  if (!selectedBot) return;

  const guildId = $("announcementGuild").value;

  clearSelect(
    "announcementChannel",
    "Select Text Channel"
  );

  if (!guildId) return;

  try {
    const channels = await api(
      `/api/bots/${selectedBot.id}/guilds/${guildId}/text-channels`
    );

    populateSelect(
      "announcementChannel",
      channels,
      "Select Text Channel"
    );

  } catch (error) {
    showMessage("announcementMsg", error.message);
  }
}

async function sendAnnouncement() {
  if (!selectedBot) {
    return showMessage("announcementMsg", "Select a bot.");
  }

  const guildId = $("announcementGuild").value;
  const channelId = $("announcementChannel").value;
  const message = $("announcement").value.trim();

  if (!guildId || !channelId || !message) {
    return showMessage(
      "announcementMsg",
      "Select server, text channel and message."
    );
  }

  try {
    const result = await post(
      `/api/bots/${selectedBot.id}/announcement`,
      {
        guildId,
        channelId,
        message
      }
    );

    showMessage(
      "announcementMsg",
      "Announcement sent successfully. ID: " + result.messageId,
      true
    );

  } catch (error) {
    showMessage("announcementMsg", error.message);
  }
}

/* =====================================
   MUSIC SEARCH
===================================== */

async function searchMusic() {
  if (!selectedBot) {
    return showMessage("musicMsg", "Select a bot first.");
  }

  const query = $("musicSearch").value.trim();

  if (!query) {
    return showMessage("musicMsg", "Enter a song name.");
  }

  try {
    const result = await api(
      `/api/bots/${selectedBot.id}/music/search?q=${encodeURIComponent(query)}`
    );

    const container = $("searchResults");
    container.innerHTML = "";

    if (!result.results?.length) {
      container.textContent = "No results found.";
      return;
    }

    result.results.forEach(song => {
      const card = document.createElement("div");
      card.className = "panel";

      const title = document.createElement("p");
      title.textContent = song.title || "Unknown song";

      const play = document.createElement("button");
      play.textContent = "SELECT AUDIO";
      play.onclick = () => {
        $("youtubeUrl").value = song.url || "";
        showMessage(
          "musicMsg",
          "Selected. Resolve using the configured provider.",
          true
        );
      };

      card.append(title, play);
      container.append(card);
    });

  } catch (error) {
    showMessage("musicMsg", error.message);
  }
}

/* =====================================
   YOUTUBE / AUDIO URL
===================================== */

async function resolveMusicUrl() {
  if (!selectedBot) {
    return showMessage("musicMsg", "Select a bot first.");
  }

  const url = $("youtubeUrl").value.trim();

  if (!url) {
    return showMessage("musicMsg", "Enter an audio URL.");
  }

  try {
    const result = await post(
      `/api/bots/${selectedBot.id}/music/url`,
      { url }
    );

    resolvedAudioUrl = result.resolvedUrl;

    showMessage(
      "musicMsg",
      "Audio resolved. Playback endpoint must be configured before playing.",
      true
    );

  } catch (error) {
    resolvedAudioUrl = null;
    showMessage("musicMsg", error.message);
  }
}

/* =====================================
   AUDIO UPLOAD
===================================== */

async function uploadMusic() {
  if (!selectedBot) {
    return showMessage("musicMsg", "Select a bot first.");
  }

  const file = $("audioFile").files[0];

  const guildId = $("guildSelect").value;

  if (!guildId) {
    return showMessage("musicMsg", "Select a server.");
  }

  if (!file) {
    return showMessage("musicMsg", "Choose an audio file.");
  }

  if (file.size > 20 * 1024 * 1024) {
    return showMessage("musicMsg", "Maximum file size is 20 MB.");
  }

  const extension = file.name.split(".").pop().toLowerCase();

  if (!["mp3", "wav", "ogg"].includes(extension)) {
    return showMessage("musicMsg", "Unsupported audio format.");
  }

  const form = new FormData();

  form.append("audio", file);
  form.append("guildId", guildId);
  form.append("volume", $("volume").value);

  try {
    const result = await api(
      `/api/bots/${selectedBot.id}/music/upload`,
      {
        method: "POST",
        body: form
      }
    );

    showMessage("musicMsg", result.status, true);

    $("nowPlaying").textContent = file.name;
    $("playbackStatus").textContent = result.status;

  } catch (error) {
    showMessage("musicMsg", error.message);
    $("playbackStatus").textContent = "ERROR";
  }
}

/* =====================================
   MUSIC CONTROLS
===================================== */

async function musicAction(action) {
  if (!selectedBot) {
    return showMessage("musicMsg", "Select a bot first.");
  }

  const guildId = $("guildSelect").value;

  if (!guildId) {
    return showMessage("musicMsg", "Select a server.");
  }

  try {
    await post(
      `/api/bots/${selectedBot.id}/music/${action}`,
      { guildId }
    );

    showMessage(
      "musicMsg",
      action.toUpperCase() + " successful.",
      true
    );

    if (action === "stop") {
      $("nowPlaying").textContent = "Nothing playing";
      $("playbackStatus").textContent = "IDLE";
    }

  } catch (error) {
    showMessage("musicMsg", error.message);
  }
}

async function refreshMusicStatus() {
  if (!selectedBot || !$("guildSelect").value) return;

  try {
    const result = await api(
      `/api/bots/${selectedBot.id}/music/status?guildId=${encodeURIComponent($("guildSelect").value)}`
    );

    $("playbackStatus").textContent = result.status;

  } catch {}
}

/* =====================================
   ACCOUNT MANAGER
===================================== */

async function loadAccounts() {
  if (currentUser?.role !== "admin") return;

  try {
    const accounts = await api("/api/accounts");

    const container = $("accountList");
    container.innerHTML = "";

    accounts.forEach(account => {
      const card = document.createElement("div");
      card.className = "panel";

      const heading = document.createElement("h3");
      heading.textContent = account.username;

      const info = document.createElement("p");
      info.textContent =
        `Role: ${account.role} | Bots: ${account.bot_count}/${account.bot_limit}`;

      const status = document.createElement("p");
      status.textContent = account.held ? "HELD" : "ACTIVE";

      card.append(heading, info, status);

      if (account.id !== currentUser.id) {
        const hold = document.createElement("button");

        hold.textContent = account.held ? "UNHOLD" : "HOLD";

        hold.onclick = async () => {
          await accountAction(
            account.id,
            account.held ? "unhold" : "hold"
          );
        };

        const announcement = document.createElement("button");

        announcement.textContent =
          account.announcement_enabled
            ? "DISABLE ANNOUNCEMENTS"
            : "ENABLE ANNOUNCEMENTS";

        announcement.onclick = async () => {
          await accountAction(
            account.id,
            "announcement",
            {
              enabled: !account.announcement_enabled
            }
          );
        };

        const remove = document.createElement("button");
        remove.textContent = "DELETE ACCOUNT";
        remove.className = "danger";

        remove.onclick = async () => {
          if (confirm("Delete this account and its registered bots?")) {
            await accountAction(account.id, "delete");
          }
        };

        card.append(hold, announcement, remove);
      }

      container.append(card);
    });

  } catch (error) {
    console.error("Account loading:", error);
  }
}

async function accountAction(id, action, extra = {}) {
  try {
    await api(`/api/accounts/${id}`, {
      method: "PATCH",
      body: JSON.stringify({
        action,
        ...extra
      })
    });

    await loadAccounts();

  } catch (error) {
    alert(error.message);
  }
}

async function createAccount() {
  if (currentUser?.role !== "admin") return;

  const username = $("newUsername").value.trim();
  const password = $("newPassword").value;
  const role = $("newRole").value;
  const botLimit = Number($("newLimit").value);
  const announcementEnabled = $("newAnn").checked;

  if (
    !username ||
    password.length < 10 ||
    !Number.isInteger(botLimit) ||
    botLimit < 0 ||
    botLimit > 100
  ) {
    return showMessage(
      "accountMsg",
      "Check username, password and bot limit."
    );
  }

  try {
    await post("/api/accounts", {
      username,
      password,
      role,
      botLimit,
      announcementEnabled
    });

    $("newUsername").value = "";
    $("newPassword").value = "";

    closeModal("accountModal");

    await loadAccounts();

  } catch (error) {
    showMessage("accountMsg", error.message);
  }
}

/* =====================================
   STARTUP
===================================== */

document.addEventListener("DOMContentLoaded", async () => {
  try {
    await initializeDashboard();
  } catch {
    $("login").hidden = false;
    $("app").hidden = true;
  }
});

setInterval(refreshMusicStatus, 5000);
