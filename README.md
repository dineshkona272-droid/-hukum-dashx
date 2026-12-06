# HUKUM DASHBOARD — incremental upgrade

This ZIP is an update of the supplied `HUKUM_DASHBOARD_FULL_FIXED(1).zip` project. It preserves the existing login, bcrypt password hashing, JWT session, encrypted bot-token storage, SQLite account/bot tables, and the `public/app.js` filename.

## Included in this update
- Dedicated `/api/bots/:id/guilds/:guildId/text-channels` endpoint returning permitted Discord text and announcement channels only.
- Separate voice-channel and text-channel selectors in the dashboard.
- Multi-bot selector with ALL BOTS / individual bot checkboxes.
- Multi-bot JOIN SELECTED / ALL and DISCONNECT SELECTED / ALL operations.
- Voice connection groups are isolated by bot ID so one bot's connection is not mistaken for another bot's connection in the same server.
- Announcement settings saved in SQLite; repeat count 1–10 and delay 1–60 seconds validated on the backend.
- Announcement jobs send the configured count per selected bot, disable mention parsing, expose progress/status, and support cancellation.
- SQLite and upload paths can be configured with `DB_PATH` and `UPLOADS_DIR`.
- MP3/WAV/OGG/M4A uploads are transcoded to Ogg Opus with FFmpeg before Discord voice playback.
- Public YouTube URLs are resolved with `yt-dlp` (installed by the Render build command) and transcoded through FFmpeg. Private, age-restricted, region-blocked, or unavailable videos may fail. Only stream material you own or have permission to use, and follow YouTube/Discord terms.
- Volume is validated from 10% to 200%.

## Render deployment
- Runtime: Node.js 22
- Build: `npm install && python3 -m pip install --user --upgrade yt-dlp`
- Start: `npm start`
- Set `OWNER_USERNAME`, `OWNER_PASSWORD` (12+ chars), `JWT_SECRET`, and `TOKEN_ENCRYPTION_KEY` (64 hex characters) in Render Environment.
- For durable SQLite/uploads, attach a Render persistent disk and set `DB_PATH` and `UPLOADS_DIR` to paths on that disk.
- Never commit secrets or real bot tokens.

## Important operational notes
- Only official Discord bot tokens are supported; never use user tokens/selfbots.
- Every selected bot must be in the chosen server and have the necessary channel permissions.
- A multi-bot announcement sends the configured repeat count from EACH selected bot. Use only where you have permission and where the messages are wanted. Discord rate limits still apply.
- The supplied source was syntax-checked with `node --check`. Live Discord login, voice playback, YouTube extraction, live Discord voice playback, and Render deployment cannot be verified without a live Render environment and Discord bot credentials. The server now reports a playback error if conversion/source startup fails.


### Audio volume limit
The upload player accepts a volume setting from 10% to 200%. The server validates and clamps the value; extreme amplification such as 20,000% is intentionally not supported because it can create dangerously loud, distorted audio.
