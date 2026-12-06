# HUKUM Dashboard

## Render deployment
- Runtime: Node
- Node version: 22.x (pinned by `.node-version`, `package.json`, and `render.yaml`)
- Build command: `npm install`
- Start command: `npm start`

## Required Render Environment Variables
Set these in Render → Web Service → Environment:
- `OWNER_USERNAME`: the admin login name (example: `HUKUM`)
- `OWNER_PASSWORD`: a unique password of at least 12 characters
- `JWT_SECRET`: a long random secret (at least 32 random bytes recommended)
- `TOKEN_ENCRYPTION_KEY`: exactly 64 hexadecimal characters (32 random bytes)
- `NODE_ENV`: `production`

The owner account's password is synchronized from `OWNER_PASSWORD` at each server start. If the username already exists in the database, its password hash is updated to match the current environment variable.

Generate secrets on a computer with OpenSSL:
- `openssl rand -hex 32` → use one output for `JWT_SECRET`
- Run it again → use the second output for `TOKEN_ENCRYPTION_KEY`

Never commit `.env`, real bot tokens, or production secrets to GitHub.

## Important persistence note
This starter uses SQLite in `hukum.db` and uploads in `uploads/`. On Render, attach a persistent disk and mount it at `/opt/render/project/src/data`, then set `DB_PATH=/opt/render/project/src/data/hukum.db` and `UPLOADS_DIR=/opt/render/project/src/data/uploads` only after the server code is configured to use those variables. Without persistent storage, deploys/restarts may lose local data.

## Features and limitations
This is an official Discord bot dashboard starter. Add only bot accounts you own or are authorized to manage. Voice playback supports uploaded audio files; it does not extract YouTube streams. Voice features require a compatible Discord voice environment and bot permissions.
