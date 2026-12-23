# Live Task Board

Simple shared page with 6 password-protected live task boxes:
- `TASK TO VANDHAN`
- `TASK TO DEVI`
- `TASK TO LUX`
- `TASK TO JASH`
- `TASK TO DINESH`
- `TASK TO SUDHIN`

## Run Locally

Double-click `start.bat` (or run `node server.js` in a terminal):

```powershell
node server.js
```

Then open `http://localhost:3000` in your browser.

## Keep Tasks Saved Permanently on Render (Important!)

Render's **Free** tier wipes local files (`data/tasks.json`) on every `git push` redeploy or sleep/restart. To keep tasks saved forever across all updates and restarts, set **either** option in Render -> **Environment** -> **Environment Variables**:

### Option A: Secret GitHub Gist (Uses your existing GitHub account)
1. Go to `https://gist.github.com/`, create a **Secret gist** with filename `tasks.json` and content `{}`. Copy the Gist ID from the URL (`https://gist.github.com/<user>/<GIST_ID>`).
2. Create a GitHub token with `gist` permission (`https://github.com/settings/tokens`).
3. On Render, add these Environment Variables:
   - `GITHUB_GIST_ID` = `<your gist id>`
   - `GITHUB_TOKEN` = `<your github token>`

### Option B: Upstash Redis (Free & fastest)
1. Create a free Redis database at `https://upstash.com/`.
2. On Render, add these Environment Variables from your Upstash REST details:
   - `UPSTASH_REDIS_REST_URL` = `<your upstash rest url>`
   - `UPSTASH_REDIS_REST_TOKEN` = `<your upstash rest token>`

*(Optional)* Set `ADMIN_PIN` on Render if you ever want to change the admin PIN from the default `0728`.
