# Live Task Board

Simple shared page with 6 live task message boxes:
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
Tasks are saved in `data/tasks.json` and broadcast live to everyone viewing the page via Server-Sent Events (`/api/events`).

## Share Live With Friends

1. **Same Wi-Fi / LAN**: Share the `LAN / Friends link` printed in the terminal when `node server.js` starts.
2. **Online (Free Hosting)**: Push this folder to GitHub and deploy as a Node Web Service on Render, Railway, or Fly.io (`npm start` / `node server.js`).
3. **Quick Tunnel from Your PC**: Run `node server.js` and expose port `3000` using VS Code Ports, `cloudflared tunnel --url http://localhost:3000`, or `ngrok http 3000`.
