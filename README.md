# Real-Time Cyber Threat Detection System

A beginner-friendly defensive monitoring project. A Windows agent collects selected local endpoint events and sends them to a publicly hosted Flask dashboard.

## Architecture
- `agent.py`: runs on your own Windows computer; reports network connection changes and Windows failed-logon Event ID 4625 when permissions/audit settings allow.
- `app.py`: cloud backend, token-protected event ingestion, password-protected dashboard, SQLite event storage.
- `templates/` and `static/`: web frontend.

## 1. Deploy the public dashboard on Render
1. Create a GitHub repository and upload all files in this project.
2. Sign in to Render and choose **New + → Blueprint**; connect your repository.
3. Render reads `render.yaml`. During setup, set:
   - `ADMIN_PASSWORD`: a strong unique dashboard password.
   - `AGENT_TOKEN`: a long random secret (at least 32 characters). Keep it private.
4. Deploy. Copy the public URL, for example `https://your-service.onrender.com`.
5. Open that URL and sign in using `ADMIN_PASSWORD`.

The Render configuration creates a persistent disk for the SQLite database. A free hosting plan may not support persistent disks; use a plan that supports the disk setting or configure a supported persistent database/disk. Free web services may sleep when idle.

## 2. Prepare the Windows monitoring agent
Install Python 3.10 or newer on your Windows PC. Open Command Prompt in this project folder and run:
```cmd
python -m pip install -r requirements.txt
```
Set the URL and the SAME `AGENT_TOKEN` value configured on Render:
```cmd
set THREAT_SERVER_URL=https://YOUR-SERVICE.onrender.com
set AGENT_TOKEN=PASTE_THE_SAME_LONG_SECRET_HERE
python agent.py
```
Keep this terminal open. The agent sends events to the public dashboard every few seconds when new activity is observed.

## 3. Verify
- Open the public dashboard from a phone or another computer.
- Keep `agent.py` running on your Windows PC.
- Create ordinary network activity (for example, open a website) and check Recent events.
- Windows failed-logon collection may require administrator privileges and Windows Security audit policy. If unavailable, the agent prints a notice; network monitoring still works.

## Security notes
- Change all default secrets before deployment. Never publish `.env` or your agent token to GitHub.
- Keep the dashboard password private. The dashboard uses a single shared admin login, not multi-user accounts.
- The agent token protects event submission; HTTPS is provided by Render.
- This is an educational prototype, not a replacement for a commercial EDR/SIEM. Alerts are heuristics and require human verification.
- Network connection visibility may be limited by Windows permissions and system load. It does not decrypt traffic or inspect packet contents.
- Only monitor devices and networks you own or are explicitly authorized to administer.

## Troubleshooting
- `python is not recognized`: install Python and select "Add Python to PATH".
- `401 Unauthorized agent`: the local `AGENT_TOKEN` must exactly match Render's `AGENT_TOKEN`.
- No events: ensure agent terminal is running, check URL/token, and generate normal network activity.
- Render deploy failure: check build logs and ensure all project files, including `render.yaml`, are committed.
