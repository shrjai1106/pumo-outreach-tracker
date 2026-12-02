# PUMO Outreach Tracker

Dashboard and 3D map of PUMO Technovation's outreach. `index.html` is rebuilt after each weekday outreach run.

Served with GitHub Pages (Settings > Pages > Deploy from a branch > main / root).
On iPhone: open the Pages link in Safari, tap Share, then Add to Home Screen.

## Passcode lock
`index.html` is encrypted (AES-256-GCM, key from the passcode via PBKDF2). The browser decrypts it after the passcode is entered; nothing readable is stored in this repo.
To publish a new build: `PUMO_TRACKER_PASSCODE=<code> python3 lock.py "PUMO Outreach Tracker.html" index.html`
