# launcher.eyeknow.app — Control product page

A single static page (no build step, no framework, no trackers, no
cookies) for the Control Android launcher. Files:

- `index.html` — the page (links `style.css` and `app.js`)
- `style.css` — the visual system lifted from the Control Launcher
  space's phone mockup (BG #101613, PANEL #141A16, SURFACE #171E1A,
  ACCENT #4ADE80, DIM #93A399, LINE #2A332D, signal amber #FBBF24,
  mono kickers, system font stacks only — no webfonts)
- `app.js` — mockup pager, press-and-hold circle menu, live clock, hold-to-talk demo
- `control-launcher.apk` — the current signed release, byte-identical
  to `~/workspace/control-launcher/control-launcher.apk`

## Release step (on EVERY launcher release)

1. Copy the new signed APK over the site copy:
   `cp ~/workspace/control-launcher/control-launcher.apk ~/workspace/launcher-site/control-launcher.apk`
2. Compute the new facts from the copied file and update the download
   card in `index.html` (hero) — version, size in MB + bytes, and the
   SHA-256 prefix:
   `sha256sum control-launcher.apk` and `stat -c %s control-launcher.apk`
   Also update the "Get Control x.y · N.NN MB" label in the download
   band and the Build history section (add the new version's line,
   move the CURRENT pill).
3. Redeploy the folder to launcher.eyeknow.app.
4. Sanity-check: fetch the page and the APK from the live URL and
   confirm the downloaded bytes' SHA-256 matches the card.

## Current card facts (v1.31, verified 2026-11-16)

- Version 1.31 (versionCode 36)
- 20,776,318 bytes (20.8 MB)
- SHA-256 `d64a456028f954767d968abf7f7dd0f97700adb93572edeec788e04be8cba385`
  (card shows the prefix `d64a456028f95476…`)

## Update manifest (v1.31)

`version.json` at the site root is what the in-app updater reads:
`{"versionCode", "versionName", "apk", "sha256", "size"}`. Every
release must regenerate it from the copied APK — the app refuses
to install anything whose checksum or signing key does not match
it. (README.md itself is excluded from the deploy.)
