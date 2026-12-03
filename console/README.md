# Operator console

Plain TypeScript and one HTML canvas, **no UI framework** (Product Owner, 2026-11-25). Served
**only over mutual TLS** from the node by `nexus-console-server` (`crates/console-server`), and
shown in a locked-down kiosk browser (ADR-001).

```text
 kiosk browser ──mTLS (operator card)──► nexus-console-server on the node ──► dist/
   no card, expired, revoked, foreign, stale CRL → handshake refused, nothing sent
   every reply: Cache-Control no-store, strict CSP, no cookies; opening "/" clears site data

 C-2: GET /tracks, 20 times a second on one connection ◄── edge display feed (20 Hz frames)
   ◆ live: filled, heading line 1 min ahead, squawk and flight level, moved smoothly between frames
   ◇ stale: hollow, dashed, dimmed, "STALE" (no update for 6 s); every track once the feed is lost
   banner: VIEW ONLY always; ISOLATED · VIEW ONLY / LINK DEGRADED / NO TRACK FEED shown first
```

The console reads with `GET /tracks`. Its only other requests are C-3's one-click alert
acknowledgment and, on a console served from a core, C-7's failover panel:

```text
 C-7: GET /failover once a second (every card holder sees the core's state)
      [ FAIL OVER NOW ] [ APPROVE FAILBACK ]  shown only to a supervisor card; one click, one POST
      the core checks the card's role again, refuses anyone else, audits every request by name
      failback is enabled only while the restored primary reports itself resynced
```

| Folder | What |
|---|---|
| `src/` | `app.ts` (the scope), `index.html`, `theme.css` |
| `dist/` | Build output: exactly `index.html`, `app.js`, `theme.css` (not committed) |
| `mirror/` | The offline package mirror, every package listed and checked (`mirror/README.md`) |
| `test/` | Node's built-in test runner; no test packages needed |

## Build (offline)

```sh
npm run verify-mirror   # every package hashed against the lock file and the list
npm ci                  # offline, no install scripts (.npmrc)
npm run build           # tsc → dist/app.js, plus the two static files
npm test                # arithmetic, no browser storage, theme contrast, mirror
```

## Run on a node

```sh
NAD_CONSOLE_LISTEN=0.0.0.0:8443 NAD_CONSOLE_CA=ca.pem NAD_CONSOLE_CRL=ca.crl.pem \
NAD_CONSOLE_CERT=node.pem NAD_CONSOLE_KEY=node.key.pem NAD_CONSOLE_DIR=console/dist \
nexus-console-server
```

Missing or unusable settings: it does not start. A normal build refuses test-CA certificates.

## Theme rules (checked by `test/theme.test.mjs`)

- Background very dark, not pure black; nothing pure white; nothing brighter than the text
- Text and alert colours at least **7:1** against the background (WCAG AAA); scope lines 3:1

## Kiosk browser

Run Chromium in kiosk and incognito mode pointed at the node, so nothing outlives the session
even before the server clears site data. The full kiosk lock-down (no other URLs, no developer
tools, no downloads) is device configuration and comes with deployment.
