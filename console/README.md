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

C-5 (#376): card sign-in and session state. The banner always ends in **CONTROL** or
**VIEW ONLY**; a sign-in screen sits top left, beside the scope, never over it.

```text
 GET /session, 4 times a second ─► this card's state from the node (the name is the card's)
   ┌ CARD SIGN-IN · Test Operator 01 · VIEW ONLY ┐   CONTROL shown only when the answer is
   │ Not signed in. Sign in with your card ...   │   < 1 s old, says CONTROL for a known reason,
   │ [ Sign in with card ]                        │   and the picture's link allows it.
   └──────────────────────────────────────────────┘   Anything else: VIEW ONLY (fail closed)
 POST /signin (one click, no body) ─► the node signs the card holder in at the core and keeps
   the session; the page gets a state and a reason code, never a token, never a cookie
 cut off from the core: VIEW ONLY, sign-in refused (no cached logins); link back: sign in again
```

C-4 (#375): declutter filters (ADR-022). Page memory only, no request added.

```text
 DECLUTTER ▸ (left)   hide by classification, altitude band, sensor source, alert tier
   never hidden (Q3): HOSTILE and UNKNOWN tracks, WARNING and P1 alerts, even if tampered with
   the filters belong to the card GET /session names; dropped at sign-out, card change,
   a lost session answer (1 s) and reload
 ┃ FILTERS ON: 37 tracks hidden · 4 alert lines hidden ┃  top of the scope, while any filter is on
 ┃ Hiding: FRIENDLY · below 10,000 ft · ADVISORY ...    ┃  [ CLEAR ALL FILTERS ]
```

C-6 (#377): the isolated co-sign. While the site is cut off, `/session` also carries the
co-sign, and a panel bottom left shows it (an edge's console has no failover panel there).
The console has one card reader; each step is one card in it and one press:

```text
 1  operator's card    [ Ask a supervisor to co-sign ]   POST /cosign/request  (signed in before the cut)
 2  supervisor's card  [ Co-sign for … with your card ]  POST /cosign/approve  (a different person,
                                                          a supervisor's card, read on this console)
 3  operator's card    [ Confirm with your card ]        POST /cosign/confirm  → A-5a grants ≤ 15 min
    steps 1-3 within 60 s, or the request lapses. The node says which one button this card gets.
 under the grant:  CONTROL (co-signed by Test Supervisor 01) · 14:59 left   [ Renew: … ]  (a new co-sign)
 0:00:             VIEW ONLY at once on the page, without waiting for the node; "ENDED" in warning colour
 every step, allowed or refused, is audited by name on the node; replies carry codes and names only
```

Card swap on the kiosk: the browser must present the card now in the reader on each new
connection (each step's POST closes its connection). Checking this on the real kiosk is part
of the manual test.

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
