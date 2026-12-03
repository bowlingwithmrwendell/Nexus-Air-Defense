# ADR-020 — Declutter filters: what they can hide, where they live, and the banner

**Story:** C-4 (#375; tasks #430, #431) · **Status:** Q3 accepted (Product Owner, 2026-12-02); the rest proposed with the PR. · **Date:** 2026-12-03
**Blueprint:** FR-4.2 · **Tests:** `console/test/declutter.test.mjs`; `test_c2_console_services.py` (the edge sends what the filters work on)
(A parallel PR may take the same number; whichever merges second renumbers.)

## Context

FR-4.2 asks for declutter filters "to prevent operator cognitive overload". A filter that hides the wrong thing is worse than clutter, so the Product Owner decided (Q3, 2026-12-02) what can never be hidden: Warning/Critical alerts, and HOSTILE or UNKNOWN tracks. The console's existing rules apply: nothing in the browser that could outlive the session (C-1, C-5), and a short, pinned list of requests (C-2, C-3, C-5, C-7).

## Decision

```text
  GET /tracks (unchanged request) ── each track now also carries
        "class": FRIENDLY | NEUTRAL | UNKNOWN | HOSTILE   (the track message's own classification)
        "sources": ["0/1", "0/2"]                         (every sensor that updated it, sac/sic)

  page memory only ── filters { classes, bands, sources, tiers }  ── owned by the card GET /session names
        │
        ├─ cleanFilters: only FRIENDLY/NEUTRAL, the four bands, "n/n" sensors, ADVISORY/CAUTION survive
        ├─ protected first: HOSTILE / UNKNOWN / anything else  → always drawn
        │                   WARNING / any P1 / anything else    → always listed (and sounded)
        └─ banner over the scope while any filter is on:
             FILTERS ON: 37 tracks hidden · 4 alert lines hidden
             Hiding: FRIENDLY · below 10,000 ft · ADVISORY. Always shown: HOSTILE and UNKNOWN tracks, …
             [ CLEAR ALL FILTERS ]
```

| | Rule | Why |
|---|---|---|
| Filters | Classification (FRIENDLY, NEUTRAL); altitude band (below 10,000 ft · 10,000 ft to FL180 · FL180 and above · no altitude); sensor source (each sensor the feeds or tracks name); alert tier (ADVISORY, CAUTION). A track is hidden if any filter matches it; a track seen by several sensors only when all of them are hidden | The four the story names; bands at the common 10,000 ft and FL180 (transition) lines |
| Never hidden (Q3) | HOSTILE and UNKNOWN tracks; Warning alerts and any P1 line, whatever its tier. Written as an allow-list ("only FRIENDLY or NEUTRAL may be hidden"), so anything unknown or new stays visible | Unknown is never presented as safe |
| Tampering | The protection is decided before the filter is read, with literal comparisons (not a lookup a script could change). The filter is cleaned on every frame: only allowed values survive; non-lists, non-text, inherited or throwing properties count as no filter. The lists the rules use are frozen | Tested with 15 tampered states, a replaced `Array.prototype.includes` and frozen-list writes |
| Where filters live | **Page memory only**, not on the node. Nothing is written in the browser (`test/storage.test.mjs` still checks the whole file) and no request is added | Simplest way to meet "never cached past sign-out". The node-side alternative (as C-5's session) would add two requests, server code and an audit question, for a display choice that changes nothing on the node |
| Per operator | The filters belong to the card the node names in `GET /session`. They are dropped (everything shown) when the card changes; when a signed-in session ends for any reason (sign-out, expiry, islanding, audit log down); when the node's answer is missing or over 1 s old; and on reload | Never cached past sign-out, and never shown to the next card holder. Dropping is always the safe direction: more is shown, never less |
| Who may filter | Any card holder the node names, signed in or not: declutter changes what the page draws, not anything on the node, so it is not a control | A VIEW ONLY operator watching an islanded site still needs a usable picture |
| Banner | A box at the top of the scope, between the sign-in screen and the alert panel (it never covers an alert), in inverted caution colours with a double border. It counts what is hidden, names every filter, says what is always shown, and has a one-click CLEAR ALL FILTERS. It shows while any filter is on, even when nothing matches yet | "Impossible to miss" and "say what is hidden" |
| Sound | A hidden Advisory or Caution line does not sound; a Warning or P1 always does (it is never hidden) | Silence is part of decluttering; the banner counts the hidden lines (PO question 2 in the PR) |

## What the operator sees today

The tracker has no classifier yet, so the edge sends every track as **UNKNOWN** — the same value the track message has always carried (`Track::classification()` now serves both). UNKNOWN tracks can never be hidden, so **on today's system no track filter hides anything**; only the Advisory and Caution alert filters have an effect. The filters start hiding tracks as soon as classification exists (IFF / identification is not in this story).

## Consequences

- One more field pair per track in `GET /tracks`; no new request, no new store, no node-side state.
- A one-second gap in the session answer drops the filters; the operator sets them again. Accepted: dropping is safe.
- The panel and banner are display only; the request pins in `alerts.test.mjs` and `test_c2_console_services.py` are unchanged.
