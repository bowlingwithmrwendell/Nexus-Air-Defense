# ADR-013 — Operating modes: operational and training, never mixed

**Story:** OP-1 (#294) · **Status:** Proposed with the PR; the "never connect" rule is the Product Owner's (2026-11-29). · **Date:** 2026-11-29
**Blueprint:** Section 1, Operating Modes (Sprint 7 refinement, #281), FR-1.1 · **Tests:** `test_op1_modes_services.py`, `crates/node-mode` unit tests, `console/test/modes.test.mjs`

## Context

The blueprint's new Operating Modes paragraph says every node runs in exactly one mode, set by signed configuration and audited. Operational mode processes live feeds and refuses anything marked simulated. Training mode processes simulated feeds, and its tracks and consoles say TRAINING. The two never mix.

The open question was how a training track stays out of the operational picture. There were two options: a TRAINING field in the track message (a new `telemetry.track.v3`), or a rule that training nodes never connect to an operational core. The Product Owner chose **never connect** on 2026-11-29.

## Decision

```text
  signed mode file ──► verify with the mode key ──► OPERATIONAL / TRAINING ──► audit NODE_MODE (who set it)
        │ missing · unsigned · tampered · other node · unknown mode
        └──────────────► "refused to start" (fail closed), on the edge and on the core

  OPERATIONAL edge:  SIM-flagged report ─► refused, counted per sensor, one Caution per sensor a minute
  TRAINING edge:     tracks as usual; console header and every track label say TRAINING

  track-link keys:   OPERATIONAL  nad-link-<edge>-<key>-hmac/-aes
                     TRAINING     nad-train-link-<edge>-<key>-hmac/-aes
  a core loads only its own mode's labels ─► the other mode's edge cannot be trusted or opened
```

| | Rule | Why |
|---|---|---|
| Configuration | JSON file `{"config": "<signed text>", "signature": "<hex>"}`. The signed text holds `node_id`, `mode`, `set_by` and `issued_utc`. ECDSA P-256 over the exact text, checked with the mode key (`NAD_MODE_CONFIG`, `NAD_MODE_KEY`) | Signed, so a node's mode cannot be changed by editing a file. The signer's name is in the record |
| Fail closed | Anything other than a valid, signed configuration for this node in a known mode stops the node before it does anything, with the reason (`MODE_CONFIG_MISSING`, `…_BAD_SIGNATURE`, `…_OTHER_NODE`, `MODE_UNKNOWN`) | A node in an unknown mode is worse than no node |
| Audit | Every start records `NODE_MODE · <set_by> · ALLOW` with the mode. A change of mode shows as the next start's record | "Change audited" (OP-1); the record says who signed it |
| Operational | A report with the SIM flag never reaches a track. It is counted per sensor, logged, and raises one Caution per sensor per minute through the C-3 alert path | Counted, never silent, and never a flood |
| Training | Simulated reports are tracked. The display frame carries `"mode": "TRAINING"`; the console shows a dashed TRAINING notice and prefixes every track label with "TRAINING ·" | No one mistakes a training picture for the live one |
| Never connect (PO) | Each mode has its own key labels. An edge makes or loads keys only in its mode's namespace; a core only ever loads its mode's labels. A node of the other mode can't be trusted, and its messages are refused at the core as an unknown edge, and audited (DENY) | No new message version, and no field to forget to check. The separation lives in the keys, which the ceremony (ADR-008) already controls |
| Harness | Every harness run makes a throwaway mode key and signs one file per node. **The default is TRAINING**, because every harness feed is simulated. Tests that need a live feed clear the SIM flag on the same synthetic traffic | Data boundary unchanged (G-2 R-3, G-4) |

## Consequences

- ADR-008's key ceremony now names the mode. An operational site's keys are `nad-link-…`; a training site's are `nad-train-link-…`.
- The production edge and core are still scaffolds. WIRE-1 must load the mode the same way before anything else (the crate `nexus-node-mode` is ready for it).
- A mode change needs a newly signed file and a restart; there is no live switch, by design.
- The core keeps its audit entries in memory until it has its own security log (Feature 3), as before.
