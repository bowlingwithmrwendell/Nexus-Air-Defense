# RL-1 evidence: two release builds, identical bit for bit (2026-12-19)

Local proof before the `release-build` workflow runs on GitHub's runners. Same commit as the branch, same steps as `.github/workflows/release-build.yml`: `cargo vendor --locked --versioned-dirs`, a fixed-byte `vendor.tar`, then two `cargo build --release --locked --offline -p nexus-edge -p nexus-core` in **two different directories** (`/tmp/repro/a`, `/tmp/repro/b`) with separate target directories and `--remap-path-prefix`. Toolchain: rustc 1.97.0.

| Build | Directory | Time |
|---|---|---|
| A | `/tmp/repro/a` | 156 s |
| B | `/tmp/repro/b` | 165 s |

`nad-release compare out-a out-b`:

```text
SAME: 4 artefacts identical bit for bit
  844d5b69df4f66dff66ffdb7feffa4ddfedbbd42e3713f301e715a6491fcd837         55717  Cargo.lock
  3ee3f72a6b43a90b9f8089a8cdfd8982ffa6c4a8eb048c72810745c867b7100e       6833320  nexus-core
  fe116ed72317aee5ff0a7f7a781ef4727f79add916ead25101cc99f72f5362e9       5376296  nexus-edge
  a543aa5d0698cde2a0df2ddebfb823aeb3f7f1f156f1bf98695c3a305ef57f4d     201246720  vendor.tar
```

Then, with a throwaway SoftHSM2 token (synthetic keys only): manifest built from build A, signed by two officers' key-store keys, sealed, and verified **against build B's files**:

```text
ACCEPTED release 1.4.0 (floor 1.3.2, rollback to 1.3.2), commit 61b7a12c8391e9e662a66a46832f363e18f2ffe5, 4 artefacts, every file matches
```

One officer only: `REFUSED RELEASE_BELOW_THRESHOLD:1_OF_2`. A one-byte change: `NO RELEASE: nexus-edge differs between the builds (A sha256 a1cb…, B sha256 7df6…)`.

The two GitHub runners in `release-build.yml` are the independent check this story asks for; this local run shows the steps give identical output before Actions minutes are spent.
