# Offline package mirror (C-1, #213)

The console builds **only** from the packages in this folder. `.npmrc` sets `offline=true` and
`ignore-scripts=true`, and every package in `package-lock.json` must resolve to a file here with
the hash below.

**Run `npm run verify-mirror` before `npm ci`.** npm 10 does **not** check the lock file's hash
for `file:` packages: a tampered tarball here installs without a word (tried on 2026-11-26).
`test/mirror.test.mjs` hashes each file itself and refuses a mismatch; CI runs it first.

| Package | Version | Licence | Why | Dependencies | Install scripts | SHA-512 (npm integrity) |
|---|---|---|---|---|---|---|
| typescript | 6.0.3 | Apache-2.0 | Compiler, build time only; nothing of it ships to the browser | none | none | `sha512-y2TvuxSZPDyQakkFRPZHKFm+KKVqIisdg9/CZwm9ftvKXLP8NRWj38/ODjNbr43SsoXqNuAisEf1GdCxqWcdBw==` |

## How each package was checked (G-2 R-6)

1. Fetched once with `npm pack typescript@6.0.3` into an empty scratch folder (2026-11-26).
2. Its SHA-512 matched the registry's published `dist.integrity`, which is signed by npm
   (signature key `SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U`).
3. Its `package.json` lists no dependencies and no install-time scripts (`preinstall`,
   `install`, `postinstall`).

**Why 6.0.3 and not 7.0:** TypeScript 7 is a native Go binary shipped as one package per
platform. 6.0.3 is the last JavaScript release: one package, no dependencies, the same file on
every platform, so the mirror is a single checked file.

## Adding or updating a package

Pack it in an empty folder, check the three points above, add its row here, put the `.tgz`
here, then `npm install --offline` and commit the lock file. Never point the lock file at a
registry URL.
