# PVisu

A mobile-first, bilingual (Hungarian / English) week-by-week pregnancy guide: an illustration of the baby inside the mother's body for every week, stages, symptoms, food, do's and don'ts, the Hungarian prenatal check-up schedule and recommended books. Every statement links to its source (doctor-written or doctor-reviewed material and official health bodies) so it can be fact-checked.

The published site is password-protected. The content is never stored in this repository in readable form:

| File | What it is |
| --- | --- |
| `docs/index.html` | The GitHub Pages site: the app plus the content, encrypted |
| `content.enc.json` | Encrypted backup of the content sources (`data/*.json`) |
| `app.html` | The app's code and interface (no content) |
| `build.mjs` | Builds the site and the encrypted files |

Encryption: AES-256-GCM with a key derived from the password by PBKDF2-SHA256 (600,000 rounds). The page decrypts in the browser after the password is entered. The protection is only as strong as the password, so use a long one.

## Working on it

Requires Node.js 18 or newer.

1. Copy `.env.example` to `.env` and set `PVISU_PASSWORD`. `.env` is gitignored; never commit it.
2. On a new computer, recreate the readable sources: `node build.mjs restore`
3. Edit the content in `data/*.json` or the app in `app.html`.
4. Build: `node build.mjs`. It checks that every fact cites a known source, then writes `docs/index.html` and `content.enc.json` (unchanged content keeps its old ciphertext), plus readable local copies `index.html` and `data.json` that stay on your computer.
5. Commit and push. GitHub Pages serves the `docs/` folder of the `main` branch.

To change the password, edit `.env`, run `node build.mjs`, then commit and push. Anyone who ticked "remember on this device" will be asked for the new password.

This app is for information only and does not replace medical advice.
