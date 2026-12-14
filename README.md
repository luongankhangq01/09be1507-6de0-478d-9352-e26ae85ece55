# Avatar Auto Data — Static GitHub Pages CDN

Independent static HTTP GET distribution project for encrypted & digitally signed Avatar Auto data packages (`core`, `farm`, `fish`, `kcx`), hosted exclusively on **GitHub Pages** (no VPS, no Node.js runtime, no Cloudflare, no external backend).

## Security & Architecture Notes

- **Encrypted Static Payloads Only:** All published data in `site/api/v1/` is encrypted with ChaCha20, hashed with SHA-256, and signed offline with RSA-2048 (`SHA256withRSA`).
- **No Secrets Published:** `private-keys/`, `local-source/`, and key files (`*.key`, `*.der`, `*.pem`) are excluded by `.gitignore` and never committed or published to GitHub Pages.
- **No Server-Side License Auth:** GitHub Pages serves static GET files only and **cannot** perform server-side license, account, or runtime RPC authentication. The Java ME client verifies payload authenticity offline via the embedded RSA-2048 public key and SHA-256 integrity checks before decrypting into RAM.

## Published GET Endpoints

Assuming GitHub Pages base URL `https://luongankhangq01.github.io/09be1507-6de0-478d-9352-e26ae85ece55/`:

| Endpoint | Description |
| --- | --- |
| `GET /api/v1/auto-bundle.bin` | **Primary single-GET startup package** (`AVGH` header, version, timestamp, ChaCha20 encrypted payload, SHA-256, RSA-2048 signature). Downloaded once on Loading screen into RAM. |
| `GET /api/v1/bundle.json` | JSON wrapper containing version, ISO timestamp, Base64 encrypted payload, SHA-256, and RSA signature. |
| `GET /api/v1/manifest.json` | Package metadata, SHA-256 digests, RSA public key fingerprint, and module endpoint map. |
| `GET /api/v1/modules/core.json` / `core.bin` | Encrypted Core item & shop constants (`ChaCha20+SHA256+RSA2048`). |
| `GET /api/v1/modules/farm.json` / `farm.bin` | Encrypted Farm species & care parameters. |
| `GET /api/v1/modules/fish.json` / `fish.bin` | Encrypted Fish maps, tickets, zones, fishing spots, and recognizer thresholds. |
| `GET /api/v1/modules/kcx.json` / `kcx.bin` | Encrypted KCX / Jewel farm & sell constants. |

## Updating Data & Automatic GitHub Pages Deployment

1. Edit local plaintext source configs inside `local-source/` (`core.properties`, `farm.properties`, `fish.properties`, `kcx.properties` — ignored by Git).
2. Re-encrypt and sign the static site locally:
   - Windows: `scripts\build-pages-data.bat`
   - Git Bash / Linux: `./scripts/build-pages-data.sh`
3. Commit and push only the generated static `site/` files:
   ```bash
   git add site/
   git commit -m "Update encrypted auto data package"
   git push origin main
   ```
4. `.github/workflows/deploy-pages.yml` automatically uploads `site/` and deploys it to GitHub Pages on every push to `main`/`master`.

## Initial Repository Setup

1. Repository: `https://github.com/luongankhangq01/09be1507-6de0-478d-9352-e26ae85ece55` with **Settings -> Pages -> Source: GitHub Actions**.
2. Push this repository (`main` branch).
3. Update `Auto-Data-Url` in the Java ME `.jad` (or default constant in `AutoSecurityClient.java`) to `https://luongankhangq01.github.io/09be1507-6de0-478d-9352-e26ae85ece55/api/v1/auto-bundle.bin`.
4. Note for J2ME emulators: GitHub Pages enforces HTTPS (TLS 1.2+). Modern emulators (`KEmulator`, `MicroEmulator`, Android `J2ME Loader`) connect directly over `https://`; legacy Sun WTK 2.5.2 (TLS 1.0 only) requires testing against a local static HTTP server (`http://127.0.0.1:<port>/api/v1/auto-bundle.bin`) via JAD `Auto-Data-Url`.
