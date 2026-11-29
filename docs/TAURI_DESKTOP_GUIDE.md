# OpenTrace Desktop Architecture & Compilation Guide (Tauri 2.0)

OpenTrace OSINT includes a cross-platform desktop application powered by **Tauri 2.0** and **Rust**. The desktop client provides native window management, local system integration for forensic export archives, and direct connection to local Ollama LLMs and air-gapped environments.

---

## 1. Prerequisites

To compile the native desktop binaries:
- **Rust & Cargo:** `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`
- **Node.js & npm:** Node 18+ or 20+
- **Platform Specific Dependencies:**
  - **Windows:** Microsoft C++ Build Tools or Visual Studio Community with C++ workload.
  - **macOS:** Xcode Command Line Tools (`xcode-select --install`).
  - **Linux (Debian/Ubuntu):**
    ```bash
    sudo apt-get update
    sudo apt-get install -y libwebkit2gtk-4.1-dev build-essential curl wget file libssl-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev
    ```

---

## 2. Directory Layout

```
OpenTrace/
├── src-tauri/
│   ├── Cargo.toml          # Rust package dependencies & Tauri 2.0 plugins
│   ├── build.rs            # Native build orchestration script
│   ├── tauri.conf.json     # Window specifications, CSP, and bundle configuration
│   └── src/
│       └── main.rs         # Native entry point and Rust command handlers
└── frontend/               # React 18 + Vite dashboard frontend
```

---

## 3. Running in Development Mode

To launch the desktop client with hot-reloading:

```bash
cd frontend
npm run desktop:dev
```

This starts the Vite dev server on `http://localhost:5173` and opens the native application window connected to your local OpenTrace backend.

---

## 4. Production Release Builds

To package native platform installers:

```bash
cd frontend
npm run desktop:build
```

The resulting installers will be generated under `src-tauri/target/release/bundle/`:
- **Windows:** `.msi` and standalone `.exe` installer.
- **macOS:** `.dmg` disk image and `.app` bundle (universal binary x86_64 / arm64).
- **Linux:** `.deb` package and standalone portable `.AppImage`.

---

## 5. Air-Gapped & Offline Security Capabilities

When running as a desktop app:
1. **Local Vault Archiving:** Direct filesystem access to save raw forensic artifacts (`.warc` files and cryptographic Chain-of-Custody certificates) without browser download restrictions.
2. **Local AI Engine:** Automatic loopback discovery of Ollama running on `http://127.0.0.1:11434` for 100% offline intelligence briefings without external telemetry.
3. **CSP Hardening:** Strict Content Security Policy preventing external scripts from executing inside the desktop window.
