# CleanPulse — Windows Junk File Cleaner & Disk Space Analyzer

A fast, ultra-safe, Thai-UI Windows desktop application built with **Tauri v2 (Rust + Vanilla HTML/CSS/JS)** for reclaiming disk space and analyzing large files/folders without risking personal or system data.

## Key Features
- **NTFS Turbo Multi-Core Engine:** Parallel 7-category scanning (`rayon`) and single-pass large-file/folder analysis (`jwalk` reading `WIN32_FIND_DATA` directly with bounded Top-N min-heap and zero-allocation folder rollup).
- **Safety-First Architecture:**
  - **Move to Recycle Bin** is the default clean mode (batch-accelerated via `trash::delete_all` with per-item fallback); **Permanent Delete** requires an explicit high-visibility confirmation checkbox.
  - **4-Level Smart File Advisor:** Clear Thai verdicts (`ลบได้ทันที`, `ต้องโหลด/บิลด์ใหม่`, `ตรวจดูเองก่อนลบ`, `ห้ามลบ / คุ้มครอง`) with per-item explanations and dynamic Dashboard recommendations.
  - **Strict Guardrails:** Persistent Whitelist protection (checked at scan & clean layers), built-in Windows OS & Browser profile (`Bookmarks`, `Login Data`, `Cookies`, `History`) blocks, NTFS Junction / Symlink skipping (`FILE_ATTRIBUTE_REPARSE_POINT`), and `> 260`-char long-path support.
- **Live Progress, 4s Stall Watchdog & Cooperative Cancel:** Real-time progress modals/panels with elapsed timer, files/sec speed, current path readout, amber stall detection (>4s), and safe mid-run cancellation (`Arc<AtomicBool>`).
- **Copy / Export Report:** One-click export of scan or analyzer reports in **Markdown (AI-ready)**, **CSV**, or **JSON** to clipboard or file.
- **Modern Dark / Light UI & Optional System Tray:** Crisp `IBM Plex Sans Thai` + `JetBrains Mono` typography, 60fps GPU-composited animations, live `C:` / `D:` SVG gauges, and optional minimize-to-tray with quick scan.

## Categories Covered
1. Windows Temp (`%TEMP%`, `C:\Windows\Temp`)
2. Browser Caches (Edge & Chrome cache-only folders — never bookmarks/passwords/cookies)
3. Developer Package Caches (`pip`, `uv`, `npm`, `Cargo` registry)
4. Stale Project Build Folders (`target/`, `node_modules/`, `.venv/` in user-selected roots — unchecked by default)
5. Creative App Caches (Adobe Media Cache / Peak Files / Disk Cache)
6. Downloads Old Installers Analyzer (`.exe`, `.msi`, `.zip`, `.iso`, `.rar`, `.7z` older than N days — unchecked by default)
7. Recycle Bin Inspector (via Win32 `SHQueryRecycleBinW` / `SHEmptyRecycleBinW`)

## Development & Build
```bash
npm install
npx tauri build --no-bundle
```

## Running Tests
All Rust unit tests run strictly inside isolated temporary directories (`tempfile::tempdir()`) and never touch real user files:
```bash
cd src-tauri
cargo test
```
