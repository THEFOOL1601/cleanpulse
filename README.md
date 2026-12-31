# CleanPulse — Windows Junk File Cleaner & Disk Space Analyzer

A fast, ultra-safe, Thai-UI Windows 10/11 desktop application built with **Tauri v2 (Rust + Vanilla HTML/CSS/JS)** for reclaiming disk space and analyzing large files/folders without risking personal or system data.

---

## Download & Install (ดาวน์โหลดและติดตั้ง)

👉 **ดาวน์โหลดเวอร์ชันล่าสุด (Latest Release):** https://github.com/THEFOOL1601/cleanpulse/releases/latest

เลือกดาวน์โหลดไฟล์ที่เหมาะกับการใช้งานของคุณ:

| ไฟล์ดาวน์โหลด | เหมาะสำหรับ | วิธีใช้งาน |
| :--- | :--- | :--- |
| **`CleanPulse_1.0.0_x64-setup.exe`** *(แนะนำ)* | ผู้ใช้ทั่วไปที่ต้องการติดตั้งเหมือนแอป Windows ปกติ | ดับเบิลคลิกติดตั้ง (ไม่ต้องใช้สิทธิ์ Admin / สร้างทางลัด Start Menu + Desktop + ถอนการติดตั้งได้สะอาดผ่าน Settings) และติดตั้ง WebView2 อัตโนมัติหาก Windows 10 ยังไม่มี |
| **`CleanPulse_1.0.0_x64_portable.zip`** | ผู้ใช้ที่ต้องการพกพาหรือใช้งานทันทีโดยไม่ติดตั้ง | แตกไฟล์ `.zip` แล้วดับเบิลคลิก `CleanPulse.exe` ใช้งานได้ทันที |
| **`SHA256SUMS.txt`** | ตรวจสอบความถูกต้องของไฟล์ก่อนเปิด | ใช้เทียบค่า SHA-256 หรือนำไปตรวจบน VirusTotal |

### หมายเหตุเรื่อง Windows SmartScreen (Windows protected your PC)
เนื่องจาก CleanPulse เป็นโปรเจกต์ Open-Source ที่คอมไพล์จากซอร์สโค้ดโดยตรงและยังไม่ได้ซื้อใบรับรอง EV Code Signing (ที่มีค่าใช้จ่ายรายปีสูง) หน้าต่าง Windows SmartScreen อาจขึ้นเตือนสีน้ำเงินเมื่อเปิดไฟล์ครั้งแรก:
1. คลิกที่ **"More info"** (ข้อมูลเพิ่มเติม)
2. คลิกปุ่ม **"Run anyway"** (เรียกใช้ต่อไป)

คุณสามารถตรวจสอบความถูกต้องของไฟล์ที่ดาวน์โหลดเทียบกับ `SHA256SUMS.txt` ด้วย PowerShell ก่อนเปิดได้เสมอ:
```powershell
Get-FileHash .\CleanPulse_1.0.0_x64-setup.exe -Algorithm SHA256
Get-FileHash .\CleanPulse_1.0.0_x64_portable.zip -Algorithm SHA256
```

---

## Key Features
- **NTFS Turbo Multi-Core Engine:** Parallel 7-category scanning (`rayon`) and single-pass large-file/folder analysis (`jwalk` reading `WIN32_FIND_DATA` directly with bounded Top-N min-heap and zero-allocation folder rollup).
- **Safety-First Architecture:**
  - **Move to Recycle Bin** is the default clean mode (batch-accelerated via `trash::delete_all` with per-item fallback); **Permanent Delete** requires an explicit high-visibility confirmation checkbox.
  - **4-Level Smart File Advisor:** Clear Thai verdicts (`ลบได้ทันที`, `ต้องโหลด/บิลด์ใหม่`, `ตรวจดูเองก่อนลบ`, `ห้ามลบ / คุ้มครอง`) with per-item explanations and dynamic Dashboard recommendations.
  - **Strict Guardrails:** Persistent Whitelist protection with auto-detected universal presets (`Documents`, `Desktop`, `Pictures`, `Videos` + native folder picker), built-in Windows OS & Browser profile (`Bookmarks`, `Login Data`, `Cookies`, `History`) blocks, NTFS Junction / Symlink skipping (`FILE_ATTRIBUTE_REPARSE_POINT`), and `> 260`-char long-path support.
- **Live Progress, 4s Stall Watchdog & Cooperative Cancel:** Real-time progress modals/panels for both cleaning and large-file analysis with elapsed timer, files/sec speed, current path readout, amber stall detection (>4s), and safe mid-run cancellation (`Arc<AtomicBool>`).
- **Copy / Export Report:** One-click export of scan or analyzer reports in **Markdown (AI-ready)**, **CSV**, or **JSON** to clipboard or file.
- **Modern Dark / Light UI & Optional System Tray:** Crisp `IBM Plex Sans Thai` + `JetBrains Mono` typography, 60fps GPU-composited animations, dynamic multi-drive (`C:`, `D:`, `E:`, ...) SVG gauges, and optional minimize-to-tray with quick scan.

## Categories Covered
1. Windows Temp (`%TEMP%`, `C:\Windows\Temp`)
2. Browser Caches (Edge & Chrome cache-only folders — never bookmarks/passwords/cookies)
3. Developer Package Caches (`pip`, `uv`, `npm`, `Cargo` registry)
4. Stale Project Build Folders (`target/`, `node_modules/`, `.venv/` in user-selected roots — unchecked by default)
5. Creative App Caches (Adobe Media Cache / Peak Files / Disk Cache)
6. Downloads Old Installers Analyzer (`.exe`, `.msi`, `.zip`, `.iso`, `.rar`, `.7z` older than N days — unchecked by default)
7. Recycle Bin Inspector (via Win32 `SHQueryRecycleBinW` / `SHEmptyRecycleBinW`)

## Development & Build from Source
```bash
npm install
npx tauri build --bundles nsis
```

## Running Tests
All Rust unit tests run strictly inside isolated temporary directories (`tempfile::tempdir()`) and never touch real user files:
```bash
cd src-tauri
cargo test
```
