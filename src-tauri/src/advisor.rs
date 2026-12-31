use crate::models::{AdviceInfo, ProtectedSummaryItem, SafetyLevel};
use crate::safety::{
    find_matching_whitelist, is_browser_profile_dir, is_browser_sensitive_path,
    is_os_protected_path, normalize_path_key,
};
use std::path::Path;

/// Build plain-Thai advice for a scan category.
pub fn advice_for_category(category_id: &str) -> AdviceInfo {
    match category_id {
        "windows_temp" => AdviceInfo {
            level: SafetyLevel::Safe,
            badge_label: "ลบได้ทันที".into(),
            recommendation: "ปลอดภัยมาก — สามารถลบเพื่อคืนพื้นที่ได้ทันที".into(),
            reason: "เป็นไฟล์ชั่วคราว/แคชของ Windows ลบแล้วระบบจะสร้างใหม่เองเมื่อใช้งาน ไม่กระทบรหัสผ่านหรือไฟล์งาน".into(),
            impact: "ไม่มีผลกระทบต่อเอกสารหรือโปรแกรม ไฟล์ใดที่ระบบยังเปิดใช้อยู่จะถูกข้ามอัตโนมัติ".into(),
            recoverable: "กู้คืนจากถังขยะได้ (ในโหมดถังขยะ) และ Windows สร้างไฟล์ชั่วคราวใหม่เองได้".into(),
            can_whitelist: true,
        },
        "browser_cache" => AdviceInfo {
            level: SafetyLevel::Safe,
            badge_label: "ลบได้ทันที".into(),
            recommendation: "ปลอดภัยมาก — ลบแคชเบราว์เซอร์ได้ทันทีโดยไม่หลุดล็อกอิน".into(),
            reason: "เป็นไฟล์ชั่วคราว/แคช (รูปภาพ สคริปต์ GPUCache) ลบแล้วระบบจะสร้างใหม่เองเมื่อใช้งาน ไม่กระทบรหัสผ่าน บุ๊กมาร์ก คุกกี้ หรือประวัติการเข้าชม".into(),
            impact: "เปิดเว็บเดิมครั้งแรกอาจโหลดรูปภาพใหม่ช้าลงเล็กน้อย แต่รหัสผ่านและบัญชีที่ล็อกอินไว้ยังคงอยู่ครบ".into(),
            recoverable: "เบราว์เซอร์จะสร้างแคชใหม่ให้อัตโนมัติทันทีที่เปิดเว็บ (และกู้จากถังขยะได้ในโหมดถังขยะ)".into(),
            can_whitelist: true,
        },
        "dev_package_cache" => AdviceInfo {
            level: SafetyLevel::Safe,
            badge_label: "ลบได้ทันที".into(),
            recommendation: "ปลอดภัยมาก — แคชตัวติดตั้งแพ็กเกจลบคืนพื้นที่ได้ทันที".into(),
            reason: "เป็นไฟล์ชั่วคราว/แคชของ pip, uv, npm และ Cargo registry ลบแล้วเครื่องมือจะดาวน์โหลดใหม่เองเมื่อใช้งาน ไม่กระทบโค้ดหรือรหัสผ่าน".into(),
            impact: "โปรเจกต์ที่ติดตั้งแพ็กเกจไว้แล้วยังรันได้ตามปกติ เพียงแต่อาจใช้เวลาดาวน์โหลดใหม่เมื่อสร้างโปรเจกต์ใหม่".into(),
            recoverable: "ดาวน์โหลดใหม่จาก registry ได้เสมอ (และกู้คืนจากถังขยะได้หากใช้โหมดถังขยะ)".into(),
            can_whitelist: true,
        },
        "creative_cache" => AdviceInfo {
            level: SafetyLevel::Safe,
            badge_label: "ลบได้ทันที".into(),
            recommendation: "ปลอดภัยมาก — ล้าง Adobe Media Cache คืนพื้นที่ได้หลาย GB".into(),
            reason: "เป็นไฟล์ชั่วคราว/แคช (Media Cache, Peak Files, Disk Cache) ลบแล้วโปรแกรม Adobe จะสร้างใหม่เองเมื่อเปิดโปรเจกต์ ไม่กระทบไฟล์งานต้นฉบับ (.aep/.prproj/.psd)".into(),
            impact: "เปิดโปรเจกต์ตัดต่อเก่าครั้งแรกอาจรอสร้าง waveform/preview ใหม่สักครู่ แต่งานและฟุตเทจต้นฉบับปลอดภัย 100%".into(),
            recoverable: "โปรแกรม Adobe สร้างแคชใหม่ให้อัตโนมัติ (และกู้คืนจากถังขยะได้หากใช้โหมดถังขยะ)".into(),
            can_whitelist: true,
        },
        "dev_project_artifacts" => AdviceInfo {
            level: SafetyLevel::Rebuildable,
            badge_label: "ต้องโหลด/บิลด์ใหม่".into(),
            recommendation: "ลบเพื่อคืนพื้นที่ก้อนใหญ่ได้ สำหรับโปรเจกต์ที่ยังไม่ได้ใช้งานตอนนี้".into(),
            reason: "เป็นโฟลเดอร์ผลลัพธ์การบิลด์หรือไลบรารี (target/, node_modules/, .venv/) ลบเพื่อคืนพื้นที่ก้อนใหญ่ได้ แต่ตอนเปิดรันโปรเจกต์ครั้งหน้าจะต้อง build หรือติดตั้งแพ็กเกจใหม่".into(),
            impact: "ไม่ลบซอร์สโค้ดของคุณ แต่เมื่อกลับมาทำโปรเจกต์นี้ต้องรัน cargo build / npm install / สร้าง .venv ใหม่".into(),
            recoverable: "สร้างใหม่ได้จากไฟล์ Cargo.toml / package.json / requirements.txt (และกู้จากถังขยะได้ในโหมดถังขยะ)".into(),
            can_whitelist: true,
        },
        "downloads_old" => AdviceInfo {
            level: SafetyLevel::Review,
            badge_label: "ตรวจดูเองก่อนลบ".into(),
            recommendation: "ตรวจสอบชื่อไฟล์และวันที่ก่อนเลือก — ลบเฉพาะตัวติดตั้งที่ไม่ใช้แล้ว".into(),
            reason: "อาจเป็นไฟล์ติดตั้ง (.exe/.msi) หรือไฟล์บีบอัด (.zip/.iso/.rar) ที่คุณตั้งใจเก็บไว้ เปิดดูชื่อและวันที่แก้ไขก่อนตัดสินใจ".into(),
            impact: "หากลบตัวติดตั้งโปรแกรมหรือไฟล์เก็บถาวรที่ยังต้องการใช้ จะต้องดาวน์โหลดใหม่จากต้นทาง".into(),
            recoverable: "กู้คืนจากถังขยะได้เมื่อใช้โหมดย้ายลงถังขยะ (แต่หากเลือก 'ลบถาวร' จะไม่สามารถกู้คืนได้)".into(),
            can_whitelist: true,
        },
        "recycle_bin" => AdviceInfo {
            level: SafetyLevel::Review,
            badge_label: "ตรวจดูเองก่อนลบ".into(),
            recommendation: "ตรวจสอบให้แน่ใจว่าไม่มีไฟล์ที่ต้องการกู้คืนอยู่ในถังขยะก่อนล้าง".into(),
            reason: "เป็นไฟล์ที่เคยถูกลบไว้ใน Recycle Bin อาจมีไฟล์ที่คุณยังอยากกู้คืนอยู่ ควรตรวจดูก่อนตัดสินใจล้างถังขยะ".into(),
            impact: "การล้างถังขยะจะลบไฟล์ทั้งหมดในถังขยะออกทันทีและคืนพื้นที่ดิสก์ทันที".into(),
            recoverable: "ไม่สามารถกู้คืนได้หลังล้างถังขยะ — กรุณาตรวจสอบก่อนยืนยัน".into(),
            can_whitelist: false,
        },
        _ => AdviceInfo {
            level: SafetyLevel::Review,
            badge_label: "ตรวจดูเองก่อนลบ".into(),
            recommendation: "ควรตรวจสอบตำแหน่งและประเภทไฟล์ก่อนตัดสินใจ".into(),
            reason: "อาจเป็นไฟล์ที่คุณตั้งใจเก็บไว้ เปิดดูชื่อและวันที่แก้ไขก่อนตัดสินใจ".into(),
            impact: "หากลบไฟล์ใช้งานสำคัญอาจส่งผลต่อเอกสารหรือโปรแกรมที่อ้างอิงไฟล์นี้".into(),
            recoverable: "กู้คืนจากถังขยะได้เมื่อใช้โหมดย้ายลงถังขยะ".into(),
            can_whitelist: true,
        },
    }
}

/// Classify any arbitrary file or folder path (used in Large Files Analyzer and safety checks)
/// into one of the 4 clear SafetyLevels with exact plain-Thai explanations.
pub fn classify_path(path: &Path, is_dir: bool, whitelist: &[String]) -> AdviceInfo {
    // 1. User Whitelist check (highest priority)
    if let Some(matched_rule) = find_matching_whitelist(path, whitelist) {
        return AdviceInfo {
            level: SafetyLevel::Protected,
            badge_label: "ห้ามลบ / คุ้มครอง".into(),
            recommendation: "ห้ามลบ — รายการนี้ถูกล็อกคุ้มครองใน Whitelist ของคุณ".into(),
            reason: format!(
                "เส้นทางนี้อยู่ภายใต้กฎ Whitelist ({matched_rule}) ที่คุณตั้งค่าไว้ ระบบจึงบล็อกการลบโดยเด็ดขาด"
            ),
            impact: "ระบบจะไม่อนุญาตให้ลบไฟล์หรือโฟลเดอร์นี้ไม่ว่ากรณีใดๆ".into(),
            recoverable: "ไฟล์ปลอดภัย 100% ไม่ถูกแตะต้อง".into(),
            can_whitelist: false,
        };
    }

    // 2. Browser sensitive profile data (only when inside actual browser profile dirs)
    if is_browser_profile_dir(path) && is_browser_sensitive_path(path) {
        return AdviceInfo {
            level: SafetyLevel::Protected,
            badge_label: "ห้ามลบ / คุ้มครอง".into(),
            recommendation: "ห้ามลบ — เป็นข้อมูลโปรไฟล์และรหัสผ่านของเบราว์เซอร์".into(),
            reason: "เป็นไฟล์สำคัญของเบราว์เซอร์ (บุ๊กมาร์ก รหัสผ่าน คุกกี้ หรือประวัติ) ระบบจึงคุ้มครองไม่ให้ลบ".into(),
            impact: "หากลบด้วยตนเองอาจทำให้บุ๊กมาร์ก รหัสผ่านที่บันทึกไว้ หรือการล็อกอินหายไป".into(),
            recoverable: "ระบบป้องกันไม่ให้ลบโดยอัตโนมัติ".into(),
            can_whitelist: false,
        };
    }

    // 3. Critical OS / Program Files / Personal root directories
    if is_os_protected_path(path) {
        return AdviceInfo {
            level: SafetyLevel::Protected,
            badge_label: "ห้ามลบ / คุ้มครอง".into(),
            recommendation: "ห้ามลบ — เป็นโฟลเดอร์ระบบ Windows หรือโปรแกรมที่ติดตั้งอยู่".into(),
            reason: "เป็นเส้นทางหลักของระบบปฏิบัติการ Windows, Program Files หรือโฟลเดอร์รากของผู้ใช้ การลบอาจทำให้ Windows หรือโปรแกรมเปิดไม่ขึ้น".into(),
            impact: "ระบบ CleanPulse บล็อกเส้นทางนี้แบบถาวรเพื่อป้องกันความเสียหายต่อเครื่อง".into(),
            recoverable: "ระบบคุ้มครองไว้ไม่สามารถลบผ่าน CleanPulse ได้".into(),
            can_whitelist: false,
        };
    }

    let key = normalize_path_key(path);
    let name_lower = path
        .file_name()
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default();

    // 4. Safe Temp / Caches
    let is_safe_cache = key.contains(r"\appdata\local\temp")
        || key.starts_with(r"c:\windows\temp\")
        || key == r"c:\windows\temp"
        || key.contains(r"\cache\cache_data")
        || key.contains(r"\code cache\")
        || key.contains(r"\gpucache")
        || key.contains(r"\adobe\common\media cache")
        || key.contains(r"\adobe\common\peak files")
        || key.contains(r"\after effects\") && key.contains(r"\disk cache")
        || key.contains(r"\pip\cache")
        || key.contains(r"\uv\cache")
        || key.contains(r"\npm-cache")
        || key.contains(r"\.cargo\registry\cache")
        || key.contains(r"\.cargo\registry\src");

    if is_safe_cache {
        return AdviceInfo {
            level: SafetyLevel::Safe,
            badge_label: "ลบได้ทันที".into(),
            recommendation: "เป็นไฟล์ชั่วคราวหรือแคช — สามารถลบคืนพื้นที่ได้อย่างปลอดภัย".into(),
            reason: "เป็นไฟล์ชั่วคราว/แคช ลบแล้วระบบจะสร้างใหม่เองเมื่อใช้งาน ไม่กระทบรหัสผ่านหรือไฟล์งาน".into(),
            impact: "ไม่กระทบเอกสารหรือรหัสผ่าน แอปที่เกี่ยวข้องอาจสร้างแคชใหม่เมื่อเปิดใช้งานครั้งถัดไป".into(),
            recoverable: "ระบบสร้างใหม่เองได้อัตโนมัติ (แนะนำทำความสะอาดผ่านหน้าสแกนหลัก)".into(),
            can_whitelist: true,
        };
    }

    // 5. Rebuildable project build artifacts
    let is_rebuildable = (is_dir && matches!(name_lower.as_str(), "node_modules" | "target" | ".venv" | "venv" | "__pycache__" | ".next" | "dist"))
        || key.contains(r"\node_modules\")
        || key.contains(r"\target\debug\")
        || key.contains(r"\target\release\")
        || key.contains(r"\.venv\");

    if is_rebuildable {
        return AdviceInfo {
            level: SafetyLevel::Rebuildable,
            badge_label: "ต้องโหลด/บิลด์ใหม่".into(),
            recommendation: "ลบเพื่อคืนพื้นที่ก้อนใหญ่ได้ หากไม่ได้รันโปรเจกต์นี้ในตอนนี้".into(),
            reason: "เป็นโฟลเดอร์บิลด์หรือไลบรารีโปรเจกต์ ลบเพื่อคืนพื้นที่ก้อนใหญ่ได้ แต่ตอนเปิดรันโปรเจกต์ครั้งหน้าจะต้อง build หรือติดตั้งแพ็กเกจใหม่".into(),
            impact: "ไม่กระทบซอร์สโค้ดหลัก เพียงแต่ต้องบิลด์หรือรันคำสั่งติดตั้งแพ็กเกจใหม่ครั้งหน้า".into(),
            recoverable: "สร้างใหม่ได้จากไฟล์โปรเจกต์ (Cargo.toml / package.json / requirements.txt)".into(),
            can_whitelist: true,
        };
    }

    // 6. Default: Review carefully (Downloads installers, user videos, archives, unknown large files)
    let ext = path
        .extension()
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default();

    if matches!(ext.as_str(), "exe" | "msi" | "iso" | "zip" | "rar" | "7z") {
        return AdviceInfo {
            level: SafetyLevel::Review,
            badge_label: "ตรวจดูเองก่อนลบ".into(),
            recommendation: "ตรวจสอบว่าติดตั้งหรือแตกไฟล์เสร็จแล้วหรือไม่ก่อนลบ".into(),
            reason: format!(
                "เป็นไฟล์ติดตั้งหรือไฟล์บีบอัด (.{ext}) ซึ่งอาจเป็นไฟล์ที่คุณตั้งใจเก็บไว้ เปิดดูชื่อและวันที่แก้ไขก่อนตัดสินใจ"
            ),
            impact: "หากเป็นตัวติดตั้งที่ลงโปรแกรมเสร็จแล้วลบออกได้ทันที แต่หากเก็บไว้สำรองจะไม่สามารถกู้คืนได้ถ้าลบถาวร".into(),
            recoverable: "หากจัดการผ่าน File Explorer กด Delete ปกติจะลงถังขยะและกู้คืนได้".into(),
            can_whitelist: true,
        };
    }

    if matches!(ext.as_str(), "mp4" | "mov" | "mkv" | "avi" | "psd" | "aep" | "prproj" | "blend") {
        return AdviceInfo {
            level: SafetyLevel::Review,
            badge_label: "ตรวจดูเองก่อนลบ".into(),
            recommendation: "ไฟล์สื่อหรือไฟล์งานขนาดใหญ่ — แนะนำย้ายไปไดรฟ์สำรองหรือฮาร์ดดิสก์ภายนอกแทนการลบหากยังใช้งาน".into(),
            reason: format!(
                "เป็นไฟล์วิดีโอหรือไฟล์งานครีเอทีฟ (.{ext}) ซึ่งอาจเป็นงานสำคัญของคุณ เปิดตรวจสอบก่อนตัดสินใจเสมอ"
            ),
            impact: "หากอยู่บนไดรฟ์ระบบ C: การย้ายไปไดรฟ์อื่นหรือสื่อเก็บข้อมูลภายนอกจะช่วยคืนพื้นที่ C: ได้ทันทีโดยไม่สูญเสียไฟล์".into(),
            recoverable: "แนะนำสำรองข้อมูลหรือเพิ่มเข้า Whitelist หากเป็นไฟล์งานสำคัญ".into(),
            can_whitelist: true,
        };
    }

    AdviceInfo {
        level: SafetyLevel::Review,
        badge_label: "ตรวจดูเองก่อนลบ".into(),
        recommendation: "เปิดตรวจสอบใน File Explorer ก่อนตัดสินใจลบหรือย้าย".into(),
        reason: "อาจเป็นไฟล์หรือโฟลเดอร์ที่คุณตั้งใจเก็บไว้ เปิดดูชื่อและวันที่แก้ไขก่อนตัดสินใจ".into(),
        impact: "หากไม่แน่ใจว่าเป็นไฟล์ของโปรแกรมใด ไม่ควรลบออก (สามารถกดเพิ่มเข้า Whitelist เพื่อป้องกันได้)".into(),
        recoverable: "หน้าค้นหาไฟล์ขนาดใหญ่เป็นโหมดอ่านอย่างเดียว ไม่มีการลบไฟล์อัตโนมัติ".into(),
        can_whitelist: true,
    }
}

/// Build the list of actively protected items (Whitelist + OS + Browser Guards)
/// so users inspecting the "ได้รับการคุ้มครอง" filter in the Review tab can clearly see what is protected.
pub fn build_protected_summary(whitelist: &[String]) -> Vec<ProtectedSummaryItem> {
    let mut list = Vec::new();

    for (idx, raw) in whitelist.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let p = Path::new(trimmed);
        let name = p
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| trimmed.to_string());

        list.push(ProtectedSummaryItem {
            id: format!("protected:whitelist:{idx}"),
            name,
            path: trimmed.to_string(),
            source: "Whitelist ของคุณ".into(),
            advice: AdviceInfo {
                level: SafetyLevel::Protected,
                badge_label: "ห้ามลบ / คุ้มครอง".into(),
                recommendation: "ถูกล็อกคุ้มครองโดย Whitelist ของคุณ — ไม่มีการสแกนหรือลบเด็ดขาด".into(),
                reason: format!("คุณได้เพิ่มเส้นทาง {trimmed} ไว้ในรายการ Whitelist ถาวร"),
                impact: "ทั้งโฟลเดอร์นี้และไฟล์ย่อยทั้งหมดภายในจะถูกข้ามในทุกขั้นตอน".into(),
                recoverable: "ปลอดภัย 100% สามารถจัดการรายการนี้ได้ที่หน้า ประวัติและ Whitelist".into(),
                can_whitelist: false,
            },
        });
    }

    // Core built-in protections always active
    list.push(ProtectedSummaryItem {
        id: "protected:builtin:windows".into(),
        name: "Windows System & Program Files".into(),
        path: r"C:\Windows\System32, C:\Program Files, C:\Program Files (x86)".into(),
        source: "การป้องกันระบบอัตโนมัติ".into(),
        advice: AdviceInfo {
            level: SafetyLevel::Protected,
            badge_label: "ห้ามลบ / คุ้มครอง".into(),
            recommendation: "ระบบบล็อกอัตโนมัติ — ห้ามลบไฟล์ระบบ Windows และโปรแกรมที่ติดตั้งอยู่".into(),
            reason: "เป็นโฟลเดอร์แกนหลักของ Windows หากถูกลบอาจทำให้เครื่องเปิดไม่ขึ้นหรือโปรแกรมเสียหาย".into(),
            impact: "CleanPulse ล็อกเส้นทางเหล่านี้ในระดับโค้ด Rust ไม่สามารถลบผ่านโปรแกรมได้".into(),
            recoverable: "ได้รับการคุ้มครองถาวรโดยค่าเริ่มต้น".into(),
            can_whitelist: false,
        },
    });

    list.push(ProtectedSummaryItem {
        id: "protected:builtin:browser".into(),
        name: "ข้อมูลโปรไฟล์เบราว์เซอร์ (รหัสผ่าน / บุ๊กมาร์ก / คุกกี้)".into(),
        path: r"Edge & Chrome User Data (Bookmarks, Login Data, Cookies, History)".into(),
        source: "การป้องกันเบราว์เซอร์อัตโนมัติ".into(),
        advice: AdviceInfo {
            level: SafetyLevel::Protected,
            badge_label: "ห้ามลบ / คุ้มครอง".into(),
            recommendation: "ระบบแยกและป้องกันอัตโนมัติ — ไม่แตะรหัสผ่าน บุ๊กมาร์ก หรือการล็อกอิน".into(),
            reason: "การล้างแคชเบราว์เซอร์จะสแกนเฉพาะ Cache_Data / Code Cache / GPUCache เท่านั้น".into(),
            impact: "บัญชีที่ล็อกอินไว้ รหัสผ่าน และบุ๊กมาร์กทั้งหมดจะปลอดภัย 100%".into(),
            recoverable: "ได้รับการคุ้มครองถาวรโดยค่าเริ่มต้น".into(),
            can_whitelist: false,
        },
    });

    list
}
