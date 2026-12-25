// Лёгкий диспетчер задач v0.3 (Rust + egui + sysinfo). Весь код — в одном файле.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui::{self, Align, Align2, Color32, FontId, Id, Layout, Pos2, Rect, RichText, Sense, Shape, Stroke, Vec2};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::io::Read;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use sysinfo::{Disks, Components, Networks, Pid, System};

// ───────────── палитра ─────────────
const BG: Color32 = Color32::from_rgb(13, 16, 22);
const CARD: Color32 = Color32::from_rgb(24, 29, 39);
const CARD_HI: Color32 = Color32::from_rgb(34, 41, 55);
const ROW: Color32 = Color32::from_rgb(20, 25, 34);
const TEXT_DIM: Color32 = Color32::from_rgb(140, 150, 170);
const C_CPU: Color32 = Color32::from_rgb(76, 201, 240);
const C_RAM: Color32 = Color32::from_rgb(179, 136, 255);
const C_NET: Color32 = Color32::from_rgb(94, 234, 212);
const C_WARN: Color32 = Color32::from_rgb(255, 176, 64);
const C_BAD: Color32 = Color32::from_rgb(255, 82, 100);
const C_OK: Color32 = Color32::from_rgb(88, 214, 141);
const C_PINK: Color32 = Color32::from_rgb(244, 114, 182);

const ROW_H: f32 = 46.0;
const W_NAME: f32 = 290.0;
const W_PID: f32 = 60.0;
const W_BAR: f32 = 130.0;
const W_TYPE: f32 = 110.0;
const W_SEC: f32 = 100.0;

// ───────────── базы знаний ─────────────
const KNOWN_MINERS: &[&str] = &[
    "xmrig", "xmr-stak", "xmrstak", "minerd", "cpuminer", "cgminer", "bfgminer", "ethminer", "nbminer",
    "t-rex", "phoenixminer", "lolminer", "gminer", "claymore", "nanominer", "teamredminer",
    "kawpowminer", "nicehash", "minergate", "srbminer", "ccminer", "wildrig", "miniz", "bzminer",
    "cryptonight", "randomx",
];
const POOLS: &[&str] = &[
    "nanopool", "2miners", "f2pool", "ethermine", "supportxmr", "minexmr", "hashvault", "moneroocean",
    "unmineable", "nicehash", "miningpoolhub", "antpool", "viabtc", "herominers", "c3pool", "ezil",
    "flexpool", "crazypool", "minergate", "dwarfpool",
];
const CMD_MARKERS: &[&str] = &[
    "stratum+tcp", "stratum+ssl", "stratum+tls", "stratum2", "--donate-level", "--coin", "--algo",
    "--randomx", "cryptonight", "kawpow", "--rig-id", " -a rx/", " -a cn/",
];
const MINER_PORTS: &[&str] = &[":3333", ":4444", ":5555", ":7777", ":9999", ":14444", ":45700"];
const HACK_TOOLS: &[&str] = &[
    "mimikatz", "meterpreter", "njrat", "darkcomet", "quasar", "keylogger", "psexec", "pwdump",
    "lazagne", "cobaltstrike", "remcos", "asyncrat", "xworm",
];
const HACK_EXACT: &[&str] = &["nc.exe", "ncat.exe", "nc64.exe"];
const OFFICE: &[&str] = &["winword", "excel", "powerpnt", "outlook", "acrord32", "onenote"];
const SHELLS: &[&str] = &["cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe"];
const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
const FAKE_SYS: &[&str] = &["svchost.exe", "csrss.exe", "lsass.exe", "winlogon.exe", "services.exe", "smss.exe", "wininit.exe"];
const DEFAULT_CRITICAL: &[&str] = &[
    "system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
    "svchost.exe", "explorer.exe", "dwm.exe", "systemd", "init", "dbus-daemon", "sshd", "xorg",
    "gnome-shell", "kwin_x11", "launchd", "kernel_task",
];

// (имя без .exe, категория, объяснение)
const DB: &[(&str, &str, &str)] = &[
    ("system", "Система", "Ядро Windows: драйверы и системные потоки. Завершить нельзя — система упадёт."),
    ("smss", "Система", "Диспетчер сеансов Windows. Запускает сеансы пользователей при загрузке."),
    ("csrss", "Система", "Подсистема Windows: окна, консоль, завершение процессов. Остановка вызывает синий экран."),
    ("wininit", "Система", "Инициализация Windows при старте. Запускает службы и lsass."),
    ("winlogon", "Система", "Отвечает за вход/выход пользователя и экран блокировки."),
    ("services", "Система", "Диспетчер служб Windows. Запускает и контролирует все фоновые службы."),
    ("lsass", "Безопасность", "Проверка паролей и политик безопасности. Частая цель вирусов-подделок: настоящий лежит в System32."),
    ("svchost", "Система", "Хост-процесс для служб Windows. Их много — это нормально. Настоящий лежит в System32."),
    ("explorer", "Оболочка", "Рабочий стол, панель задач и проводник. Если закрыть, пропадёт интерфейс (перезапускается)."),
    ("dwm", "Графика", "Диспетчер окон рабочего стола: прозрачность, анимации, композиция окон."),
    ("taskhostw", "Система", "Хост для фоновых задач Windows."),
    ("sihost", "Оболочка", "Часть оболочки Windows: меню Пуск, уведомления."),
    ("ctfmon", "Ввод", "Языковая панель и ввод текста (раскладки, рукописный ввод)."),
    ("runtimebroker", "Система", "Контролирует права приложений из Microsoft Store."),
    ("searchindexer", "Система", "Индексирует файлы для быстрого поиска. Может грузить диск."),
    ("msmpeng", "Антивирус", "Защитник Windows (Defender). Проверяет файлы в реальном времени."),
    ("audiodg", "Звук", "Изолированная обработка звука Windows."),
    ("spoolsv", "Печать", "Диспетчер печати."),
    ("conhost", "Система", "Окно консоли для командной строки."),
    ("fontdrvhost", "Система", "Драйвер шрифтов пользовательского режима."),
    ("chrome", "Браузер", "Google Chrome. Каждая вкладка/расширение — отдельный процесс, поэтому их много и они едят память."),
    ("msedge", "Браузер", "Microsoft Edge (Chromium). Много процессов — нормально."),
    ("firefox", "Браузер", "Mozilla Firefox. Вкладки работают в отдельных процессах."),
    ("opera", "Браузер", "Браузер Opera."),
    ("brave", "Браузер", "Браузер Brave (Chromium)."),
    ("code", "Редактор", "Visual Studio Code и его расширения (Electron)."),
    ("discord", "Мессенджер", "Discord (Electron): несколько процессов — норма."),
    ("telegram", "Мессенджер", "Telegram Desktop."),
    ("slack", "Мессенджер", "Slack (Electron)."),
    ("teams", "Мессенджер", "Microsoft Teams."),
    ("zoom", "Связь", "Zoom — видеозвонки."),
    ("spotify", "Музыка", "Spotify — музыкальный плеер."),
    ("steam", "Игры", "Клиент Steam и его служебные процессы."),
    ("notepad", "Приложение", "Блокнот."),
    ("cmd", "Консоль", "Командная строка Windows."),
    ("powershell", "Консоль", "PowerShell. Если запущен без вашего ведома — стоит проверить."),
    ("python", "Разработка", "Интерпретатор Python — выполняет чей-то скрипт."),
    ("node", "Разработка", "Node.js — выполняет JavaScript-программу."),
    ("java", "Разработка", "Java Virtual Machine — запускает Java-программу."),
    ("cargo", "Разработка", "Сборщик проектов Rust."),
    ("rustc", "Разработка", "Компилятор Rust. Сильно грузит CPU при сборке."),
    ("lite_taskmgr", "Приложение", "Это сам диспетчер задач."),
    ("systemd", "Система", "Менеджер служб Linux (PID 1). Завершать нельзя."),
    ("init", "Система", "Первый процесс системы. Завершать нельзя."),
    ("kthreadd", "Ядро", "Создаёт потоки ядра Linux."),
    ("dbus-daemon", "Система", "Шина сообщений между программами в Linux."),
    ("sshd", "Сеть", "SSH-сервер: удалённый вход в систему."),
    ("xorg", "Графика", "Графический сервер X11."),
    ("gnome-shell", "Оболочка", "Рабочий стол GNOME."),
    ("pulseaudio", "Звук", "Звуковой сервер Linux."),
    ("pipewire", "Звук", "Звук и видеопотоки в Linux."),
    ("networkmanager", "Сеть", "Управляет Wi-Fi и подключениями в Linux."),
    ("cron", "Система", "Планировщик задач Linux."),
];

fn explain(name: &str, exe: &str) -> (&'static str, String) {
    let l = name.to_ascii_lowercase();
    let stem = l.strip_suffix(".exe").unwrap_or(&l);
    if let Some(e) = DB.iter().find(|e| e.0 == stem) {
        return (e.1, e.2.to_string());
    }
    let hint = if exe.is_empty() {
        "Путь к файлу скрыт (нужны права администратора).".to_string()
    } else {
        format!("Файл: {exe}.")
    };
    ("Программа", format!("Точное назначение неизвестно. {hint} Если не узнаёте программу — проверьте её во вкладке «Антивирус»."))
}

fn short_desc(name: &str) -> &'static str {
    let l = name.to_ascii_lowercase();
    let stem = l.strip_suffix(".exe").unwrap_or(&l);
    DB.iter().find(|e| e.0 == stem).map(|e| e.1).unwrap_or("Программа")
}

// ───────────── анализ майнеров и угроз ─────────────
fn is_temp(exe_lc: &str) -> bool {
    exe_lc.contains("/tmp/") || exe_lc.contains("/dev/shm/") || exe_lc.contains("\\temp\\") || exe_lc.contains("\\appdata\\roaming\\")
}

fn has_wallet(cmd: &str) -> bool {
    cmd.split(|c: char| c.is_whitespace() || "=:@./,\"'".contains(c)).any(|t| {
        let monero = (t.len() == 95 || t.len() == 106) && (t.starts_with('4') || t.starts_with('8')) && t.chars().all(|c| c.is_ascii_alphanumeric());
        let eth = t.len() == 42 && t.starts_with("0x") && t[2..].chars().all(|c| c.is_ascii_hexdigit());
        monero || eth
    })
}

/// Статическая часть: имя, параметры запуска, путь. Считается один раз на процесс.
fn miner_static(name: &str, cmd: &str, exe: &str) -> (u32, Vec<String>) {
    let (n, c) = (name.to_lowercase(), cmd.to_lowercase());
    let mut s = 0;
    let mut why = vec![];
    if KNOWN_MINERS.iter().any(|m| n.contains(m)) {
        s += 100;
        why.push("Имя совпадает с известным майнером".to_string());
    }
    if POOLS.iter().any(|p| c.contains(p)) {
        s += 70;
        why.push("В параметрах адрес майнинг-пула".to_string());
    }
    if CMD_MARKERS.iter().any(|m| c.contains(m)) {
        s += 60;
        why.push("Параметры майнинга (stratum / algo / donate-level)".to_string());
    }
    if has_wallet(cmd) {
        s += 60;
        why.push("В параметрах адрес криптокошелька".to_string());
    }
    if MINER_PORTS.iter().any(|p| c.contains(p)) {
        s += 15;
        why.push("Порт, типичный для майнинг-пулов".to_string());
    }
    let _ = exe;
    (s, why)
}

// ───────────── антивирус: уровни и проверки ─────────────
#[derive(Clone, Copy, PartialEq, PartialOrd)]
enum Level {
    Clean,
    Info,
    Susp,
    Threat,
}

fn lev(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut cur = vec![i];
        for j in 1..=b.len() {
            let c = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            cur.push((prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + c));
        }
        prev = cur;
    }
    prev[b.len()]
}

fn up(l: Level, t: &str, lv: &mut Level, why: &mut Vec<String>) {
    if l > *lv {
        *lv = l;
    }
    why.push(t.to_string());
}

/// Проверка по имени и пути запуска.
fn av_static(name: &str, exe: &str) -> (Level, Vec<String>) {
    let (n, e) = (name.to_lowercase(), exe.to_lowercase());
    let mut lv = Level::Clean;
    let mut why = vec![];
    if HACK_TOOLS.iter().any(|h| n.contains(h)) || HACK_EXACT.contains(&n.as_str()) {
        up(Level::Threat, "Известный хакерский инструмент / троян", &mut lv, &mut why);
    }
    if FAKE_SYS.contains(&n.as_str()) && e.contains('\\') && !e.contains("\\windows\\") {
        up(Level::Threat, "Притворяется системным процессом, но лежит вне папки Windows", &mut lv, &mut why);
    }
    if !FAKE_SYS.contains(&n.as_str()) && n.len() >= 6 && n.ends_with(".exe") {
        for t in FAKE_SYS.iter().chain(["explorer.exe"].iter()) {
            if n != *t && lev(&n, t) <= 1 {
                up(Level::Susp, &format!("Имя почти совпадает с системным «{t}» (подмена одной буквой)"), &mut lv, &mut why);
                break;
            }
        }
    }
    if is_temp(&e) {
        up(Level::Susp, "Запущен из временной папки или AppData\\Roaming", &mut lv, &mut why);
    }
    if e.ends_with("(deleted)") && !e.contains("memfd:") {
        up(Level::Susp, "Файл удалён с диска, но процесс продолжает работать", &mut lv, &mut why);
    }
    for ext in [".pdf.exe", ".doc.exe", ".docx.exe", ".jpg.exe", ".png.exe", ".txt.exe", ".xls.exe"] {
        if n.ends_with(ext) {
            up(Level::Susp, "Двойное расширение (маскировка под документ)", &mut lv, &mut why);
        }
    }
    if e.contains("\\downloads\\") || e.contains("/downloads/") {
        up(Level::Info, "Запущен прямо из папки «Загрузки»", &mut lv, &mut why);
    }
    if e.contains("\\programdata\\") || e.contains("\\users\\public\\") || e.contains("/var/tmp/") {
        up(Level::Info, "Запущен из общедоступной папки, куда пишут все пользователи", &mut lv, &mut why);
    }
    let stem: String = n.chars().take_while(|c| *c != '.').collect();
    if n.ends_with(".exe") && stem.chars().count() >= 12 && stem.chars().all(|c| c.is_alphanumeric()) {
        let vowels = stem.chars().filter(|c| "aeiouаеёиоуыэюя".contains(*c)).count();
        let hex = stem.chars().all(|c| c.is_ascii_hexdigit());
        if hex || (vowels as f32 / stem.chars().count() as f32) < 0.2 {
            up(Level::Info, "Имя похоже на случайный набор символов", &mut lv, &mut why);
        }
    }
    (lv, why)
}

/// Проверка командной строки и родителя (приёмы malware: LOLBin, макросы, скрытый PowerShell).
fn cmd_check(name: &str, cmd: &str, parent: &str) -> Vec<(Level, String)> {
    let (n, c, p) = (name.to_lowercase(), cmd.to_lowercase(), parent.to_lowercase());
    let mut v = vec![];
    if n == "powershell.exe" || n == "pwsh.exe" || n == "powershell" || n == "pwsh" {
        let dl = c.contains("downloadstring") || c.contains("downloadfile") || c.contains("invoke-webrequest") || c.contains("net.webclient");
        let iex = c.contains("iex ") || c.contains("iex(") || c.contains("invoke-expression");
        let enc = c.contains("-enc ") || c.contains("-encodedcommand") || c.contains("frombase64string");
        let hidden = c.contains("-w hidden") || c.contains("-windowstyle hidden") || c.contains("-nop");
        if dl && iex {
            v.push((Level::Threat, "PowerShell скачивает и сразу выполняет код (download + iex)".to_string()));
        } else if enc || (hidden && c.contains("bypass")) {
            v.push((Level::Susp, "PowerShell с закодированной или скрытой командой".to_string()));
        }
    }
    if (n == "mshta.exe" || n == "wscript.exe" || n == "cscript.exe") && c.contains("http") {
        v.push((Level::Susp, "Скрипт-хост загружает код из интернета".to_string()));
    }
    if n == "regsvr32.exe" && (c.contains("scrobj") || c.contains("http")) {
        v.push((Level::Threat, "regsvr32 запускает удалённый скрипт (приём Squiblydoo)".to_string()));
    }
    if n == "rundll32.exe" && (c.contains("javascript:") || c.contains("mshtml")) {
        v.push((Level::Threat, "rundll32 выполняет JavaScript".to_string()));
    }
    if n == "certutil.exe" && (c.contains("-urlcache") || c.contains("-decode")) {
        v.push((Level::Susp, "certutil используется для загрузки/декодирования файлов".to_string()));
    }
    if n == "bitsadmin.exe" && c.contains("/transfer") {
        v.push((Level::Susp, "bitsadmin скачивает файл в фоне".to_string()));
    }
    if SHELLS.contains(&n.as_str()) && OFFICE.iter().any(|o| p.starts_with(o)) {
        v.push((Level::Susp, format!("Офисная программа «{parent}» запустила оболочку (типично для макро-вирусов)")));
    }
    v
}

// ───────────── SHA-256 (без внешних библиотек) ─────────────
const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    blen: usize,
    total: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self { h: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19], buf: [0; 64], blen: 0, total: 0 }
    }
    fn block(h: &mut [u32; 8], b: &[u8]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut v = *h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K256[i]).wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v[7] = v[6];
            v[6] = v[5];
            v[5] = v[4];
            v[4] = v[3].wrapping_add(t1);
            v[3] = v[2];
            v[2] = v[1];
            v[1] = v[0];
            v[0] = t1.wrapping_add(t2);
        }
        for i in 0..8 {
            h[i] = h[i].wrapping_add(v[i]);
        }
    }
    fn update(&mut self, mut data: &[u8]) {
        self.total += data.len() as u64;
        if self.blen > 0 {
            let take = (64 - self.blen).min(data.len());
            self.buf[self.blen..self.blen + take].copy_from_slice(&data[..take]);
            self.blen += take;
            data = &data[take..];
            if self.blen == 64 {
                let b = self.buf;
                Self::block(&mut self.h, &b);
                self.blen = 0;
            }
        }
        while data.len() >= 64 {
            Self::block(&mut self.h, &data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.blen = data.len();
        }
    }
    fn finish(mut self) -> String {
        let bits = self.total * 8;
        let mut pad = vec![0x80u8];
        while (self.blen + pad.len()) % 64 != 56 {
            pad.push(0);
        }
        pad.extend_from_slice(&bits.to_be_bytes());
        let total = self.total;
        self.update(&pad);
        self.total = total;
        self.h.iter().map(|x| format!("{x:08x}")).collect()
    }
}

fn entropy(counts: &[u64; 256], n: u64) -> f32 {
    if n == 0 {
        return 0.0;
    }
    counts.iter().filter(|&&c| c > 0).map(|&c| {
        let p = c as f64 / n as f64;
        -p * p.log2()
    }).sum::<f64>() as f32
}

#[derive(Clone)]
struct FileInfo {
    size: u64,
    mz: bool,
    entropy: f32,
    sha: Option<String>,
}

/// Читает файл за один проход: заголовок, энтропия первых 2 МБ и SHA-256 (для файлов до 64 МБ).
fn inspect_file(path: &str) -> Option<FileInfo> {
    let mut f = std::fs::File::open(path).ok()?;
    let size = f.metadata().ok()?.len();
    let hash_it = size <= 64 * 1024 * 1024;
    let mut sha = Sha256::new();
    let mut counts = [0u64; 256];
    let mut buf = vec![0u8; 64 * 1024];
    let (mut total, mut mz) = (0u64, false);
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        if total == 0 {
            mz = n >= 2 && buf[0] == b'M' && buf[1] == b'Z';
        }
        if total < 2 * 1024 * 1024 {
            for &b in &buf[..n] {
                counts[b as usize] += 1;
            }
        }
        if hash_it {
            sha.update(&buf[..n]);
        }
        total += n as u64;
        if !hash_it && total >= 2 * 1024 * 1024 {
            break;
        }
    }
    let ent = entropy(&counts, total.min(2 * 1024 * 1024).max(1).min(total));
    Some(FileInfo { size, mz, entropy: ent, sha: if hash_it { Some(sha.finish()) } else { None } })
}

#[derive(Clone)]
struct Snap {
    pid: u32,
    name: String,
    exe: String,
    cmd: String,
    parent: String,
    score: u32,
    reasons: Vec<String>,
}

struct ScanItem {
    pid: u32,
    name: String,
    level: Level,
    reasons: Vec<String>,
    sha: Option<String>,
}

/// Полная проверка одного процесса (работает в фоновом потоке).
fn scan_snap(s: &Snap, bl: &BTreeSet<String>, bad: &HashSet<String>, deep: bool, cache: &mut HashMap<String, Option<FileInfo>>) -> ScanItem {
    let (mut lv, mut why) = av_static(&s.name, &s.exe);
    if bl_hit(bl, &s.name) {
        up(Level::Threat, "Находится в вашем чёрном списке", &mut lv, &mut why);
    }
    if s.score >= 80 {
        up(Level::Threat, "⛏ Признаки скрытого майнера", &mut lv, &mut why);
        why.extend(s.reasons.iter().cloned());
    } else if s.score >= 40 {
        up(Level::Susp, "Похоже на майнер", &mut lv, &mut why);
        why.extend(s.reasons.iter().cloned());
    }
    for (l, t) in cmd_check(&s.name, &s.cmd, &s.parent) {
        up(l, &t, &mut lv, &mut why);
    }
    let mut sha = None;
    if deep && !s.exe.is_empty() {
        if let Some(fi) = cache.entry(s.exe.clone()).or_insert_with(|| inspect_file(&s.exe)).clone() {
            if fi.size == 0 {
                up(Level::Susp, "Исполняемый файл пустой (0 байт)", &mut lv, &mut why);
            }
            if cfg!(windows) && s.name.to_lowercase().ends_with(".exe") && fi.size > 0 && !fi.mz {
                up(Level::Susp, "Файл .exe без корректного PE-заголовка (MZ)", &mut lv, &mut why);
            }
            if let Some(h) = &fi.sha {
                if bad.contains(h) {
                    up(Level::Threat, "SHA-256 файла совпал с базой вредоносных хэшей", &mut lv, &mut why);
                }
            }
            if fi.entropy > 7.6 {
                if is_temp(&s.exe.to_lowercase()) {
                    up(Level::Susp, &format!("Файл упакован/зашифрован (энтропия {:.2}) и лежит в temp/AppData", fi.entropy), &mut lv, &mut why);
                } else {
                    up(Level::Info, &format!("Высокая энтропия файла ({:.2}): упакован или зашифрован", fi.entropy), &mut lv, &mut why);
                }
            }
            sha = fi.sha;
        }
    }
    ScanItem { pid: s.pid, name: s.name.clone(), level: lv, reasons: why, sha }
}

// ───────────── настройки ─────────────
const ACCENTS: &[(&str, Color32)] = &[
    ("Бирюзовый", Color32::from_rgb(76, 201, 240)),
    ("Фиолетовый", Color32::from_rgb(179, 136, 255)),
    ("Зелёный", Color32::from_rgb(88, 214, 141)),
    ("Розовый", Color32::from_rgb(244, 114, 182)),
    ("Оранжевый", Color32::from_rgb(255, 176, 64)),
];

#[derive(Clone)]
struct Settings {
    accent: usize,
    anim: bool,
    anim_speed: f32,
    refresh_ms: u32,
    hist_len: usize,
    zoom: f32,
    on_top: bool,
    block_on: bool,
    auto_kill: bool,
    deep_scan: bool,
    scan_on_start: bool,
    hot_cpu: f32,
    hot_secs: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self { accent: 0, anim: true, anim_speed: 1.0, refresh_ms: 1000, hist_len: 60, zoom: 1.0, on_top: false, block_on: true, auto_kill: false, deep_scan: true, scan_on_start: false, hot_cpu: 40.0, hot_secs: 45 }
    }
}

impl Settings {
    fn set(&mut self, k: &str, v: &str) {
        let b = || v == "1";
        match k {
            "accent" => self.accent = v.parse().unwrap_or(0).min(ACCENTS.len() - 1),
            "anim" => self.anim = b(),
            "anim_speed" => self.anim_speed = v.parse().unwrap_or(1.0f32).clamp(0.4, 2.5),
            "refresh_ms" => self.refresh_ms = v.parse().unwrap_or(1000u32).clamp(500, 5000),
            "hist_len" => self.hist_len = v.parse().unwrap_or(60usize).clamp(20, 180),
            "zoom" => self.zoom = v.parse().unwrap_or(1.0f32).clamp(0.8, 1.6),
            "on_top" => self.on_top = b(),
            "block_on" => self.block_on = b(),
            "auto_kill" => self.auto_kill = b(),
            "deep_scan" => self.deep_scan = b(),
            "scan_on_start" => self.scan_on_start = b(),
            "hot_cpu" => self.hot_cpu = v.parse().unwrap_or(40.0f32).clamp(20.0, 95.0),
            "hot_secs" => self.hot_secs = v.parse().unwrap_or(45u32).clamp(10, 300),
            _ => {}
        }
    }
    fn lines(&self) -> String {
        let f = |b: bool| if b { 1 } else { 0 };
        format!(
            "S\taccent\t{}\nS\tanim\t{}\nS\tanim_speed\t{}\nS\trefresh_ms\t{}\nS\thist_len\t{}\nS\tzoom\t{}\nS\ton_top\t{}\nS\tblock_on\t{}\nS\tauto_kill\t{}\nS\tdeep_scan\t{}\nS\tscan_on_start\t{}\nS\thot_cpu\t{}\nS\thot_secs\t{}\n",
            self.accent, f(self.anim), self.anim_speed, self.refresh_ms, self.hist_len, self.zoom, f(self.on_top), f(self.block_on), f(self.auto_kill), f(self.deep_scan), f(self.scan_on_start), self.hot_cpu, self.hot_secs
        )
    }
}

// ───────────── система, проводник, замена диспетчера ─────────────
fn hidden(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd
}

fn reveal(path: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        return Command::new("explorer").raw_arg(format!("/select,\"{path}\"")).spawn().map(|_| ()).map_err(|e| e.to_string());
    }
    #[cfg(target_os = "macos")]
    {
        return Command::new("open").arg("-R").arg(path).spawn().map(|_| ()).map_err(|e| e.to_string());
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let dir = std::path::Path::new(path).parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("/"));
        return Command::new("xdg-open").arg(dir).spawn().map(|_| ()).map_err(|e| e.to_string());
    }
}

fn open_dir(dir: &std::path::Path) {
    #[cfg(windows)]
    let _ = Command::new("explorer").arg(dir).spawn();
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(dir).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = Command::new("xdg-open").arg(dir).spawn();
}

const IFEO: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\taskmgr.exe";

/// Что сейчас прописано как «отладчик» для taskmgr.exe (так Windows подменяет диспетчер).
fn hook_status() -> Option<String> {
    if !cfg!(windows) {
        return None;
    }
    let out = hidden(Command::new("reg").args(["query", IFEO, "/v", "Debugger"])).output().ok()?;
    let t = String::from_utf8_lossy(&out.stdout).to_string();
    t.lines().find(|l| l.contains("Debugger")).and_then(|l| l.split("REG_SZ").nth(1)).map(|s| s.trim().to_string())
}

fn hook_set(exe: &str) -> Result<(), String> {
    if !cfg!(windows) {
        return Err("Замена диспетчера работает только в Windows".into());
    }
    let out = hidden(Command::new("reg").args(["add", IFEO, "/v", "Debugger", "/t", "REG_SZ", "/d", &format!("\"{exe}\""), "/f"])).output().map_err(|e| e.to_string())?;
    if out.status.success() { Ok(()) } else { Err("Отказано в доступе — запустите диспетчер от имени администратора".into()) }
}

fn hook_remove() -> Result<(), String> {
    if !cfg!(windows) {
        return Err("Замена диспетчера работает только в Windows".into());
    }
    let out = hidden(Command::new("reg").args(["delete", IFEO, "/v", "Debugger", "/f"])).output().map_err(|e| e.to_string())?;
    if out.status.success() { Ok(()) } else { Err("Не удалось удалить (нужны права администратора или замена не включена)".into()) }
}

fn elevate() -> bool {
    if !cfg!(windows) {
        return false;
    }
    let Ok(exe) = std::env::current_exe() else { return false };
    let cmd = format!("Start-Process -FilePath '{}' -Verb RunAs", exe.display());
    hidden(Command::new("powershell").args(["-NoProfile", "-Command", &cmd])).spawn().is_ok()
}

fn cfg_dir() -> PathBuf {
    let base = std::env::var_os("APPDATA").or_else(|| std::env::var_os("HOME")).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    base
}

fn cfg_path() -> PathBuf {
    cfg_dir().join("lite_taskmgr.cfg")
}

fn hashes_path() -> PathBuf {
    cfg_dir().join("lite_taskmgr_hashes.txt")
}

fn load_hashes() -> HashSet<String> {
    let mut s: HashSet<String> = HashSet::new();
    s.insert(EICAR_SHA256.to_string());
    if let Ok(t) = std::fs::read_to_string(hashes_path()) {
        for l in t.lines() {
            let l = l.split('#').next().unwrap_or("").trim().to_lowercase();
            if l.len() == 64 && l.chars().all(|c| c.is_ascii_hexdigit()) {
                s.insert(l);
            }
        }
    }
    s
}

struct DiskI {
    name: String,
    mount: String,
    fs: String,
    kind: String,
    total: u64,
    free: u64,
    removable: bool,
}

struct SysI {
    os: String,
    host: String,
    kernel: String,
    uptime: u64,
    cpu_brand: String,
    cpu_vendor: String,
    mhz: u64,
    phys: usize,
    logical: usize,
    swap_t: u64,
    swap_u: u64,
    disks: Vec<DiskI>,
    nets: Vec<(String, String, u64, u64)>,
    temps: Vec<(String, f32)>,
    procs: usize,
}

fn gather(sys: &System, nets: &Networks) -> SysI {
    let cpu0 = sys.cpus().first();
    let disks = Disks::new_with_refreshed_list();
    let comps = Components::new_with_refreshed_list();
    let mut dl: Vec<DiskI> = disks
        .list()
        .iter()
        .map(|d| DiskI {
            name: d.name().to_string_lossy().to_string(),
            mount: d.mount_point().display().to_string(),
            fs: d.file_system().to_string_lossy().to_string(),
            kind: match d.kind() { sysinfo::DiskKind::SSD => "SSD".to_string(), sysinfo::DiskKind::HDD => "HDD".to_string(), _ => "диск".to_string() },
            total: d.total_space(),
            free: d.available_space(),
            removable: d.is_removable(),
        })
        .filter(|d| d.total > 0 && !(d.fs.starts_with("fuse") || d.fs == "tmpfs" || d.fs == "squashfs" || d.fs == "overlay" || d.fs == "devtmpfs"))
        .collect();
    dl.sort_by(|a, b| a.mount.cmp(&b.mount));
    let mut nl: Vec<(String, String, u64, u64)> = nets.iter().map(|(n, d)| (n.clone(), d.mac_address().to_string(), d.total_received(), d.total_transmitted())).collect();
    nl.sort();
    SysI {
        os: System::long_os_version().or_else(System::name).unwrap_or_else(|| "неизвестно".into()),
        host: System::host_name().unwrap_or_else(|| "—".into()),
        kernel: System::kernel_version().unwrap_or_else(|| "—".into()),
        uptime: System::uptime(),
        cpu_brand: cpu0.map(|c| c.brand().trim().to_string()).unwrap_or_default(),
        cpu_vendor: cpu0.map(|c| c.vendor_id().to_string()).unwrap_or_default(),
        mhz: cpu0.map(|c| c.frequency()).unwrap_or(0),
        phys: sys.physical_core_count().unwrap_or(0),
        logical: sys.cpus().len(),
        swap_t: sys.total_swap(),
        swap_u: sys.used_swap(),
        disks: dl,
        nets: nl,
        temps: comps.list().iter().map(|c| (c.label().to_string(), c.temperature())).filter(|t| t.1 > 0.0).collect(),
        procs: sys.processes().len(),
    }
}

/// Видеокарта и модель ПК: узнаём один раз в фоне системной командой.
fn probe_hardware() -> (String, String) {
    #[cfg(windows)]
    {
        let script = "(Get-CimInstance Win32_VideoController).Name -join '; '; '---'; $c = Get-CimInstance Win32_ComputerSystem; $c.Manufacturer + ' ' + $c.Model";
        if let Ok(o) = hidden(Command::new("powershell").args(["-NoProfile", "-Command", script])).output() {
            let t = String::from_utf8_lossy(&o.stdout).to_string();
            let mut it = t.split("---");
            let gpu = it.next().unwrap_or("").trim().to_string();
            let model = it.next().unwrap_or("").trim().to_string();
            return (gpu, model);
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let gpu = Command::new("sh").args(["-c", "lspci 2>/dev/null | grep -iE 'vga|3d|display' | sed 's/.*: //' | paste -sd ';'"]).output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
        let model = std::fs::read_to_string("/sys/devices/virtual/dmi/id/product_name").unwrap_or_default().trim().to_string();
        return (gpu, model);
    }
    #[allow(unreachable_code)]
    (String::new(), String::new())
}

// ───────────── данные ─────────────
#[derive(Clone)]
struct Row {
    pid: u32,
    name: String,
    cpu: f32,
    mem: u64,
    score: u32,
    hot: u32,
}

#[derive(PartialEq, Clone, Copy)]
enum SortBy {
    Cpu,
    Mem,
    Name,
    Pid,
}

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Main,
    Watch,
    Black,
    Av,
    Sys,
    Settings,
}

enum Action {
    Kill(u32),
    Pin(u32, bool),
    Black(String),
    Unblack(String),
    AskCrit(String, bool),
    Scan,
    Reveal(u32),
    CopyPath(u32),
    HookOn,
    HookOff,
    HookCheck,
    Elevate,
}

struct Confirm {
    name: String,
    make_crit: bool,
    step: u8,
}

struct ScanMsg {
    idx: usize,
    item: ScanItem,
}

struct ScanState {
    total: usize,
    idx: usize,
    clean: usize,
    items: Vec<ScanItem>,
    started: Instant,
    deep: bool,
    rx: mpsc::Receiver<ScanMsg>,
}

struct Report {
    total: usize,
    clean: usize,
    items: Vec<ScanItem>,
    secs: f32,
    deep: bool,
}

struct Detail {
    name: String,
    pid: u32,
    parent: String,
    exe: String,
    cwd: String,
    cmd: String,
    status: String,
    run: String,
    cpu: f32,
    mem: u64,
    virt: u64,
    read: u64,
    write: u64,
}

struct App {
    sys: System,
    nets: Networks,
    last: Instant,
    cores: f32,
    self_pid: u32,
    ctx: Option<egui::Context>,
    cfg: Settings,

    cpu_hist: VecDeque<f32>,
    ram_hist: VecDeque<f32>,
    net_hist: VecDeque<f32>,
    cpu: f32,
    ram: f32,
    ram_used: u64,
    ram_total: u64,
    net_speed: f64,
    net_peak: f64,

    rows: Vec<Row>,
    hot: HashMap<u32, u32>,
    stat: HashMap<u32, (u32, Vec<String>, bool)>,
    names: Vec<String>,

    critical: HashSet<String>,
    blacklist: BTreeSet<String>,
    blocked: u32,
    blocked_log: VecDeque<String>,

    watch_pid: Option<u32>,
    watch_pinned: bool,
    watch_cpu: VecDeque<f32>,
    watch_ram: VecDeque<f32>,

    tab: Tab,
    tab_since: Instant,
    filter: String,
    sort: SortBy,
    desc: bool,
    toast: Option<(String, Instant)>,
    confirm: Option<Confirm>,
    show_add: bool,
    add_input: String,
    bl_input: String,
    bl_filter: String,
    crit_input: String,
    scan: Option<ScanState>,
    report: Option<Report>,
    bad_hashes: HashSet<String>,
    boot_scan_done: bool,

    copy: Option<String>,
    hook: Option<String>,
    hook_checked: bool,
    reset_armed: bool,
    sysi: Option<(Instant, SysI)>,
    hw: Arc<Mutex<Option<(String, String)>>>,
    applied_zoom: f32,
    applied_top: bool,
    applied_accent: usize,
}

// ───────────── утилиты ─────────────
fn push(v: &mut VecDeque<f32>, x: f32, len: usize) {
    while v.len() >= len.max(2) {
        v.pop_front();
    }
    v.push_back(x);
}

fn fmt_bytes(b: u64) -> String {
    let b = b as f64;
    if b >= 1099511627776.0 {
        format!("{:.2} ТБ", b / 1099511627776.0)
    } else if b >= 1073741824.0 {
        format!("{:.2} ГБ", b / 1073741824.0)
    } else if b >= 1048576.0 {
        format!("{:.0} МБ", b / 1048576.0)
    } else {
        format!("{:.0} КБ", b / 1024.0)
    }
}

fn fmt_speed(bps: f64) -> String {
    let bits = bps * 8.0;
    if bits >= 1e6 {
        format!("{:.1} Мбит/с", bits / 1e6)
    } else {
        format!("{:.0} Кбит/с", bits / 1e3)
    }
}

fn fmt_dur(s: u64) -> String {
    let (d, h, m) = (s / 86400, s % 86400 / 3600, s % 3600 / 60);
    if d > 0 {
        format!("{d} д {h} ч {m} мин")
    } else if h > 0 {
        format!("{h} ч {m} мин")
    } else {
        format!("{m} мин {} с", s % 60)
    }
}

fn is_crit(set: &HashSet<String>, name: &str) -> bool {
    set.contains(&name.to_lowercase())
}

fn bl_hit(set: &BTreeSet<String>, name: &str) -> bool {
    let l = name.to_lowercase();
    set.contains(&l) || l.strip_suffix(".exe").map_or(false, |s| set.contains(s))
}

fn name_color(name: &str) -> Color32 {
    let pal = [C_CPU, C_RAM, C_NET, C_OK, C_WARN, C_PINK];
    pal[name.bytes().map(|b| b as usize).sum::<usize>() % pal.len()]
}

// ───────────── виджеты ─────────────
fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::none()
        .fill(CARD)
        .rounding(14.0)
        .inner_margin(egui::Margin::same(14.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

fn cell<R>(ui: &mut egui::Ui, w: f32, h: f32, f: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.allocate_ui_with_layout(Vec2::new(w, h), Layout::left_to_right(Align::Center), |ui| {
        ui.set_clip_rect(ui.max_rect().intersect(ui.clip_rect()));
        ui.set_min_size(Vec2::new(w, h));
        f(ui)
    })
    .inner
}

fn chip_a(ui: &mut egui::Ui, text: &str, color: Color32, fill: f32) {
    let galley = ui.painter().layout_no_wrap(text.to_string(), FontId::proportional(12.5), color);
    let size = galley.size() + Vec2::new(18.0, 6.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    ui.painter().rect_filled(rect, 10.0, color.gamma_multiply(fill));
    ui.painter().galley(rect.min + Vec2::new(9.0, 3.0), galley, color);
}

fn chip(ui: &mut egui::Ui, text: &str, color: Color32) {
    chip_a(ui, text, color, 0.18);
}

fn avatar(ui: &mut egui::Ui, name: &str, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(32.0), Sense::hover());
    let p = ui.painter();
    p.circle_filled(rect.center(), 16.0, color.gamma_multiply(0.22));
    let ch = name.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_default();
    p.text(rect.center(), Align2::CENTER_CENTER, ch, FontId::proportional(15.0), color);
}

fn bar_cell(ui: &mut egui::Ui, frac: f32, color: Color32, w: f32, text: &str) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w - 10.0, 20.0), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, 6.0, CARD_HI);
    let f = frac.clamp(0.0, 1.0);
    if f > 0.01 {
        let col = if f > 0.85 { C_BAD } else { color };
        p.rect_filled(Rect::from_min_size(rect.min, Vec2::new(rect.width() * f, rect.height())), 6.0, col.gamma_multiply(0.55));
    }
    p.text(rect.left_center() + Vec2::new(8.0, 0.0), Align2::LEFT_CENTER, text, FontId::proportional(12.0), Color32::WHITE);
}

fn wide_bar(ui: &mut egui::Ui, frac: f32, color: Color32, text: &str) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 20.0), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, 6.0, CARD_HI);
    let f = frac.clamp(0.0, 1.0);
    if f > 0.01 {
        let col = if f > 0.9 { C_BAD } else if f > 0.75 { C_WARN } else { color };
        p.rect_filled(Rect::from_min_size(rect.min, Vec2::new(rect.width() * f, rect.height())), 6.0, col.gamma_multiply(0.6));
    }
    p.text(rect.left_center() + Vec2::new(8.0, 0.0), Align2::LEFT_CENTER, text, FontId::proportional(12.0), Color32::WHITE);
}

fn sparkline(ui: &mut egui::Ui, data: &VecDeque<f32>, color: Color32, h: f32, len: usize) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), h), Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, 6.0, CARD_HI);
    if data.len() < 2 {
        return;
    }
    let step = rect.width() / (len.max(2) as f32 - 1.0);
    let x0 = rect.right() - step * (data.len() as f32 - 1.0);
    let pts: Vec<Pos2> = data
        .iter()
        .enumerate()
        .map(|(i, v)| Pos2::new(x0 + i as f32 * step, rect.bottom() - 3.0 - (v.clamp(0.0, 100.0) / 100.0) * (h - 6.0)))
        .collect();
    let mut fill = pts.clone();
    fill.push(Pos2::new(pts[pts.len() - 1].x, rect.bottom()));
    fill.push(Pos2::new(pts[0].x, rect.bottom()));
    p.add(Shape::convex_polygon(fill, color.gamma_multiply(0.18), Stroke::NONE));
    p.add(Shape::line(pts, Stroke::new(2.0, color)));
}

/// Кольцо с плавной анимацией значения. dur = 0 → без анимации.
fn ring(ui: &mut egui::Ui, id: &str, frac: f32, color: Color32, big: &str, dur: f32) {
    let f = ui.ctx().animate_value_with_time(Id::new(id), frac.clamp(0.0, 1.0), dur);
    let size = 110.0;
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let p = ui.painter_at(rect);
    let c = rect.center();
    let r = size / 2.0 - 8.0;
    let arc = |t: f32| -> Vec<Pos2> {
        (0..=48)
            .map(|i| {
                let a = (135.0 + 270.0 * t * i as f32 / 48.0).to_radians();
                Pos2::new(c.x + r * a.cos(), c.y + r * a.sin())
            })
            .collect()
    };
    p.add(Shape::line(arc(1.0), Stroke::new(9.0, CARD_HI)));
    if f > 0.005 {
        let col = if f > 0.9 { C_BAD } else if f > 0.75 { C_WARN } else { color };
        p.add(Shape::line(arc(f), Stroke::new(9.0, col)));
    }
    p.text(c, Align2::CENTER_CENTER, big, FontId::proportional(22.0), Color32::WHITE);
}

#[allow(clippy::too_many_arguments)]
fn metric_card(ui: &mut egui::Ui, title: &str, color: Color32, frac: f32, big: &str, sub: &str, hist: &VecDeque<f32>, len: usize, dur: f32) {
    card(ui, |ui| {
        ui.label(RichText::new(title).color(color).strong().size(15.0));
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ring(ui, title, frac, color, big, dur);
            ui.vertical(|ui| {
                ui.add_space(26.0);
                ui.label(RichText::new(sub).color(TEXT_DIM).size(13.0));
            });
        });
        ui.add_space(6.0);
        sparkline(ui, hist, color, 44.0, len);
    });
}

fn line_kv(ui: &mut egui::Ui, icon: &str, color: Color32, name: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(icon).color(color).strong());
        ui.label(RichText::new(name).strong());
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(RichText::new(value).color(color).strong());
        });
    });
}

fn kv_row(ui: &mut egui::Ui, k: &str, v: &str) {
    ui.label(RichText::new(k).color(TEXT_DIM));
    ui.add(egui::Label::new(v).wrap(true));
    ui.end_row();
}

/// Меню правой кнопки мыши для процесса.
fn proc_menu(ui: &mut egui::Ui, pid: u32, name: &str, crit: bool, self_pid: u32, actions: &mut Vec<Action>) {
    ui.set_min_width(230.0);
    ui.label(RichText::new(name).strong().color(TEXT_DIM));
    ui.separator();
    if ui.button("👁  Следить за процессом").clicked() {
        actions.push(Action::Pin(pid, true));
        ui.close_menu();
    }
    if ui.button("📂  Открыть в проводнике").clicked() {
        actions.push(Action::Reveal(pid));
        ui.close_menu();
    }
    if ui.button("📋  Копировать путь").clicked() {
        actions.push(Action::CopyPath(pid));
        ui.close_menu();
    }
    ui.separator();
    let lbl = if crit { "🔓  Сделать не критичным" } else { "🔒  Сделать критичным" };
    if ui.button(lbl).clicked() {
        actions.push(Action::AskCrit(name.to_lowercase(), !crit));
        ui.close_menu();
    }
    let can = !crit && pid != self_pid;
    if ui.add_enabled(can, egui::Button::new("⛔  В чёрный список")).clicked() {
        actions.push(Action::Black(name.to_string()));
        ui.close_menu();
    }
    if ui.add_enabled(can, egui::Button::new(RichText::new("✖  Закрыть процесс").color(C_BAD))).clicked() {
        actions.push(Action::Kill(pid));
        ui.close_menu();
    }
}

fn lerp_col(a: Color32, b: Color32, t: f32) -> Color32 {
    let m = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t.clamp(0.0, 1.0)).round() as u8;
    Color32::from_rgb(m(a.r(), b.r()), m(a.g(), b.g()), m(a.b(), b.b()))
}

fn apply_visuals(ctx: &egui::Context, accent: Color32) {
    let mut v = egui::Visuals::dark();
    v.panel_fill = BG;
    v.window_rounding = 14.0.into();
    v.window_fill = CARD;
    v.widgets.inactive.rounding = 8.0.into();
    v.widgets.hovered.rounding = 8.0.into();
    v.widgets.active.rounding = 8.0.into();
    v.selection.bg_fill = accent.gamma_multiply(0.5);
    v.hyperlink_color = accent;
    ctx.set_visuals(v);
}

// ───────────── логика ─────────────
impl App {
    fn new() -> Self {
        let mut sys = System::new(); // не new_all(): не грузим лишнее, экономим память
        sys.refresh_cpu();
        sys.refresh_memory();
        sys.refresh_processes();
        let hw = Arc::new(Mutex::new(None::<(String, String)>));
        let hw2 = hw.clone();
        std::thread::spawn(move || {
            let r = probe_hardware();
            if let Ok(mut g) = hw2.lock() {
                *g = Some(r);
            }
        });
        let mut app = Self {
            cores: sys.cpus().len().max(1) as f32,
            sys,
            nets: Networks::new_with_refreshed_list(),
            last: Instant::now() - Duration::from_secs(5),
            self_pid: std::process::id(),
            ctx: None,
            cfg: Settings::default(),
            cpu_hist: VecDeque::new(),
            ram_hist: VecDeque::new(),
            net_hist: VecDeque::new(),
            cpu: 0.0,
            ram: 0.0,
            ram_used: 0,
            ram_total: 1,
            net_speed: 0.0,
            net_peak: 1_000_000.0,
            rows: vec![],
            hot: HashMap::new(),
            stat: HashMap::new(),
            names: vec![],
            critical: DEFAULT_CRITICAL.iter().map(|s| s.to_string()).collect(),
            blacklist: BTreeSet::new(),
            blocked: 0,
            blocked_log: VecDeque::new(),
            watch_pid: None,
            watch_pinned: false,
            watch_cpu: VecDeque::new(),
            watch_ram: VecDeque::new(),
            tab: Tab::Main,
            tab_since: Instant::now(),
            filter: String::new(),
            sort: SortBy::Cpu,
            desc: true,
            toast: None,
            confirm: None,
            show_add: false,
            add_input: String::new(),
            bl_input: String::new(),
            bl_filter: String::new(),
            crit_input: String::new(),
            scan: None,
            report: None,
            bad_hashes: HashSet::new(),
            boot_scan_done: false,
            copy: None,
            hook: None,
            hook_checked: false,
            reset_armed: false,
            sysi: None,
            hw,
            applied_zoom: 1.0,
            applied_top: false,
            applied_accent: usize::MAX,
        };
        app.load();
        app
    }

    fn accent(&self) -> Color32 {
        ACCENTS[self.cfg.accent.min(ACCENTS.len() - 1)].1
    }

    /// Длительность анимации с учётом настроек (0 = анимации выключены).
    fn adur(&self, base: f32) -> f32 {
        if self.cfg.anim { base / self.cfg.anim_speed } else { 0.0 }
    }

    fn load(&mut self) {
        if let Ok(t) = std::fs::read_to_string(cfg_path()) {
            let mut crit = HashSet::new();
            for l in t.lines() {
                match l.split_once('\t') {
                    Some(("B", n)) => {
                        self.blacklist.insert(n.to_string());
                    }
                    Some(("C", n)) => {
                        crit.insert(n.to_string());
                    }
                    Some(("S", kv)) => {
                        if let Some((k, v)) = kv.split_once('\t') {
                            self.cfg.set(k, v);
                        }
                    }
                    _ => {}
                }
            }
            if t.starts_with("v1") {
                self.critical = crit;
            }
        }
    }

    fn save(&self) {
        let mut s = String::from("v1\n");
        for n in &self.blacklist {
            s += &format!("B\t{n}\n");
        }
        for n in &self.critical {
            s += &format!("C\t{n}\n");
        }
        s += &self.cfg.lines();
        let _ = std::fs::write(cfg_path(), s);
    }

    fn say(&mut self, m: impl Into<String>) {
        self.toast = Some((m.into(), Instant::now()));
    }

    fn refresh(&mut self) {
        let dt = self.last.elapsed().as_secs_f64().clamp(0.2, 10.0);
        let dts = (dt.round() as u32).max(1);
        self.last = Instant::now();
        self.sys.refresh_cpu();
        self.sys.refresh_memory();
        self.sys.refresh_processes();
        self.nets.refresh();

        let hl = self.cfg.hist_len;
        self.cpu = self.sys.global_cpu_info().cpu_usage();
        self.ram_total = self.sys.total_memory().max(1);
        self.ram_used = self.sys.used_memory();
        self.ram = self.ram_used as f32 / self.ram_total as f32 * 100.0;

        let bytes: u64 = self.nets.iter().filter(|(n, _)| *n != "lo" && !n.starts_with("lo0")).map(|(_, d)| d.received() + d.transmitted()).sum();
        self.net_speed = bytes as f64 / dt;
        self.net_peak = self.net_peak.max(self.net_speed).max(1_000_000.0);
        push(&mut self.cpu_hist, self.cpu, hl);
        push(&mut self.ram_hist, self.ram, hl);
        push(&mut self.net_hist, (self.net_speed / self.net_peak * 100.0) as f32, hl);

        let mut rows = std::mem::take(&mut self.rows);
        rows.clear();
        let mut alive = HashSet::new();
        let mut to_kill: Vec<(u32, String, bool)> = vec![];
        let mut names = BTreeSet::new();
        for (pid, p) in self.sys.processes() {
            let id = pid.as_u32();
            if id == 0 {
                continue;
            }
            let name = p.name();
            let cpu = p.cpu_usage() / self.cores;
            alive.insert(id);
            let h = self.hot.entry(id).or_insert(0);
            if cpu >= self.cfg.hot_cpu {
                *h += dts;
            } else {
                *h = 0;
            }
            let hot = *h;
            let st = self.stat.entry(id).or_insert_with(|| {
                let exe = p.exe().map(|e| e.display().to_string()).unwrap_or_default().to_lowercase();
                let (s, r) = miner_static(name, &p.cmd().join(" "), &exe);
                (s, r, is_temp(&exe))
            });
            let mut score = st.0;
            if st.2 && cpu > 15.0 {
                score += 25;
            }
            if hot >= self.cfg.hot_secs {
                score += 30;
            }
            if id != self.self_pid && !is_crit(&self.critical, name) {
                if self.cfg.block_on && !self.blacklist.is_empty() && bl_hit(&self.blacklist, name) {
                    to_kill.push((id, name.to_string(), false));
                } else if self.cfg.auto_kill && score >= 80 {
                    to_kill.push((id, name.to_string(), true));
                }
            }
            names.insert(name.to_string());
            rows.push(Row { pid: id, name: name.to_string(), cpu, mem: p.memory(), score, hot });
        }
        self.hot.retain(|k, _| alive.contains(k));
        self.stat.retain(|k, _| alive.contains(k));
        self.rows = rows;
        self.names = names.into_iter().collect();

        for (id, n, miner) in to_kill {
            if self.sys.process(Pid::from_u32(id)).map(|p| p.kill()).unwrap_or(false) {
                self.blocked += 1;
                if self.blocked_log.len() >= 8 {
                    self.blocked_log.pop_front();
                }
                self.blocked_log.push_back(if miner { format!("⛏ майнер {n} (PID {id}) остановлен") } else { format!("⛔ {n} (PID {id}) заблокирован") });
            }
        }

        let gone = self.watch_pid.map_or(true, |p| !alive.contains(&p));
        if gone || !self.watch_pinned {
            let best = self
                .rows
                .iter()
                .filter(|r| r.pid != self.self_pid)
                .max_by(|a, b| (a.cpu * 10.0 + a.mem as f32 / 1e8).partial_cmp(&(b.cpu * 10.0 + b.mem as f32 / 1e8)).unwrap_or(std::cmp::Ordering::Equal))
                .map(|r| r.pid);
            if best != self.watch_pid {
                self.watch_cpu.clear();
                self.watch_ram.clear();
            }
            self.watch_pid = best;
            self.watch_pinned = false;
        }
        if let Some(r) = self.rows.iter().find(|r| Some(r.pid) == self.watch_pid) {
            push(&mut self.watch_cpu, r.cpu, hl);
            push(&mut self.watch_ram, r.mem as f32 / self.ram_total as f32 * 100.0, hl);
        }
    }

    fn reasons_for(&self, r: &Row) -> Vec<String> {
        let mut v = self.stat.get(&r.pid).map(|s| s.1.clone()).unwrap_or_default();
        if self.stat.get(&r.pid).map_or(false, |s| s.2) && r.cpu > 15.0 {
            v.push("Запущен из temp/AppData и заметно грузит CPU".into());
        }
        if r.hot >= self.cfg.hot_secs {
            v.push(format!("Держит нагрузку CPU выше {:.0}% уже {} с", self.cfg.hot_cpu, r.hot));
        }
        v
    }

    fn exe_of(&self, pid: u32) -> String {
        self.sys.process(Pid::from_u32(pid)).and_then(|p| p.exe().map(|e| e.display().to_string())).unwrap_or_default()
    }

    fn detail(&self, pid: u32) -> Option<Detail> {
        let p = self.sys.process(Pid::from_u32(pid))?;
        let parent = p.parent().and_then(|pp| self.sys.process(pp).map(|x| format!("{} (PID {})", x.name(), pp.as_u32()))).unwrap_or_else(|| "—".into());
        let du = p.disk_usage();
        let mut cmd = p.cmd().join(" ");
        if cmd.len() > 600 {
            cmd = cmd.chars().take(600).collect();
            cmd.push('…');
        }
        Some(Detail {
            name: p.name().to_string(),
            pid,
            parent,
            exe: p.exe().map(|e| e.display().to_string()).unwrap_or_else(|| "скрыт (нужны права администратора)".into()),
            cwd: p.cwd().map(|e| e.display().to_string()).unwrap_or_else(|| "—".into()),
            cmd: if cmd.is_empty() { "—".into() } else { cmd },
            status: format!("{}", p.status()),
            run: fmt_dur(p.run_time()),
            cpu: p.cpu_usage() / self.cores,
            mem: p.memory(),
            virt: p.virtual_memory(),
            read: du.total_read_bytes,
            write: du.total_written_bytes,
        })
    }

    fn snapshots(&self) -> Vec<Snap> {
        let map: HashMap<u32, &Row> = self.rows.iter().map(|r| (r.pid, r)).collect();
        self.sys
            .processes()
            .iter()
            .filter(|(pid, _)| pid.as_u32() != 0 && pid.as_u32() != self.self_pid)
            .map(|(pid, p)| {
                let id = pid.as_u32();
                let (score, reasons) = map.get(&id).map(|r| (r.score, self.reasons_for(r))).unwrap_or((0, vec![]));
                Snap {
                    pid: id,
                    name: p.name().to_string(),
                    exe: p.exe().map(|e| e.display().to_string()).unwrap_or_default(),
                    cmd: p.cmd().join(" "),
                    parent: p.parent().and_then(|pp| self.sys.process(pp)).map(|x| x.name().to_string()).unwrap_or_default(),
                    score,
                    reasons,
                }
            })
            .collect()
    }

    fn start_scan(&mut self) {
        let snaps = self.snapshots();
        let bl = self.blacklist.clone();
        self.bad_hashes = load_hashes();
        let bad = self.bad_hashes.clone();
        let deep = self.cfg.deep_scan;
        let total = snaps.len();
        let (tx, rx) = mpsc::channel::<ScanMsg>();
        let ctx = self.ctx.clone();
        std::thread::spawn(move || {
            let mut cache: HashMap<String, Option<FileInfo>> = HashMap::new();
            for (i, s) in snaps.iter().enumerate() {
                let item = scan_snap(s, &bl, &bad, deep, &mut cache);
                if tx.send(ScanMsg { idx: i, item }).is_err() {
                    break;
                }
                if let Some(c) = &ctx {
                    c.request_repaint();
                }
            }
        });
        self.scan = Some(ScanState { total, idx: 0, clean: 0, items: vec![], started: Instant::now(), deep, rx });
        self.report = None;
    }

    fn scan_step(&mut self) {
        let Some(st) = self.scan.as_mut() else { return };
        while let Ok(m) = st.rx.try_recv() {
            st.idx = m.idx + 1;
            if m.item.level == Level::Clean {
                st.clean += 1;
            } else {
                st.items.push(m.item);
            }
        }
        if st.idx >= st.total {
            if let Some(mut st) = self.scan.take() {
                st.items.sort_by(|a, b| b.level.partial_cmp(&a.level).unwrap_or(std::cmp::Ordering::Equal));
                self.report = Some(Report { total: st.total, clean: st.clean, items: st.items, secs: st.started.elapsed().as_secs_f32(), deep: st.deep });
            }
        }
    }

    fn apply(&mut self, a: Action) {
        match a {
            Action::Kill(pid) => {
                let n = self.sys.process(Pid::from_u32(pid)).map(|p| p.name().to_string());
                if let Some(n) = n {
                    if pid == self.self_pid || is_crit(&self.critical, &n) {
                        self.say("🔒 Критичный процесс закрыть нельзя");
                        return;
                    }
                    let ok = self.sys.process(Pid::from_u32(pid)).map(|p| p.kill()).unwrap_or(false);
                    self.say(if ok { format!("«{n}» завершён") } else { format!("Не удалось завершить «{n}» (нужны права?)") });
                }
            }
            Action::Pin(pid, go) => {
                self.watch_pid = Some(pid);
                self.watch_pinned = true;
                self.watch_cpu.clear();
                self.watch_ram.clear();
                if go {
                    self.tab = Tab::Watch;
                    self.tab_since = Instant::now();
                }
            }
            Action::Black(n) => {
                let n = n.trim().to_lowercase();
                if n.is_empty() {
                    return;
                }
                if is_crit(&self.critical, &n) || n.starts_with("lite_taskmgr") {
                    self.say("🔒 Критичный процесс в чёрный список добавить нельзя");
                    return;
                }
                self.blacklist.insert(n.clone());
                self.save();
                self.say(format!("⛔ «{n}» в чёрном списке — больше не запустится"));
            }
            Action::Unblack(n) => {
                self.blacklist.remove(&n);
                self.save();
                self.say(format!("«{n}» убран из чёрного списка"));
            }
            Action::AskCrit(name, make) => {
                let name = name.trim().to_lowercase();
                if !name.is_empty() {
                    self.confirm = Some(Confirm { name, make_crit: make, step: 1 });
                }
            }
            Action::Scan => self.start_scan(),
            Action::Reveal(pid) => {
                let p = self.exe_of(pid);
                if p.is_empty() {
                    self.say("Путь к файлу недоступен (нужны права администратора)");
                } else if let Err(e) = reveal(&p) {
                    self.say(format!("Не удалось открыть проводник: {e}"));
                }
            }
            Action::CopyPath(pid) => {
                let p = self.exe_of(pid);
                if p.is_empty() {
                    self.say("Путь к файлу недоступен (нужны права администратора)");
                } else {
                    self.copy = Some(p);
                    self.say("📋 Путь скопирован");
                }
            }
            Action::HookOn => {
                let r = std::env::current_exe().map_err(|e| e.to_string()).and_then(|p| hook_set(&p.display().to_string()));
                match r {
                    Ok(()) => self.say("✅ Теперь Ctrl+Shift+Esc и «Диспетчер задач» открывают этот диспетчер"),
                    Err(e) => self.say(e),
                }
                self.hook = hook_status();
                self.hook_checked = true;
            }
            Action::HookOff => {
                match hook_remove() {
                    Ok(()) => self.say("✅ Стандартный диспетчер Windows возвращён"),
                    Err(e) => self.say(e),
                }
                self.hook = hook_status();
                self.hook_checked = true;
            }
            Action::HookCheck => {
                self.hook = hook_status();
                self.hook_checked = true;
            }
            Action::Elevate => {
                if elevate() {
                    std::process::exit(0);
                } else {
                    self.say("Не удалось перезапустить от администратора");
                }
            }
        }
    }

    // ───────────── интерфейс ─────────────
    fn header(&mut self, ctx: &egui::Context) {
        let miner = self.rows.iter().find(|r| r.score >= 80).map(|r| r.name.clone());
        let susp = self.rows.iter().filter(|r| (40..80).contains(&r.score)).count();
        let acc = self.accent();
        let dur = self.adur(0.25);
        let pulse = if miner.is_some() && self.cfg.anim { 0.5 + 0.5 * (ctx.input(|i| i.time) as f32 * 5.0).sin() } else { 1.0 };
        egui::TopBottomPanel::top("top").frame(egui::Frame::none().fill(BG).inner_margin(egui::Margin::symmetric(18.0, 12.0))).show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("⚡ Диспетчер").size(21.0).strong());
                ui.add_space(14.0);
                let mut sel_rect = None;
                for (t, tab) in [("📊 Главная", Tab::Main), ("👁 Слежка", Tab::Watch), ("⛔ Чёрный список", Tab::Black), ("🛡 Антивирус", Tab::Av), ("💻 О системе", Tab::Sys), ("⚙ Настройки", Tab::Settings)] {
                    let sel = self.tab == tab;
                    let txt = RichText::new(t).size(15.0).color(if sel { acc } else { Color32::from_rgb(200, 206, 220) });
                    let r = ui.add(egui::Label::new(txt).sense(Sense::click())).on_hover_cursor(egui::CursorIcon::PointingHand);
                    if r.clicked() && !sel {
                        self.tab = tab;
                        self.tab_since = Instant::now();
                    }
                    if sel {
                        sel_rect = Some(r.rect);
                    }
                    ui.add_space(8.0);
                }
                if let Some(sr) = sel_rect {
                    let x = ui.ctx().animate_value_with_time(Id::new("tabx"), sr.left(), dur);
                    let w = ui.ctx().animate_value_with_time(Id::new("tabw"), sr.width(), dur);
                    ui.painter().rect_filled(Rect::from_min_size(Pos2::new(x, sr.bottom() + 3.0), Vec2::new(w, 3.0)), 2.0, acc);
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(egui::Button::new(RichText::new("➕ Процесс").strong()).fill(acc.gamma_multiply(0.25)).rounding(10.0)).on_hover_text("Запустить новый процесс").clicked() {
                        self.show_add = true;
                    }
                    if let Some(n) = &miner {
                        chip_a(ui, &format!("⛏ МАЙНЕР: {n}"), C_BAD, 0.1 + 0.3 * pulse);
                    } else if susp > 0 {
                        chip(ui, &format!("⚠ Подозрительных: {susp}"), C_WARN);
                    } else {
                        chip(ui, "🛡 Угроз не видно", C_OK);
                    }
                });
            });
        });
    }

    fn tab_main(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        ui.add_space(4.0);
        let (hl, dur) = (self.cfg.hist_len, self.adur(0.6));
        ui.columns(3, |c| {
            metric_card(&mut c[0], "🖥 Процессор", C_CPU, self.cpu / 100.0, &format!("{:.0}%", self.cpu), &format!("потоков: {}", self.cores as u32), &self.cpu_hist, hl, dur);
            metric_card(&mut c[1], "📦 Оперативка", C_RAM, self.ram / 100.0, &format!("{:.0}%", self.ram), &format!("{}\nиз {}", fmt_bytes(self.ram_used), fmt_bytes(self.ram_total)), &self.ram_hist, hl, dur);
            metric_card(&mut c[2], "📶 Wi-Fi / сеть", C_NET, (self.net_speed / self.net_peak) as f32, &format!("{:.0}%", self.net_speed / self.net_peak * 100.0), &format!("{}\nпик: {}", fmt_speed(self.net_speed), fmt_speed(self.net_peak)), &self.net_hist, hl, dur);
        });
        ui.add_space(8.0);

        let top_cpu = self.rows.iter().filter(|r| r.pid != self.self_pid).max_by(|a, b| a.cpu.partial_cmp(&b.cpu).unwrap_or(std::cmp::Ordering::Equal));
        let top_ram = self.rows.iter().max_by_key(|r| r.mem);
        let watched = self.rows.iter().find(|r| Some(r.pid) == self.watch_pid);
        ui.columns(2, |c| {
            card(&mut c[0], |ui| {
                ui.label(RichText::new("🔥 Главные пожиратели").strong().size(15.0));
                if let Some(r) = top_cpu {
                    line_kv(ui, "CPU", C_CPU, &r.name, &format!("{:.1}%", r.cpu));
                }
                if let Some(r) = top_ram {
                    line_kv(ui, "RAM", C_RAM, &r.name, &fmt_bytes(r.mem));
                }
                line_kv(ui, "NET", C_NET, "всего по системе", &fmt_speed(self.net_speed));
                ui.label(RichText::new("ОС не отдаёт трафик по процессам без драйвера — показан общий.").color(TEXT_DIM).size(11.0));
            });
            card(&mut c[1], |ui| {
                ui.label(RichText::new("🎯 Сейчас слежу").strong().size(15.0));
                if let Some(r) = watched {
                    line_kv(ui, "▶", C_CPU, &r.name, &format!("CPU {:.1}% • {}", r.cpu, fmt_bytes(r.mem)));
                    if ui.button("👁 Подробнее").clicked() {
                        actions.push(Action::Pin(r.pid, true));
                    }
                } else {
                    ui.label("Нет данных…");
                }
            });
        });
        ui.add_space(8.0);
        self.proc_table(ui, actions);
    }

    fn proc_table(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("📋 Все процессы ({})", self.rows.len())).strong().size(15.0));
            ui.add(egui::TextEdit::singleline(&mut self.filter).hint_text("🔍 поиск по имени / PID").desired_width(230.0));
            ui.label(RichText::new("правая кнопка мыши — меню").color(TEXT_DIM).size(12.0));
        });
        ui.add_space(4.0);

        let mut new_sort = None;
        ui.horizontal(|ui| {
            ui.add_space(14.0);
            for (t, w, k) in [("Процесс", W_NAME, Some(SortBy::Name)), ("PID", W_PID, Some(SortBy::Pid)), ("CPU", W_BAR, Some(SortBy::Cpu)), ("RAM", W_BAR, Some(SortBy::Mem)), ("Тип", W_TYPE, None), ("Безопасность", W_SEC, None)] {
                let arrow = if k == Some(self.sort) { if self.desc { " ⏷" } else { " ⏶" } } else { "" };
                let r = cell(ui, w, 20.0, |ui| ui.add(egui::Label::new(RichText::new(format!("{t}{arrow}")).color(TEXT_DIM).strong()).sense(Sense::click())));
                if let (true, Some(k)) = (r.clicked(), k) {
                    new_sort = Some(k);
                }
            }
        });
        if let Some(k) = new_sort {
            if self.sort == k {
                self.desc = !self.desc;
            } else {
                self.sort = k;
                self.desc = true;
            }
        }

        let f = self.filter.to_lowercase();
        let mut idx: Vec<usize> = (0..self.rows.len()).filter(|&i| f.is_empty() || self.rows[i].name.to_lowercase().contains(&f) || self.rows[i].pid.to_string() == f).collect();
        let rows = &self.rows;
        let (s, d) = (self.sort, self.desc);
        idx.sort_by(|&a, &b| {
            let (a, b) = (&rows[a], &rows[b]);
            let o = match s {
                SortBy::Cpu => a.cpu.partial_cmp(&b.cpu).unwrap_or(std::cmp::Ordering::Equal),
                SortBy::Mem => a.mem.cmp(&b.mem),
                SortBy::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                SortBy::Pid => a.pid.cmp(&b.pid),
            };
            if d { o.reverse() } else { o }
        });

        let hover_dur = if self.cfg.anim { 0.12 / self.cfg.anim_speed } else { 0.0 };
        let (critical, ram_total, self_pid) = (&self.critical, self.ram_total, self.self_pid);
        ui.spacing_mut().item_spacing.y = 4.0;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, ROW_H, idx.len(), |ui, range| {
            let first = range.start;
            for i in range {
                let r = &rows[idx[i]];
                let crit = is_crit(critical, &r.name);
                let start = ui.available_rect_before_wrap().min;
                let rect = Rect::from_min_size(start, Vec2::new(ui.available_width(), ROW_H));

                // правая кнопка: меню, двойной клик: слежка
                let resp = ui.interact(rect, Id::new(("row", r.pid)), Sense::click());
                if resp.double_clicked() {
                    actions.push(Action::Pin(r.pid, true));
                }
                resp.context_menu(|ui| proc_menu(ui, r.pid, &r.name, crit, self_pid, actions));

                let hov = ui.rect_contains_pointer(rect);
                let t = ui.ctx().animate_bool_with_time(Id::new(("rowh", i - first)), hov, hover_dur);
                let accent = if r.score >= 80 { C_BAD } else if r.score >= 40 { C_WARN } else { name_color(&r.name) };
                ui.painter().rect_filled(rect, 10.0, lerp_col(ROW, CARD_HI, t));
                ui.painter().rect_filled(Rect::from_min_size(rect.min + Vec2::new(0.0, 8.0), Vec2::new(3.0 + 2.0 * t, ROW_H - 16.0)), 2.0, accent);
                ui.allocate_ui_at_rect(rect, |ui| {
                    ui.set_min_size(rect.size());
                    ui.horizontal(|ui| {
                        ui.add_space(14.0);
                        cell(ui, W_NAME, ROW_H - 8.0, |ui| {
                            avatar(ui, &r.name, accent);
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 0.0;
                                ui.add(egui::Label::new(RichText::new(&r.name).strong().color(if r.score >= 40 { accent } else { Color32::from_rgb(230, 234, 242) })).truncate(true));
                                ui.add(egui::Label::new(RichText::new(short_desc(&r.name)).size(11.0).color(TEXT_DIM)).truncate(true));
                            });
                        });
                        cell(ui, W_PID, ROW_H, |ui| ui.label(RichText::new(r.pid.to_string()).color(TEXT_DIM)));
                        cell(ui, W_BAR, ROW_H, |ui| bar_cell(ui, r.cpu / 100.0, C_CPU, W_BAR, &format!("{:.1}%", r.cpu)));
                        cell(ui, W_BAR, ROW_H, |ui| bar_cell(ui, r.mem as f32 / ram_total as f32 * 6.0, C_RAM, W_BAR, &fmt_bytes(r.mem)));
                        cell(ui, W_TYPE, ROW_H, |ui| if crit { chip(ui, "🔒 Критичный", C_WARN) } else { chip(ui, "Обычный", C_OK) });
                        cell(ui, W_SEC, ROW_H, |ui| {
                            if r.score >= 80 {
                                chip(ui, "⛏ Майнер", C_BAD)
                            } else if r.score >= 40 {
                                chip(ui, "⚠ Подозрит.", C_WARN)
                            } else {
                                ui.label(RichText::new("✔ чисто").color(TEXT_DIM));
                            }
                        });
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if ui.small_button("👁").on_hover_text("Следить за процессом (подробности)").clicked() {
                            actions.push(Action::Pin(r.pid, true));
                        }
                        if ui.small_button("📂").on_hover_text("Открыть в проводнике").clicked() {
                            actions.push(Action::Reveal(r.pid));
                        }
                        let (lbl, tip) = if crit { ("🔓", "Сделать НЕ критичным") } else { ("🔒", "Сделать критичным") };
                        if ui.small_button(lbl).on_hover_text(tip).clicked() {
                            actions.push(Action::AskCrit(r.name.to_lowercase(), !crit));
                        }
                        if ui.add_enabled(!crit && r.pid != self_pid, egui::Button::new("⛔").small()).on_hover_text("В чёрный список").on_disabled_hover_text("Критичный процесс").clicked() {
                            actions.push(Action::Black(r.name.clone()));
                        }
                        if ui.add_enabled(!crit && r.pid != self_pid, egui::Button::new(RichText::new("✖").color(C_BAD)).small()).on_hover_text("Завершить").on_disabled_hover_text("Критичный процесс — сначала сделайте его обычным").clicked() {
                            actions.push(Action::Kill(r.pid));
                        }
                    });
                });
            }
        });
    }

    fn tab_watch(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        ui.add_space(4.0);
        let Some(pid) = self.watch_pid else {
            ui.label("Процесс не выбран…");
            return;
        };
        let (Some(d), Some(row)) = (self.detail(pid), self.rows.iter().find(|r| r.pid == pid).cloned()) else {
            ui.label("Процесс завершился, выбираю новый…");
            return;
        };
        let (cat, text) = explain(&d.name, if d.exe.starts_with("скрыт") { "" } else { &d.exe });
        let crit = is_crit(&self.critical, &d.name);
        let reasons = self.reasons_for(&row);
        let (av_lv, av_why) = av_static(&d.name, &d.exe);
        let acc = self.accent();
        let hl = self.cfg.hist_len;

        card(ui, |ui| {
            ui.horizontal(|ui| {
                avatar(ui, &d.name, name_color(&d.name));
                ui.vertical(|ui| {
                    ui.label(RichText::new(&d.name).size(20.0).strong());
                    ui.label(RichText::new(format!("PID {}  •  {}", d.pid, cat)).color(TEXT_DIM));
                });
                if self.watch_pinned {
                    chip(ui, "закреплён вручную", C_RAM);
                } else {
                    chip(ui, "авто-выбор: самый тяжёлый", acc);
                }
                if crit {
                    chip(ui, "🔒 критичный", C_WARN)
                } else {
                    chip(ui, "обычный", C_OK)
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    egui::ComboBox::from_id_source("wsel").selected_text("Выбрать другой…").width(210.0).show_ui(ui, |ui| {
                        let mut v: Vec<&Row> = self.rows.iter().collect();
                        v.sort_by(|a, b| b.cpu.partial_cmp(&a.cpu).unwrap_or(std::cmp::Ordering::Equal).then(b.mem.cmp(&a.mem)));
                        for r in v.iter().take(40) {
                            if ui.selectable_label(Some(r.pid) == self.watch_pid, format!("{} — {:.1}% / {}", r.name, r.cpu, fmt_bytes(r.mem))).clicked() {
                                actions.push(Action::Pin(r.pid, false));
                            }
                        }
                    });
                    if self.watch_pinned && ui.button("🔓 авто").clicked() {
                        self.watch_pinned = false;
                    }
                });
            });
        });
        ui.add_space(8.0);
        ui.columns(2, |c| {
            card(&mut c[0], |ui| {
                ui.label(RichText::new("ℹ Что это за процесс").strong().size(15.0));
                ui.add_space(4.0);
                ui.add(egui::Label::new(RichText::new(&text).size(14.0)).wrap(true));
                ui.add_space(10.0);
                ui.label(RichText::new("🛡 Проверка безопасности").strong().size(15.0));
                let mut all = av_why.clone();
                all.extend(reasons.clone());
                if all.is_empty() {
                    ui.label(RichText::new("✔ Подозрительных признаков не найдено").color(C_OK));
                } else {
                    let col = if row.score >= 80 || av_lv == Level::Threat { C_BAD } else { C_WARN };
                    for r in &all {
                        ui.label(RichText::new(format!("• {r}")).color(col));
                    }
                }
                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    let lbl = if crit { "🔓 Сделать не критичным" } else { "🔒 Сделать критичным" };
                    if ui.button(lbl).clicked() {
                        actions.push(Action::AskCrit(d.name.to_lowercase(), !crit));
                    }
                    if ui.button("📂 В проводнике").clicked() {
                        actions.push(Action::Reveal(pid));
                    }
                    if ui.add_enabled(!crit && pid != self.self_pid, egui::Button::new("⛔ В чёрный список")).clicked() {
                        actions.push(Action::Black(d.name.clone()));
                    }
                    if ui.add_enabled(!crit && pid != self.self_pid, egui::Button::new(RichText::new("✖ Завершить").color(C_BAD))).clicked() {
                        actions.push(Action::Kill(pid));
                    }
                });
            });
            card(&mut c[1], |ui| {
                ui.label(RichText::new(format!("📈 Нагрузка ({} с)", hl)).strong().size(15.0));
                ui.label(RichText::new(format!("CPU {:.1}%", d.cpu)).color(C_CPU));
                sparkline(ui, &self.watch_cpu, C_CPU, 46.0, hl);
                ui.add_space(4.0);
                ui.label(RichText::new(format!("RAM {} ({:.1}% от всей)", fmt_bytes(d.mem), d.mem as f32 / self.ram_total as f32 * 100.0)).color(C_RAM));
                sparkline(ui, &self.watch_ram, C_RAM, 46.0, hl);
            });
        });
        ui.add_space(8.0);
        card(ui, |ui| {
            ui.label(RichText::new("📄 Всё о процессе").strong().size(15.0));
            ui.add_space(4.0);
            egui::Grid::new("det").num_columns(2).spacing([20.0, 6.0]).show(ui, |ui| {
                kv_row(ui, "Статус", &d.status);
                kv_row(ui, "Работает", &d.run);
                kv_row(ui, "Родитель", &d.parent);
                kv_row(ui, "Память (RAM)", &fmt_bytes(d.mem));
                kv_row(ui, "Виртуальная память", &fmt_bytes(d.virt));
                kv_row(ui, "Прочитано с диска", &fmt_bytes(d.read));
                kv_row(ui, "Записано на диск", &fmt_bytes(d.write));
                kv_row(ui, "Файл", &d.exe);
                kv_row(ui, "Рабочая папка", &d.cwd);
                kv_row(ui, "Командная строка", &d.cmd);
            });
        });
    }

    fn tab_black(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        ui.add_space(4.0);
        ui.columns(2, |c| {
            card(&mut c[0], |ui| {
                ui.label(RichText::new("⛔ Чёрный список").strong().size(16.0));
                ui.label(RichText::new(if self.cfg.block_on { "Процессы отсюда закрываются сразу при запуске." } else { "Блокировка выключена в настройках!" }).color(if self.cfg.block_on { TEXT_DIM } else { C_WARN }).size(12.0));
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let r = ui.add(egui::TextEdit::singleline(&mut self.bl_input).hint_text("имя процесса, например xmrig.exe").desired_width(240.0));
                    if (ui.button("➕ Добавить").clicked() || (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))) && !self.bl_input.trim().is_empty() {
                        actions.push(Action::Black(std::mem::take(&mut self.bl_input)));
                    }
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    chip(ui, &format!("Блокировок: {}", self.blocked), C_BAD);
                    chip(ui, &format!("В списке: {}", self.blacklist.len()), C_CPU);
                });
                ui.add_space(6.0);
                egui::ScrollArea::vertical().id_source("bl").max_height(300.0).auto_shrink([false, false]).show(ui, |ui| {
                    if self.blacklist.is_empty() {
                        ui.label(RichText::new("Список пуст").color(TEXT_DIM));
                    }
                    for n in &self.blacklist {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(format!("⛔ {n}")).color(C_BAD));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.small_button("✖ убрать").clicked() {
                                    actions.push(Action::Unblack(n.clone()));
                                }
                            });
                        });
                    }
                });
                if !self.blocked_log.is_empty() {
                    ui.separator();
                    for l in self.blocked_log.iter().rev() {
                        ui.label(RichText::new(l).size(12.0).color(TEXT_DIM));
                    }
                }
            });
            card(&mut c[1], |ui| {
                ui.label(RichText::new("🖥 Выбрать из запущенных").strong().size(16.0));
                ui.add(egui::TextEdit::singleline(&mut self.bl_filter).hint_text("🔍 поиск").desired_width(240.0));
                ui.add_space(4.0);
                let f = self.bl_filter.to_lowercase();
                let list: Vec<&String> = self.names.iter().filter(|n| f.is_empty() || n.to_lowercase().contains(&f)).collect();
                let (crit, bl) = (&self.critical, &self.blacklist);
                egui::ScrollArea::vertical().id_source("run").auto_shrink([false, false]).max_height(420.0).show_rows(ui, 26.0, list.len(), |ui, range| {
                    for i in range {
                        let n = list[i];
                        ui.horizontal(|ui| {
                            ui.label(n);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if is_crit(crit, n) {
                                    ui.label(RichText::new("🔒").color(C_WARN)).on_hover_text("Критичный");
                                } else if bl_hit(bl, n) {
                                    ui.label(RichText::new("в списке").color(C_BAD));
                                } else if ui.small_button("⛔ в список").clicked() {
                                    actions.push(Action::Black(n.clone()));
                                }
                            });
                        });
                    }
                });
            });
        });
    }

    fn tab_av(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        ui.add_space(4.0);
        let mut save_cfg = false;
        let acc = self.accent();
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("🛡").size(40.0));
                ui.vertical(|ui| {
                    ui.label(RichText::new("Антивирус: проверка всех процессов").strong().size(18.0));
                    ui.label(RichText::new("Эвристика + файл: майнеры, подмена системных имён, PowerShell/макросы, temp, хэш SHA-256, энтропия.").color(TEXT_DIM).size(12.0));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let busy = self.scan.is_some();
                    if busy {
                        ui.add(egui::Spinner::new().color(acc));
                    }
                    if ui.add_enabled(!busy, egui::Button::new(RichText::new(if busy { "Проверяю…" } else { "🔍 Запустить проверку" }).strong().size(15.0)).fill(C_OK.gamma_multiply(0.3)).rounding(10.0)).clicked() {
                        actions.push(Action::Scan);
                    }
                });
            });
            ui.horizontal(|ui| {
                if ui.checkbox(&mut self.cfg.deep_scan, "Глубокая проверка файла (SHA-256, заголовок, энтропия)").changed() {
                    save_cfg = true;
                }
                chip(ui, if self.cfg.block_on { "Блокировка: вкл" } else { "Блокировка: выкл" }, if self.cfg.block_on { C_OK } else { C_WARN });
                chip(ui, if self.cfg.auto_kill { "Авто-стоп майнеров: вкл" } else { "Авто-стоп майнеров: выкл" }, if self.cfg.auto_kill { C_OK } else { TEXT_DIM });
            });
            if let Some(st) = &self.scan {
                ui.add_space(8.0);
                let f = st.idx as f32 / st.total.max(1) as f32;
                ui.add(egui::ProgressBar::new(f).fill(C_OK).animate(true).text(format!("{} / {}", st.idx, st.total)));
            }
            if let Some(r) = &self.report {
                ui.add_space(8.0);
                let thr = r.items.iter().filter(|i| i.level == Level::Threat).count();
                let sus = r.items.iter().filter(|i| i.level == Level::Susp).count();
                ui.horizontal(|ui| {
                    chip(ui, &format!("Проверено: {}", r.total), C_CPU);
                    chip(ui, &format!("Чисто: {}", r.clean), C_OK);
                    chip(ui, &format!("Подозрительных: {sus}"), C_WARN);
                    chip(ui, &format!("Угроз: {thr}"), C_BAD);
                    ui.label(RichText::new(format!("за {:.1} с • {}", r.secs, if r.deep { "глубокая" } else { "быстрая" })).color(TEXT_DIM).size(12.0));
                });
            }
        });
        if save_cfg {
            self.save();
        }
        ui.add_space(8.0);
        let (critical, self_pid) = (&self.critical, self.self_pid);
        if let Some(r) = &self.report {
            if r.items.is_empty() {
                card(ui, |ui| ui.label(RichText::new("✅ Угроз и подозрительных процессов не найдено").color(C_OK).size(16.0)));
            }
            let items = &r.items;
            egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, 58.0, items.len(), |ui, range| {
                for i in range {
                    let it = &items[i];
                    let (icon, col) = match it.level {
                        Level::Threat => ("🚨 УГРОЗА", C_BAD),
                        Level::Susp => ("⚠ Подозрительно", C_WARN),
                        _ => ("ℹ Заметка", C_CPU),
                    };
                    let crit = is_crit(critical, &it.name);
                    let start = ui.available_rect_before_wrap().min;
                    let rect = Rect::from_min_size(start, Vec2::new(ui.available_width(), 54.0));
                    let resp = ui.interact(rect, Id::new(("avrow", it.pid)), Sense::click());
                    resp.context_menu(|ui| proc_menu(ui, it.pid, &it.name, crit, self_pid, actions));
                    ui.painter().rect_filled(rect, 10.0, ROW);
                    ui.painter().rect_filled(Rect::from_min_size(rect.min + Vec2::new(0.0, 8.0), Vec2::new(3.0, 38.0)), 2.0, col);
                    ui.allocate_ui_at_rect(rect, |ui| {
                        ui.set_min_size(rect.size());
                        ui.horizontal(|ui| {
                            ui.add_space(14.0);
                            cell(ui, 150.0, 50.0, |ui| ui.label(RichText::new(icon).color(col).strong()));
                            cell(ui, 540.0, 50.0, |ui| {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 0.0;
                                    ui.add(egui::Label::new(RichText::new(format!("{}  (PID {})", it.name, it.pid)).strong()).truncate(true));
                                    let mut line = it.reasons.join(" • ");
                                    if let Some(h) = &it.sha {
                                        line += &format!("  [SHA-256 {}…]", &h[..12]);
                                    }
                                    ui.add(egui::Label::new(RichText::new(line).size(11.5).color(TEXT_DIM)).truncate(true));
                                });
                            });
                            ui.spacing_mut().item_spacing.x = 6.0;
                            if ui.small_button("👁 Детали").clicked() {
                                actions.push(Action::Pin(it.pid, true));
                            }
                            if ui.small_button("📂").on_hover_text("Открыть в проводнике").clicked() {
                                actions.push(Action::Reveal(it.pid));
                            }
                            if ui.add_enabled(!crit && it.pid != self_pid, egui::Button::new("⛔ В список").small()).clicked() {
                                actions.push(Action::Black(it.name.clone()));
                            }
                            if ui.add_enabled(!crit && it.pid != self_pid, egui::Button::new(RichText::new("✖ Завершить").color(C_BAD)).small()).clicked() {
                                actions.push(Action::Kill(it.pid));
                            }
                        });
                    });
                    ui.add_space(4.0);
                }
            });
        }
    }

    fn tab_sys(&mut self, ui: &mut egui::Ui) {
        if self.sysi.as_ref().map_or(true, |(t, _)| t.elapsed().as_secs() >= 3) {
            self.sysi = Some((Instant::now(), gather(&self.sys, &self.nets)));
        }
        let probe = self.hw.lock().map(|g| g.clone()).unwrap_or(None);
        let probed = probe.is_some();
        let (gpu, model) = probe.unwrap_or_default();
        let Some((_, si)) = &self.sysi else { return };
        let (ram_used, ram_total) = (self.ram_used, self.ram_total);
        let na = |s: &str| if s.trim().is_empty() { (if probed { "не удалось определить" } else { "определяется…" }).to_string() } else { s.to_string() };
        ui.add_space(4.0);
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.columns(2, |c| {
                card(&mut c[0], |ui| {
                    ui.label(RichText::new("💻 Компьютер и система").strong().size(16.0));
                    ui.add_space(4.0);
                    egui::Grid::new("g1").num_columns(2).spacing([20.0, 6.0]).show(ui, |ui| {
                        kv_row(ui, "Система", &si.os);
                        kv_row(ui, "Имя компьютера", &si.host);
                        kv_row(ui, "Модель", &na(&model));
                        kv_row(ui, "Ядро / сборка", &si.kernel);
                        kv_row(ui, "Архитектура", std::env::consts::ARCH);
                        kv_row(ui, "Работает без перезагрузки", &fmt_dur(si.uptime));
                        kv_row(ui, "Процессов", &si.procs.to_string());
                    });
                });
                card(&mut c[1], |ui| {
                    ui.label(RichText::new("🖥 Процессор и видео").strong().size(16.0));
                    ui.add_space(4.0);
                    egui::Grid::new("g2").num_columns(2).spacing([20.0, 6.0]).show(ui, |ui| {
                        kv_row(ui, "Модель", &si.cpu_brand);
                        kv_row(ui, "Производитель", &si.cpu_vendor);
                        kv_row(ui, "Частота", &format!("{:.2} ГГц", si.mhz as f32 / 1000.0));
                        kv_row(ui, "Ядра / потоки", &format!("{} / {}", si.phys, si.logical));
                        kv_row(ui, "Видеокарта", &na(&gpu));
                    });
                });
            });
            ui.add_space(8.0);
            ui.columns(2, |c| {
                card(&mut c[0], |ui| {
                    ui.label(RichText::new("📦 Память").strong().size(16.0));
                    ui.add_space(4.0);
                    ui.label(RichText::new("Оперативная память").color(TEXT_DIM));
                    wide_bar(ui, ram_used as f32 / ram_total as f32, C_RAM, &format!("{} из {}", fmt_bytes(ram_used), fmt_bytes(ram_total)));
                    ui.add_space(6.0);
                    ui.label(RichText::new("Файл подкачки").color(TEXT_DIM));
                    if si.swap_t > 0 {
                        wide_bar(ui, si.swap_u as f32 / si.swap_t as f32, C_WARN, &format!("{} из {}", fmt_bytes(si.swap_u), fmt_bytes(si.swap_t)));
                    } else {
                        ui.label("не используется");
                    }
                });
                card(&mut c[1], |ui| {
                    ui.label(RichText::new("♨ Температуры").strong().size(16.0));
                    ui.add_space(4.0);
                    if si.temps.is_empty() {
                        ui.label(RichText::new("Датчики недоступны (на Windows часто нужны права администратора).").color(TEXT_DIM));
                    }
                    for (n, t) in si.temps.iter().take(8) {
                        line_kv(ui, "•", if *t > 85.0 { C_BAD } else if *t > 70.0 { C_WARN } else { C_OK }, n, &format!("{t:.0} °C"));
                    }
                });
            });
            ui.add_space(8.0);
            card(ui, |ui| {
                ui.label(RichText::new("💾 Диски").strong().size(16.0));
                ui.add_space(4.0);
                for d in &si.disks {
                    let used = d.total.saturating_sub(d.free);
                    ui.label(RichText::new(format!("{}  {}  •  {}  •  {}{}", d.mount, d.name, d.kind, d.fs, if d.removable { "  •  съёмный" } else { "" })).strong());
                    wide_bar(ui, used as f32 / d.total as f32, C_CPU, &format!("занято {} из {} (свободно {})", fmt_bytes(used), fmt_bytes(d.total), fmt_bytes(d.free)));
                    ui.add_space(6.0);
                }
            });
            ui.add_space(8.0);
            card(ui, |ui| {
                ui.label(RichText::new("🌐 Сетевые адаптеры").strong().size(16.0));
                ui.add_space(4.0);
                egui::Grid::new("g3").num_columns(4).spacing([24.0, 6.0]).show(ui, |ui| {
                    for h in ["Адаптер", "MAC", "Получено", "Отправлено"] {
                        ui.label(RichText::new(h).color(TEXT_DIM).strong());
                    }
                    ui.end_row();
                    for (n, mac, rx, tx) in &si.nets {
                        ui.label(n);
                        ui.label(mac);
                        ui.label(fmt_bytes(*rx));
                        ui.label(fmt_bytes(*tx));
                        ui.end_row();
                    }
                });
            });
        });
    }

    fn tab_settings(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        if !self.hook_checked {
            self.hook = hook_status();
            self.hook_checked = true;
        }
        let mut ch = false;
        let acc = self.accent();
        let exe_now = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default();
        let hooked_to_us = self.hook.as_ref().map_or(false, |h| h.contains(&exe_now) && !exe_now.is_empty());
        ui.add_space(4.0);
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.columns(2, |c| {
                // ── левая колонка ──
                card(&mut c[0], |ui| {
                    ui.label(RichText::new("🎨 Внешний вид и анимации").strong().size(16.0));
                    ui.add_space(6.0);
                    ui.label(RichText::new("Акцентный цвет").color(TEXT_DIM));
                    ui.horizontal(|ui| {
                        for (i, (n, col)) in ACCENTS.iter().enumerate() {
                            let (rect, resp) = ui.allocate_exact_size(Vec2::splat(28.0), Sense::click());
                            ui.painter().circle_filled(rect.center(), 11.0, *col);
                            if self.cfg.accent == i {
                                ui.painter().circle_stroke(rect.center(), 14.0, Stroke::new(2.0, Color32::WHITE));
                            }
                            if resp.on_hover_text(*n).clicked() {
                                self.cfg.accent = i;
                                ch = true;
                            }
                        }
                    });
                    ui.add_space(6.0);
                    ch |= ui.checkbox(&mut self.cfg.anim, "Плавные анимации").changed();
                    ch |= ui.add_enabled(self.cfg.anim, egui::Slider::new(&mut self.cfg.anim_speed, 0.4..=2.5).text("скорость анимаций")).changed();
                    ch |= ui.add(egui::Slider::new(&mut self.cfg.zoom, 0.8..=1.6).text("масштаб интерфейса")).changed();
                    ch |= ui.checkbox(&mut self.cfg.on_top, "Поверх всех окон").changed();
                });
                c[0].add_space(8.0);
                card(&mut c[0], |ui| {
                    ui.label(RichText::new("⚡ Производительность").strong().size(16.0));
                    ui.add_space(6.0);
                    ch |= ui.add(egui::Slider::new(&mut self.cfg.refresh_ms, 500..=5000).step_by(250.0).text("обновление, мс")).changed();
                    ch |= ui.add(egui::Slider::new(&mut self.cfg.hist_len, 20..=180).text("история графиков, точек")).changed();
                    ui.label(RichText::new("Реже обновление и короче история — меньше памяти и процессора.").color(TEXT_DIM).size(12.0));
                });
                c[0].add_space(8.0);
                card(&mut c[0], |ui| {
                    ui.label(RichText::new("🛡 Защита").strong().size(16.0));
                    ui.add_space(6.0);
                    ch |= ui.checkbox(&mut self.cfg.block_on, "Блокировать процессы из чёрного списка").changed();
                    ch |= ui.checkbox(&mut self.cfg.auto_kill, "Автоматически останавливать найденные майнеры").changed();
                    ch |= ui.checkbox(&mut self.cfg.deep_scan, "Глубокая проверка по умолчанию (SHA-256, энтропия)").changed();
                    ch |= ui.checkbox(&mut self.cfg.scan_on_start, "Проверять процессы при запуске").changed();
                    ch |= ui.add(egui::Slider::new(&mut self.cfg.hot_cpu, 20.0..=95.0).text("«высокая нагрузка» CPU, %")).changed();
                    ch |= ui.add(egui::Slider::new(&mut self.cfg.hot_secs, 10..=300).text("как долго, секунд")).changed();
                });

                // ── правая колонка ──
                card(&mut c[1], |ui| {
                    ui.label(RichText::new("🔧 Замена диспетчера Windows").strong().size(16.0));
                    ui.add_space(4.0);
                    ui.add(egui::Label::new(RichText::new("После включения Ctrl+Shift+Esc и «Диспетчер задач» будут открывать эту программу. Нужны права администратора. Работает через стандартный механизм Windows (Image File Execution Options), как у Process Explorer.").color(TEXT_DIM).size(12.5)).wrap(true));
                    ui.add_space(6.0);
                    if !cfg!(windows) {
                        ui.label(RichText::new("Доступно только в Windows.").color(C_WARN));
                    } else {
                        match &self.hook {
                            Some(_) if hooked_to_us => chip(ui, "✅ Включено: открывается этот диспетчер", C_OK),
                            Some(h) => chip(ui, &format!("⚠ Подменён другой программой: {h}"), C_WARN),
                            None => chip(ui, "Выключено: открывается стандартный диспетчер", TEXT_DIM),
                        }
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            if ui.add(egui::Button::new(RichText::new("✅ Заменить диспетчер").strong()).fill(C_OK.gamma_multiply(0.3))).clicked() {
                                actions.push(Action::HookOn);
                            }
                            if ui.button("↩ Вернуть стандартный").clicked() {
                                actions.push(Action::HookOff);
                            }
                            if ui.button("↻ Проверить").clicked() {
                                actions.push(Action::HookCheck);
                            }
                            if ui.button("🛡 Перезапустить от админа").clicked() {
                                actions.push(Action::Elevate);
                            }
                        });
                        ui.add_space(6.0);
                        ui.add(egui::Label::new(RichText::new("⚠ Не перемещайте и не удаляйте программу, пока замена включена: стандартный диспетчер перестанет открываться. Если это случилось — в командной строке от администратора выполните:\nreg delete \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\taskmgr.exe\" /v Debugger /f").color(C_WARN).size(11.5)).wrap(true));
                    }
                });
                c[1].add_space(8.0);
                card(&mut c[1], |ui| {
                    ui.label(RichText::new("🔒 Критичные процессы").strong().size(16.0));
                    ui.label(RichText::new("Их нельзя закрыть и заблокировать. Изменение — с двойным подтверждением.").color(TEXT_DIM).size(12.0));
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut self.crit_input).hint_text("имя процесса").desired_width(200.0));
                        if ui.button("🔒 Добавить").clicked() && !self.crit_input.trim().is_empty() {
                            actions.push(Action::AskCrit(std::mem::take(&mut self.crit_input), true));
                        }
                    });
                    let mut list: Vec<&String> = self.critical.iter().collect();
                    list.sort();
                    egui::ScrollArea::vertical().id_source("critlist").max_height(170.0).auto_shrink([false, false]).show(ui, |ui| {
                        for n in list {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(format!("🔒 {n}")).color(C_WARN));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui.small_button("🔓 убрать").clicked() {
                                        actions.push(Action::AskCrit(n.clone(), false));
                                    }
                                });
                            });
                        }
                    });
                });
                c[1].add_space(8.0);
                card(&mut c[1], |ui| {
                    ui.label(RichText::new("💾 Данные и сброс").strong().size(16.0));
                    ui.add_space(4.0);
                    ui.label(RichText::new(format!("Настройки: {}", cfg_path().display())).color(TEXT_DIM).size(12.0));
                    ui.label(RichText::new(format!("База хэшей вирусов (по одному SHA-256 в строке): {}", hashes_path().display())).color(TEXT_DIM).size(12.0));
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui.button("📂 Открыть папку").clicked() {
                            open_dir(&cfg_dir());
                        }
                        let lbl = if self.reset_armed { "⚠ Нажмите ещё раз для сброса" } else { "♻ Сбросить настройки" };
                        if ui.add(egui::Button::new(RichText::new(lbl).color(C_BAD))).clicked() {
                            if self.reset_armed {
                                self.cfg = Settings::default();
                                self.reset_armed = false;
                                ch = true;
                            } else {
                                self.reset_armed = true;
                            }
                        }
                    });
                    ui.label(RichText::new(format!("Версия 0.3  •  акцент: {}", ACCENTS[self.cfg.accent.min(ACCENTS.len() - 1)].0)).color(acc).size(12.0));
                });
            });
        });
        if ch {
            self.save();
        }
    }

    fn windows(&mut self, ctx: &egui::Context) {
        // двойное подтверждение смены критичности
        if let Some(c) = &mut self.confirm {
            let mut done: Option<bool> = None;
            let (name, make, step) = (c.name.clone(), c.make_crit, c.step);
            egui::Window::new(if step == 1 { "⚠ Подтверждение" } else { "🚨 Последнее предупреждение" })
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_max_width(420.0);
                    let what = if make { "КРИТИЧНЫМ" } else { "НЕ КРИТИЧНЫМ" };
                    if step == 1 {
                        ui.label(RichText::new(format!("Вы точно хотите сделать «{name}» {what}?")).size(16.0).strong());
                        ui.label(RichText::new(if make { "Критичный процесс будет защищён: его нельзя завершить и добавить в чёрный список." } else { "Процесс можно будет завершать и блокировать." }).color(TEXT_DIM));
                    } else {
                        ui.label(RichText::new(format!("Точно-точно? «{name}» станет {what}.")).size(16.0).strong().color(C_WARN));
                        ui.label(RichText::new(if make { "Защита сохранится в настройках и после перезапуска." } else { "Если это системный процесс, его завершение может привести к сбою или синему экрану." }).color(TEXT_DIM));
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.add(egui::Button::new(RichText::new(if step == 1 { "Да, продолжить" } else { "Подтверждаю" }).strong()).fill(C_WARN.gamma_multiply(0.4))).clicked() {
                            done = Some(true);
                        }
                        if ui.button("Отмена").clicked() {
                            done = Some(false);
                        }
                    });
                });
            match done {
                Some(true) if step == 1 => c.step = 2,
                Some(true) => {
                    if make {
                        self.critical.insert(name.clone());
                    } else {
                        self.critical.remove(&name);
                    }
                    self.save();
                    self.confirm = None;
                    self.say(format!("«{name}» теперь {}", if make { "критичный 🔒" } else { "обычный" }));
                }
                Some(false) => self.confirm = None,
                None => {}
            }
        }

        // добавить (запустить) процесс
        if self.show_add {
            let mut open = true;
            let mut launch = false;
            egui::Window::new("➕ Добавить процесс").collapsible(false).resizable(false).open(&mut open).anchor(Align2::RIGHT_TOP, [-18.0, 56.0]).show(ctx, |ui| {
                ui.label("Программа или команда для запуска:");
                let r = ui.add(egui::TextEdit::singleline(&mut self.add_input).hint_text("например: notepad  или  C:\\tools\\app.exe --arg").desired_width(320.0));
                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    launch = true;
                }
                if ui.add(egui::Button::new(RichText::new("▶ Запустить").strong()).fill(C_OK.gamma_multiply(0.3))).clicked() {
                    launch = true;
                }
            });
            if launch && !self.add_input.trim().is_empty() {
                let line = self.add_input.trim().to_string();
                let mut parts = line.split_whitespace();
                let prog = parts.next().unwrap_or("");
                let res = Command::new(prog).args(parts).spawn();
                match res {
                    Ok(ch) => {
                        self.say(format!("▶ Запущен «{prog}» (PID {})", ch.id()));
                        self.add_input.clear();
                        open = false;
                    }
                    Err(e) => self.say(format!("Не удалось запустить: {e}")),
                }
            }
            self.show_add = open;
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        if self.ctx.is_none() {
            self.ctx = Some(ctx.clone());
        }
        // применяем настройки
        if self.applied_accent != self.cfg.accent {
            apply_visuals(ctx, self.accent());
            self.applied_accent = self.cfg.accent;
        }
        if (self.applied_zoom - self.cfg.zoom).abs() > 0.001 {
            ctx.set_zoom_factor(self.cfg.zoom);
            self.applied_zoom = self.cfg.zoom;
        }
        if self.applied_top != self.cfg.on_top {
            ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(if self.cfg.on_top { egui::WindowLevel::AlwaysOnTop } else { egui::WindowLevel::Normal }));
            self.applied_top = self.cfg.on_top;
        }

        if self.last.elapsed() >= Duration::from_millis(self.cfg.refresh_ms.saturating_sub(100) as u64) {
            self.refresh();
        }
        if !self.boot_scan_done && !self.rows.is_empty() {
            self.boot_scan_done = true;
            if self.cfg.scan_on_start {
                self.start_scan();
            }
        }
        self.scan_step();

        let mut actions: Vec<Action> = vec![];
        self.header(ctx);

        if matches!(&self.toast, Some((_, t)) if t.elapsed().as_secs() < 4) {
            let msg = self.toast.as_ref().map(|t| t.0.clone()).unwrap_or_default();
            egui::TopBottomPanel::bottom("toast").frame(egui::Frame::none().fill(CARD_HI).inner_margin(egui::Margin::symmetric(18.0, 8.0))).show(ctx, |ui| {
                ui.label(RichText::new(msg).color(C_WARN).strong());
            });
        }

        // плавное появление вкладки (сдвиг сверху вниз)
        let dur = self.adur(0.3);
        let t = if dur > 0.0 { (self.tab_since.elapsed().as_secs_f32() / dur).min(1.0) } else { 1.0 };
        let off = (1.0 - t).powi(3) * 22.0;
        if t < 1.0 {
            ctx.request_repaint();
        }
        egui::CentralPanel::default().frame(egui::Frame::none().fill(BG).inner_margin(egui::Margin::symmetric(18.0, 0.0))).show(ctx, |ui| {
            ui.add_space(off);
            match self.tab {
                Tab::Main => self.tab_main(ui, &mut actions),
                Tab::Watch => egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| self.tab_watch(ui, &mut actions)).inner,
                Tab::Black => self.tab_black(ui, &mut actions),
                Tab::Av => self.tab_av(ui, &mut actions),
                Tab::Sys => self.tab_sys(ui),
                Tab::Settings => self.tab_settings(ui, &mut actions),
            }
        });

        self.windows(ctx);
        for a in actions {
            self.apply(a);
        }
        if let Some(t) = self.copy.take() {
            ctx.output_mut(|o| o.copied_text = t);
        }

        // Экономия ресурсов: перерисовка только по таймеру, чаще — лишь при анимации/проверке
        let alert = self.cfg.anim && self.rows.iter().any(|r| r.score >= 80);
        if self.scan.is_some() {
            ctx.request_repaint();
        } else if alert {
            ctx.request_repaint_after(Duration::from_millis(100));
        } else {
            ctx.request_repaint_after(Duration::from_millis(self.cfg.refresh_ms as u64));
        }
    }
}

fn main() -> eframe::Result<()> {
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1260.0, 820.0]).with_min_inner_size([1180.0, 620.0]),
        ..Default::default()
    };
    eframe::run_native("Лёгкий диспетчер задач", opts, Box::new(|_cc| Box::new(App::new())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha(data: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(data);
        h.finish()
    }

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(sha(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        assert_eq!(sha(eicar), EICAR_SHA256);
        // много блоков + разбиение на куски
        let big: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let mut h = Sha256::new();
        for ch in big.chunks(777) {
            h.update(ch);
        }
        assert_eq!(h.finish(), sha(&big));
    }

    #[test]
    fn av_rules() {
        let (l, _) = av_static("svchost.exe", "c:\\users\\bob\\appdata\\roaming\\svchost.exe");
        assert!(l == Level::Threat);
        let (l, _) = av_static("svch0st.exe", "c:\\windows\\system32\\svch0st.exe");
        assert!(l >= Level::Susp);
        let (l, _) = av_static("svchost.exe", "c:\\windows\\system32\\svchost.exe");
        assert!(l == Level::Clean);
        let (l, _) = av_static("chrome.exe", "c:\\program files\\google\\chrome\\chrome.exe");
        assert!(l == Level::Clean);
        assert!(!cmd_check("powershell.exe", "powershell -nop -w hidden -enc AAAA", "explorer.exe").is_empty());
        assert!(cmd_check("powershell.exe", "powershell -File a.ps1", "explorer.exe").is_empty());
        assert!(!cmd_check("cmd.exe", "cmd /c x", "WINWORD.EXE").is_empty());
    }

    #[test]
    fn miner_rules() {
        let (s, _) = miner_static("xmrig.exe", "xmrig -o stratum+tcp://pool.minexmr.com:4444 -u x", "");
        assert!(s >= 80);
        let (s, _) = miner_static("chrome.exe", "chrome --type=renderer", "");
        assert_eq!(s, 0);
        let w = "4".to_string() + &"A".repeat(94);
        assert!(has_wallet(&format!("miner -u {w}.rig1")));
        assert!(!has_wallet("firefox https://example.com"));
    }

    #[test]
    fn settings_roundtrip() {
        let mut s = Settings::default();
        s.accent = 3;
        s.refresh_ms = 2000;
        s.auto_kill = true;
        let mut t = Settings::default();
        for l in s.lines().lines() {
            let kv = l.strip_prefix("S\t").unwrap();
            let (k, v) = kv.split_once('\t').unwrap();
            t.set(k, v);
        }
        assert_eq!((t.accent, t.refresh_ms, t.auto_kill), (3, 2000, true));
    }

    #[test]
    fn inspect_file_works() {
        let p = std::env::temp_dir().join("ltm_test.bin");
        std::fs::write(&p, b"MZ hello").unwrap();
        let fi = inspect_file(p.to_str().unwrap()).unwrap();
        assert!(fi.mz && fi.size == 8 && fi.sha.is_some());
        let _ = std::fs::remove_file(p);
    }
}
