// Лёгкий диспетчер задач v0.2 (Rust + egui + sysinfo). Весь код — в одном файле.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui::{self, Align, Align2, Color32, FontId, Id, Layout, Pos2, Rect, RichText, Sense, Shape, Stroke, Vec2};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use sysinfo::{Networks, Pid, System};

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

const HIST: usize = 60; // секунд истории (меньше = меньше памяти)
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
    ("networkmanager", "Сеть", "Управляет Wi‑Fi и подключениями в Linux."),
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

#[derive(Clone, Copy, PartialEq, PartialOrd)]
enum Level {
    Clean,
    Info,
    Susp,
    Threat,
}

fn av_static(name: &str, exe: &str) -> (Level, Vec<String>) {
    let (n, e) = (name.to_lowercase(), exe.to_lowercase());
    let mut lv = Level::Clean;
    let mut why = vec![];
    let mut up = |l: Level, t: &str, lv: &mut Level, why: &mut Vec<String>| {
        if l > *lv {
            *lv = l;
        }
        why.push(t.to_string());
    };
    if HACK_TOOLS.iter().any(|h| n.contains(h)) || HACK_EXACT.contains(&n.as_str()) {
        up(Level::Threat, "Известный хакерский инструмент / троян", &mut lv, &mut why);
    }
    if FAKE_SYS.contains(&n.as_str()) && e.contains('\\') && !e.contains("\\windows\\") {
        up(Level::Threat, "Притворяется системным процессом, но лежит вне папки Windows", &mut lv, &mut why);
    }
    if is_temp(&e) {
        up(Level::Susp, "Запущен из временной папки или AppData\\Roaming", &mut lv, &mut why);
    }
    for ext in [".pdf.exe", ".doc.exe", ".docx.exe", ".jpg.exe", ".png.exe", ".txt.exe", ".xls.exe"] {
        if n.ends_with(ext) {
            up(Level::Susp, "Двойное расширение (маскировка под документ)", &mut lv, &mut why);
        }
    }
    if e.contains("\\downloads\\") || e.contains("/downloads/") {
        up(Level::Info, "Запущен прямо из папки «Загрузки»", &mut lv, &mut why);
    }
    let stem: String = n.chars().take_while(|c| *c != '.').collect();
    if stem.len() >= 12 {
        let vowels = stem.chars().filter(|c| "aeiouаеёиоуыэюя".contains(*c)).count();
        let hex = stem.chars().all(|c| c.is_ascii_hexdigit());
        if hex || (vowels as f32 / stem.len() as f32) < 0.2 {
            up(Level::Info, "Имя похоже на случайный набор символов", &mut lv, &mut why);
        }
    }
    (lv, why)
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
}

enum Action {
    Kill(u32),
    Pin(u32, bool),
    Black(String),
    Unblack(String),
    AskCrit(String, bool),
    Scan,
}

struct Confirm {
    name: String,
    make_crit: bool,
    step: u8,
}

struct ScanItem {
    pid: u32,
    name: String,
    level: Level,
    reasons: Vec<String>,
}

struct ScanState {
    pids: Vec<u32>,
    idx: usize,
    clean: usize,
    items: Vec<ScanItem>,
    started: Instant,
}

struct Report {
    total: usize,
    clean: usize,
    items: Vec<ScanItem>,
    secs: f32,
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
    filter: String,
    sort: SortBy,
    desc: bool,
    toast: Option<(String, Instant)>,
    confirm: Option<Confirm>,
    show_add: bool,
    add_input: String,
    bl_input: String,
    bl_filter: String,
    scan: Option<ScanState>,
    report: Option<Report>,
}

// ───────────── утилиты ─────────────
fn push(v: &mut VecDeque<f32>, x: f32) {
    if v.len() >= HIST {
        v.pop_front();
    }
    v.push_back(x);
}

fn fmt_bytes(b: u64) -> String {
    let b = b as f64;
    if b >= 1073741824.0 {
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

fn cfg_path() -> PathBuf {
    let base = std::env::var_os("APPDATA").or_else(|| std::env::var_os("HOME")).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    base.join("lite_taskmgr.cfg")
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
        f(ui)
    })
    .inner
}

fn chip(ui: &mut egui::Ui, text: &str, color: Color32) {
    egui::Frame::none()
        .fill(color.gamma_multiply(0.18))
        .rounding(20.0)
        .inner_margin(egui::Margin::symmetric(9.0, 2.0))
        .show(ui, |ui| ui.label(RichText::new(text).color(color).size(12.0).strong()));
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

fn sparkline(ui: &mut egui::Ui, data: &VecDeque<f32>, color: Color32, h: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), h), Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, 6.0, CARD_HI);
    if data.len() < 2 {
        return;
    }
    let step = rect.width() / (HIST as f32 - 1.0);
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

/// Кольцо с плавной анимацией значения (дёшево: egui перерисовывает кадры только пока идёт анимация).
fn ring(ui: &mut egui::Ui, id: &str, frac: f32, color: Color32, big: &str) {
    let f = ui.ctx().animate_value_with_time(Id::new(id), frac.clamp(0.0, 1.0), 0.6);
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

fn metric_card(ui: &mut egui::Ui, title: &str, color: Color32, frac: f32, big: &str, sub: &str, hist: &VecDeque<f32>) {
    card(ui, |ui| {
        ui.label(RichText::new(title).color(color).strong().size(15.0));
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ring(ui, title, frac, color, big);
            ui.vertical(|ui| {
                ui.add_space(26.0);
                ui.label(RichText::new(sub).color(TEXT_DIM).size(13.0));
            });
        });
        ui.add_space(6.0);
        sparkline(ui, hist, color, 44.0);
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

// ───────────── логика ─────────────
impl App {
    fn new() -> Self {
        let mut sys = System::new(); // не new_all(): не грузим лишнее, экономим память
        sys.refresh_cpu();
        sys.refresh_memory();
        sys.refresh_processes();
        let mut app = Self {
            cores: sys.cpus().len().max(1) as f32,
            sys,
            nets: Networks::new_with_refreshed_list(),
            last: Instant::now() - Duration::from_secs(5),
            self_pid: std::process::id(),
            cpu_hist: VecDeque::with_capacity(HIST),
            ram_hist: VecDeque::with_capacity(HIST),
            net_hist: VecDeque::with_capacity(HIST),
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
            watch_cpu: VecDeque::with_capacity(HIST),
            watch_ram: VecDeque::with_capacity(HIST),
            tab: Tab::Main,
            filter: String::new(),
            sort: SortBy::Cpu,
            desc: true,
            toast: None,
            confirm: None,
            show_add: false,
            add_input: String::new(),
            bl_input: String::new(),
            bl_filter: String::new(),
            scan: None,
            report: None,
        };
        app.load();
        app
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
        let _ = std::fs::write(cfg_path(), s);
    }

    fn say(&mut self, m: impl Into<String>) {
        self.toast = Some((m.into(), Instant::now()));
    }

    fn refresh(&mut self) {
        let dt = self.last.elapsed().as_secs_f64().clamp(0.2, 5.0);
        self.last = Instant::now();
        self.sys.refresh_cpu();
        self.sys.refresh_memory();
        self.sys.refresh_processes();
        self.nets.refresh();

        self.cpu = self.sys.global_cpu_info().cpu_usage();
        self.ram_total = self.sys.total_memory().max(1);
        self.ram_used = self.sys.used_memory();
        self.ram = self.ram_used as f32 / self.ram_total as f32 * 100.0;

        let bytes: u64 = self.nets.iter().filter(|(n, _)| *n != "lo" && !n.starts_with("lo0")).map(|(_, d)| d.received() + d.transmitted()).sum();
        self.net_speed = bytes as f64 / dt;
        self.net_peak = self.net_peak.max(self.net_speed).max(1_000_000.0);
        push(&mut self.cpu_hist, self.cpu);
        push(&mut self.ram_hist, self.ram);
        push(&mut self.net_hist, (self.net_speed / self.net_peak * 100.0) as f32);

        let mut rows = std::mem::take(&mut self.rows);
        rows.clear();
        let mut alive = HashSet::new();
        let mut to_kill: Vec<(u32, String)> = vec![];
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
            if cpu >= 40.0 {
                *h += 1;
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
            if hot >= 45 {
                score += 30;
            }
            if id != self.self_pid && !self.blacklist.is_empty() && bl_hit(&self.blacklist, name) && !is_crit(&self.critical, name) {
                to_kill.push((id, name.to_string()));
            }
            names.insert(name.to_string());
            rows.push(Row { pid: id, name: name.to_string(), cpu, mem: p.memory(), score, hot });
        }
        self.hot.retain(|k, _| alive.contains(k));
        self.stat.retain(|k, _| alive.contains(k));
        self.rows = rows;
        self.names = names.into_iter().collect();

        // чёрный список: убиваем сразу, как только процесс появился
        for (id, n) in to_kill {
            if self.sys.process(Pid::from_u32(id)).map(|p| p.kill()).unwrap_or(false) {
                self.blocked += 1;
                if self.blocked_log.len() >= 8 {
                    self.blocked_log.pop_front();
                }
                self.blocked_log.push_back(format!("⛔ {n} (PID {id}) заблокирован"));
            }
        }

        // авто-выбор процесса для слежки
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
            push(&mut self.watch_cpu, r.cpu);
            push(&mut self.watch_ram, r.mem as f32 / self.ram_total as f32 * 100.0);
        }
    }

    fn reasons_for(&self, r: &Row) -> Vec<String> {
        let mut v = self.stat.get(&r.pid).map(|s| s.1.clone()).unwrap_or_default();
        if self.stat.get(&r.pid).map_or(false, |s| s.2) && r.cpu > 15.0 {
            v.push("Запущен из temp/AppData и заметно грузит CPU".into());
        }
        if r.hot >= 45 {
            v.push(format!("Держит нагрузку CPU выше 40% уже {} с", r.hot));
        }
        v
    }

    fn detail(&self, pid: u32) -> Option<Detail> {
        let p = self.sys.process(Pid::from_u32(pid))?;
        let parent = p
            .parent()
            .and_then(|pp| self.sys.process(pp).map(|x| format!("{} (PID {})", x.name(), pp.as_u32())))
            .unwrap_or_else(|| "—".into());
        let du = p.disk_usage();
        let mut cmd = p.cmd().join(" ");
        if cmd.len() > 600 {
            cmd.truncate(600);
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

    fn scan_one(&self, pid: u32) -> Option<ScanItem> {
        let p = self.sys.process(Pid::from_u32(pid))?;
        let name = p.name().to_string();
        let exe = p.exe().map(|e| e.display().to_string()).unwrap_or_default();
        let (mut lv, mut why) = av_static(&name, &exe);
        if bl_hit(&self.blacklist, &name) {
            lv = Level::Threat;
            why.push("Находится в вашем чёрном списке".into());
        }
        if let Some(r) = self.rows.iter().find(|r| r.pid == pid) {
            let m = self.reasons_for(r);
            if r.score >= 80 {
                lv = Level::Threat;
                why.push("⛏ Признаки скрытого майнера".into());
                why.extend(m);
            } else if r.score >= 40 {
                if lv < Level::Susp {
                    lv = Level::Susp;
                }
                why.push("Похоже на майнер".into());
                why.extend(m);
            }
        }
        Some(ScanItem { pid, name, level: lv, reasons: why })
    }

    fn scan_step(&mut self) {
        if let Some(mut st) = self.scan.take() {
            for _ in 0..25 {
                if st.idx >= st.pids.len() {
                    break;
                }
                let pid = st.pids[st.idx];
                st.idx += 1;
                match self.scan_one(pid) {
                    Some(it) if it.level != Level::Clean => st.items.push(it),
                    _ => st.clean += 1,
                }
            }
            if st.idx >= st.pids.len() {
                st.items.sort_by(|a, b| b.level.partial_cmp(&a.level).unwrap_or(std::cmp::Ordering::Equal));
                self.report = Some(Report { total: st.pids.len(), clean: st.clean, items: st.items, secs: st.started.elapsed().as_secs_f32() });
            } else {
                self.scan = Some(st);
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
            Action::AskCrit(name, make) => self.confirm = Some(Confirm { name, make_crit: make, step: 1 }),
            Action::Scan => {
                let pids = self.rows.iter().filter(|r| r.pid != self.self_pid).map(|r| r.pid).collect();
                self.scan = Some(ScanState { pids, idx: 0, clean: 0, items: vec![], started: Instant::now() });
                self.report = None;
            }
        }
    }

    // ───────────── интерфейс ─────────────
    fn header(&mut self, ctx: &egui::Context) {
        let miner = self.rows.iter().find(|r| r.score >= 80).map(|r| r.name.clone());
        let susp = self.rows.iter().filter(|r| (40..80).contains(&r.score)).count();
        egui::TopBottomPanel::top("top").frame(egui::Frame::none().fill(BG).inner_margin(egui::Margin::symmetric(18.0, 12.0))).show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("⚡ Лёгкий диспетчер").size(21.0).strong());
                ui.add_space(18.0);
                for (t, tab) in [("📊 Главная", Tab::Main), ("👁 Слежка", Tab::Watch), ("⛔ Чёрный список", Tab::Black), ("🛡 Антивирус", Tab::Av)] {
                    if ui.add(egui::SelectableLabel::new(self.tab == tab, RichText::new(t).size(15.0))).clicked() {
                        self.tab = tab;
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(egui::Button::new(RichText::new("➕ Процесс").strong()).fill(C_CPU.gamma_multiply(0.25)).rounding(10.0)).on_hover_text("Запустить новый процесс").clicked() {
                        self.show_add = true;
                    }
                    if let Some(n) = &miner {
                        chip(ui, &format!("⛏ МАЙНЕР: {n}"), C_BAD);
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
        ui.columns(3, |c| {
            metric_card(&mut c[0], "🧠 Процессор", C_CPU, self.cpu / 100.0, &format!("{:.0}%", self.cpu), &format!("{} потоков", self.cores as u32), &self.cpu_hist);
            metric_card(&mut c[1], "🧩 Оперативка", C_RAM, self.ram / 100.0, &format!("{:.0}%", self.ram), &format!("{}\nиз {}", fmt_bytes(self.ram_used), fmt_bytes(self.ram_total)), &self.ram_hist);
            metric_card(&mut c[2], "📶 Wi‑Fi / сеть", C_NET, (self.net_speed / self.net_peak) as f32, &format!("{:.0}%", self.net_speed / self.net_peak * 100.0), &format!("{}\nпик: {}", fmt_speed(self.net_speed), fmt_speed(self.net_peak)), &self.net_hist);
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
        });
        ui.add_space(4.0);

        // заголовки (клик = сортировка)
        let mut new_sort = None;
        ui.horizontal(|ui| {
            ui.add_space(14.0);
            for (t, w, k) in [("Процесс", W_NAME, Some(SortBy::Name)), ("PID", W_PID, Some(SortBy::Pid)), ("CPU", W_BAR, Some(SortBy::Cpu)), ("RAM", W_BAR, Some(SortBy::Mem)), ("Тип", W_TYPE, None), ("Безопасность", W_SEC, None)] {
                let arrow = if k == Some(self.sort) { if self.desc { " ▼" } else { " ▲" } } else { "" };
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

        let (critical, ram_total, self_pid) = (&self.critical, self.ram_total, self.self_pid);
        ui.spacing_mut().item_spacing.y = 4.0;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, ROW_H, idx.len(), |ui, range| {
            for i in range {
                let r = &rows[idx[i]];
                let crit = is_crit(critical, &r.name);
                let start = ui.available_rect_before_wrap().min;
                let rect = Rect::from_min_size(start, Vec2::new(ui.available_width(), ROW_H));
                let hov = ui.rect_contains_pointer(rect);
                let accent = if r.score >= 80 { C_BAD } else if r.score >= 40 { C_WARN } else { name_color(&r.name) };
                ui.painter().rect_filled(rect, 10.0, if hov { CARD_HI } else { ROW });
                ui.painter().rect_filled(Rect::from_min_size(rect.min + Vec2::new(0.0, 8.0), Vec2::new(3.0, ROW_H - 16.0)), 2.0, accent);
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
                            if r.score >= 80 { chip(ui, "⛏ Майнер", C_BAD) } else if r.score >= 40 { chip(ui, "⚠ Подозрит.", C_WARN) } else { ui.label(RichText::new("✔ чисто").color(TEXT_DIM)); }
                        });
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if ui.small_button("👁").on_hover_text("Следить за процессом (подробности)").clicked() {
                            actions.push(Action::Pin(r.pid, true));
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
                    chip(ui, "авто-выбор: самый тяжёлый", C_CPU);
                }
                if crit { chip(ui, "🔒 критичный", C_WARN) } else { chip(ui, "обычный", C_OK) }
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
                ui.horizontal(|ui| {
                    let lbl = if crit { "🔓 Сделать не критичным" } else { "🔒 Сделать критичным" };
                    if ui.button(lbl).clicked() {
                        actions.push(Action::AskCrit(d.name.to_lowercase(), !crit));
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
                ui.label(RichText::new("📈 Нагрузка (60 с)").strong().size(15.0));
                ui.label(RichText::new(format!("CPU {:.1}%", d.cpu)).color(C_CPU));
                sparkline(ui, &self.watch_cpu, C_CPU, 46.0);
                ui.add_space(4.0);
                ui.label(RichText::new(format!("RAM {} ({:.1}% от всей)", fmt_bytes(d.mem), d.mem as f32 / self.ram_total as f32 * 100.0)).color(C_RAM));
                sparkline(ui, &self.watch_ram, C_RAM, 46.0);
            });
        });
        ui.add_space(8.0);
        card(ui, |ui| {
            ui.label(RichText::new("📄 Всё о процессе").strong().size(15.0));
            ui.add_space(4.0);
            egui::Grid::new("det").num_columns(2).spacing([20.0, 6.0]).show(ui, |ui| {
                let mut kv = |k: &str, v: String| {
                    ui.label(RichText::new(k).color(TEXT_DIM));
                    ui.add(egui::Label::new(v).wrap(true));
                    ui.end_row();
                };
                kv("Статус", d.status.clone());
                kv("Работает", d.run.clone());
                kv("Родитель", d.parent.clone());
                kv("Память (RAM)", fmt_bytes(d.mem));
                kv("Виртуальная память", fmt_bytes(d.virt));
                kv("Прочитано с диска", fmt_bytes(d.read));
                kv("Записано на диск", fmt_bytes(d.write));
                kv("Файл", d.exe.clone());
                kv("Рабочая папка", d.cwd.clone());
                kv("Командная строка", d.cmd.clone());
            });
        });
    }

    fn tab_black(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        ui.add_space(4.0);
        ui.columns(2, |c| {
            card(&mut c[0], |ui| {
                ui.label(RichText::new("⛔ Чёрный список").strong().size(16.0));
                ui.label(RichText::new("Процессы отсюда закрываются сразу при запуске.").color(TEXT_DIM).size(12.0));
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
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("🛡").size(40.0));
                ui.vertical(|ui| {
                    ui.label(RichText::new("Антивирус: проверка всех процессов").strong().size(18.0));
                    ui.label(RichText::new("Эвристика: майнеры, подделки системных процессов, запуск из temp, хакерские утилиты, чёрный список.").color(TEXT_DIM).size(12.0));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let busy = self.scan.is_some();
                    if ui.add_enabled(!busy, egui::Button::new(RichText::new(if busy { "Проверяю…" } else { "🔍 Запустить проверку" }).strong().size(15.0)).fill(C_OK.gamma_multiply(0.3)).rounding(10.0)).clicked() {
                        actions.push(Action::Scan);
                    }
                });
            });
            if let Some(st) = &self.scan {
                ui.add_space(8.0);
                let f = st.idx as f32 / st.pids.len().max(1) as f32;
                ui.add(egui::ProgressBar::new(f).fill(C_OK).text(format!("{} / {}", st.idx, st.pids.len())));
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
                    ui.label(RichText::new(format!("за {:.1} с", r.secs)).color(TEXT_DIM).size(12.0));
                });
            }
        });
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
                    ui.painter().rect_filled(rect, 10.0, ROW);
                    ui.painter().rect_filled(Rect::from_min_size(rect.min + Vec2::new(0.0, 8.0), Vec2::new(3.0, 38.0)), 2.0, col);
                    ui.allocate_ui_at_rect(rect, |ui| {
                        ui.set_min_size(rect.size());
                        ui.horizontal(|ui| {
                            ui.add_space(14.0);
                            cell(ui, 150.0, 50.0, |ui| ui.label(RichText::new(icon).color(col).strong()));
                            cell(ui, 440.0, 50.0, |ui| {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 0.0;
                                    ui.add(egui::Label::new(RichText::new(format!("{}  (PID {})", it.name, it.pid)).strong()).truncate(true));
                                    ui.add(egui::Label::new(RichText::new(it.reasons.join(" • ")).size(11.5).color(TEXT_DIM)).truncate(true));
                                });
                            });
                            ui.spacing_mut().item_spacing.x = 6.0;
                            if ui.small_button("👁 Детали").clicked() {
                                actions.push(Action::Pin(it.pid, true));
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

    fn windows(&mut self, ctx: &egui::Context) {
        // двойное подтверждение смены критичности
        if let Some(c) = &mut self.confirm {
            let mut done: Option<bool> = None; // Some(true) = применить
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
                let res = std::process::Command::new(prog).args(parts).spawn();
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
        if self.last.elapsed() >= Duration::from_millis(900) {
            self.refresh();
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

        egui::CentralPanel::default().frame(egui::Frame::none().fill(BG).inner_margin(egui::Margin::symmetric(18.0, 0.0))).show(ctx, |ui| match self.tab {
            Tab::Main => self.tab_main(ui, &mut actions),
            Tab::Watch => egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| self.tab_watch(ui, &mut actions)).inner,
            Tab::Black => self.tab_black(ui, &mut actions),
            Tab::Av => self.tab_av(ui, &mut actions),
        });

        self.windows(ctx);
        for a in actions {
            self.apply(a);
        }

        // Экономия ресурсов: без анимаций и проверки перерисовка раз в секунду
        if self.scan.is_some() {
            ctx.request_repaint();
        } else {
            ctx.request_repaint_after(Duration::from_millis(1000));
        }
    }
}

fn main() -> eframe::Result<()> {
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1200.0, 800.0]).with_min_inner_size([1120.0, 600.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Лёгкий диспетчер задач",
        opts,
        Box::new(|cc| {
            let mut v = egui::Visuals::dark();
            v.panel_fill = BG;
            v.window_rounding = 14.0.into();
            v.window_fill = CARD;
            v.widgets.inactive.rounding = 8.0.into();
            v.widgets.hovered.rounding = 8.0.into();
            v.widgets.active.rounding = 8.0.into();
            v.selection.bg_fill = C_CPU.gamma_multiply(0.5);
            cc.egui_ctx.set_visuals(v);
            Box::new(App::new())
        }),
    )
}
