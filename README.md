# Лёгкий диспетчер задач v0.3 (Rust + egui)

Сборка и запуск (нужен свежий Rust, https://rustup.rs):

    cargo run --release

Готовый файл: target/release/lite_taskmgr(.exe)

Для замены стандартного диспетчера Windows, закрытия чужих процессов и чтения путей
системных процессов запускайте от имени администратора.

Файлы настроек (APPDATA на Windows, HOME на Linux/macOS):
- lite_taskmgr.cfg — настройки, чёрный список, критичные процессы
- lite_taskmgr_hashes.txt — ваша база вредоносных SHA-256 (по одному в строке, # — комментарий)

## Установщик (Inno Setup)

1. Установите Inno Setup 6.3+ : https://jrsoftware.org/isinfo.php
2. Запустите `build_installer.bat` — он соберёт программу и установщик.
   (Или выполните `cargo build --release`, откройте `installer.iss` в Inno Setup и нажмите Compile.)
3. Готовый установщик: `installer_output\LiteTaskMgr_Setup_0.3.0.exe`

В установщике можно отметить: ярлык на рабочем столе, автозапуск, замену диспетчера Windows.
При удалении замена диспетчера снимается автоматически.
