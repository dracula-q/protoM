# Руководство по клиентам protoM (Linux, Windows, Android)

Полное описание возможностей, установки, настройки и команд клиентов protoM для **Linux (amd64)**, **Windows (amd64)** и **Android (arm64-v8a)**.

- Протокол и криптография: [protocol.md](protocol.md)
- Сервер, ретранслятор, Admin API и метрики: [README.md](../README.md)
- Дизайн-система: [design-system.md](design-system.md)
- English guide: [clients.md](clients.md)

---

## 1. Какие программы входят в проект

| Программа | Платформы | Назначение |
| --- | --- | --- |
| **`protom-gui`** | Linux, Windows | Основной графический клиент (Gio): трей, автозапуск, автоподключение, подписки, раздельное туннелирование, Kill Switch, график скорости, журнал, диагностика, автообновление, RU/EN. |
| **`protom-desktop`** | Linux, Windows | Консольный клиент и демон управления профилями, подписками, настройками, обновлениями, а также минимальный привилегированный **TUN helper** (`protom-desktop helper`). |
| **`protom-client`** | Linux, Windows, Android CLI | Минималистичный статический CLI-клиент только для локального SOCKS5/HTTP из обычного `client.json` (для серверов, роутеров и скриптов). |
| **Android-приложение** | Android 8.0+ (API 26+) | Нативный клиент на Kotlin + Jetpack Compose + `gomobile` (`VpnService`), с поприложенческим раздельным туннелированием, Quick Settings Tile, автозапуском при загрузке и RU/EN. |
| **`protom-server`** / **`protom-relay`** | Linux (`amd64`, `arm64`) | Выходной сервер (с Admin HTTP API, `/sub/{token}` и Prometheus `/metrics`) и слепой ретранслятор (с `/metrics`). |

---

## 2. Режимы работы десктопных клиентов

1. **`local`** — локальные прокси `SOCKS5` и `HTTP/HTTPS` на `127.0.0.1` без изменения сетевых настроек ОС и без прав администратора.
2. **`system-proxy`** — дополнительно автоматически настраивает системный прокси ОС и сохраняет исходные настройки в журнал восстановления:
   - **Linux**: независимо сохраняет и восстанавливает механизмы **GNOME** (`gsettings`) и **KDE** (`kioslaverc` + D-Bus); при внешнем изменении настроек пользователем не затирает их.
   - **Windows**: `WinINet` (без прав администратора).
3. **`tun`** — полный системный туннель через пользовательский TCP/IP-стек **gVisor** (`internal/tunnel/`):
   - Маршрутизирует **IPv4 и IPv6** (политика `-ipv6 block` или `-ipv6 tunnel`), предотвращая обход туннеля по IPv6.
   - **DNS на Linux (без зависимости от `systemd-resolved`)**:
     - Автоматический каскад из 3 уровней:
       1. `systemd-resolved` (`resolvectl`) — используется только если демон реально запущен;
       2. `resolvconf` (`openresolv`);
       3. Прямое атомарное управление `/etc/resolv.conf` с сохранением исходного файла/симлинка в `/run/protom-resolv.backup` и автоматическим восстановлением (работает в Arch/Niri/NetworkManager и минимальных дистрибутивах).
     - Внутри TUN включён **перехват порта 53 (UDP и TCP)** (как в Throne / sing-box): любые DNS-запросы, попавшие в TUN, перехватываются виртуальным резолвером и отвечают с исходным IP сервера назначения.
   - Блокирует QUIC (`UDP/443`) при `block_quic: true`, чтобы браузеры переходили на TCP.
   - Кэширует IP-адреса серверов protoM до переключения DNS (применяется и к TCP, и к UDP) и автоматически обновляет обходные маршруты при смене сети.

---

## 3. Привилегированный TUN helper (`protom-desktop helper`)

На Linux и Windows открытие системного TUN-устройства, добавление маршрутов, настройка DNS и системный Kill Switch требуют прав `root` / Администратора. Чтобы **не запускать графический клиент `protom-gui` от `root`**, используется минимальный процесс-хелпер:

```bash
# Linux: запустить хелпер от root, разрешив доступ вашему пользователю
sudo ./protom-desktop helper --allow-uid "$(id -u)"
```

Как это устроено и почему безопасно:
- Хелпер не имеет доступа к профилям, ключам, ссылкам `protom://` и содержимому трафика.
- Принимает только строго ограниченные локальные IPC-операции (`tun.up`, `tun.down`, `tun.status`, `tun.update_bypass`, `tun.kill_switch`) по аутентифицированному Unix-сокету (`0600` + `SO_PEERCRED`) или Windows Named Pipe (SDDL ACL).
- **Linux**: передаёт клиенту файловый дескриптор TUN и lease-сокет через `SCM_RIGHTS`.
- **Windows**: открывает защищённый Named Pipe для двусторонней передачи L3-пакетов.
- **Защита от падения клиента**: время жизни TUN привязано к клиентскому процессу — при краше или `SIGKILL` клиента ядро мгновенно закрывает lease/pipe, и хелпер автоматически снимает TUN, маршруты IPv4/IPv6 и восстанавливает DNS.

---

## 4. Полное описание функционала

### Профили, шифрование и режим `--memory-only`
- Импорт одиночных ссылок `protom://`, многострочных списков ссылок и JSON-конфигов (`client.json`). Сырые ссылки и секреты в аргументах командной строки намеренно запрещены — используйте `--file` или `stdin`.
- Целиковое шифрование профилей (`XChaCha20-Poly1305`) с хранением ключей в системном хранилище:
  - Linux: Secret Service (GNOME Keyring / KeePassXC / KWallet)
  - Windows: DPAPI
  - Android: Android Keystore
- Межпроцессная блокировка каталога (`flock` / `LockFileEx`) и версионирование `profiles.json` защищают от потери профилей при параллельной работе GUI и CLI.
- Режим `--memory-only` держит профили и настройки строго в ОЗУ (файлы `profiles.json` и `settings.json` не создаются). При последующем включении системного хранилища профили переносятся атомарно с сохранением ID и выбора (`MigrateFrom`).

### Подписки по URL и автообновление
- Поддерживаются URL `http://` и `https://`, отдающие:
  - список ссылок `protom://` (обычный текст или Base64 / URL-safe Base64);
  - JSON-массив или `{"profiles": [...]}`.
- Читаются стандартные заголовки:
  - `Profile-Title` (включая `base64:...`)
  - `Profile-Update-Interval` (часы)
  - `Subscription-Userinfo` (`upload=...; download=...; total=...; expire=...`) — отображается полосой расхода трафика и датой истечения в GUI и Android.
- При обновлении подписки обновляются/добавляются/удаляются только профили этой подписки (ID совпадающих серверов сохраняются, чтобы не сбрасывался выбранный профиль), а вручную импортированные профили не затрагиваются.
- Фоновый планировщик автоматически обновляет подписки с включённым `AutoUpdate` по расписанию.

### Раздельное туннелирование (Split Tunneling)
- Три режима:
  - `disabled` (`Выкл.`) — весь трафик идёт через VPN;
  - `exclude` (`Исключить`) — указанные домены, подсети CIDR (и приложения на Android) идут напрямую мимо VPN;
  - `include` (`Только они`) — через VPN идут только указанные домены, CIDR (и приложения на Android), остальной трафик идёт напрямую.
- Работает во всех режимах: `SOCKS5`, `HTTP`, `TUN` (через DNS-сниффинг с кэшем IP и проверку CIDR) и на Android через `VpnService.Builder` (`addDisallowedApplication` / `addAllowedApplication`).
- В режиме `include` на Android выбор только приложений направляет весь их трафик в VPN. Если также указаны домены или подсети, в VPN идёт трафик выбранных приложений к этим адресам.
- В TUN правила доменов зависят от видимых запросов DNS на порту 53. При общем IP у двух известных доменов приоритет получает VPN на время действия записи. При DoH, DoT или использовании старого системного кэша клиент может не узнать домен. В режиме `include` неизвестные адреса вне выбранных подсетей идут напрямую.

### Kill Switch
- При неожиданном обрыве сессии (например, потере TUN или остановке helper) Kill Switch удерживает блокировку исходящего трафика (не срабатывает при штатном нажатии «Отключить»):
  - **Linux**. Нужны `ip` и `nft`. До изменения маршрутов helper устанавливает временный фильтр с политикой `drop`. Когда TUN готов, он разрешает трафик через TUN, loopback, служебный ICMPv6 и соединения с VPN по указанным адресам и портам. Если таблица маршрутизации `51820` уже занята или таблица `inet protom_killswitch` принадлежит другой программе, клиент остановит подключение и сообщит о конфликте.
  - **Раздельное туннелирование на Linux**. При включённом Kill Switch клиент проверяет домены и подсети внутри туннеля. Для разрешённых прямых соединений helper ставит метку на отдельные TCP- и UDP-сокеты через закрытый канал текущей сессии. Привязка другого приложения к сетевому интерфейсу этого разрешения не даёт. Если оба процесса завершаются аварийно, фильтр остаётся в ядре, а сокеты клиента закрываются.
  - **Обновление на Linux**. Перед заменой файлов штатно отключите VPN и завершите старый helper. Обновляйте клиент и helper вместе. Для раздельного туннелирования с Kill Switch им нужен один и тот же протокол передачи дескрипторов.
  - **Windows**: устанавливает blackhole-маршруты IPv4 и IPv6 (оставляя обходные маршруты только до серверов protoM и loopback; без фильтрации портов на уровне IP) с журналом аварийного восстановления. Включается до снятия TUN, чтобы не было окна утечки.
  - **Android**: удерживает TUN-интерфейс в fail-closed режиме блокировки до явного отключения/переподключения + в настройках есть быстрый переход в системный Always-on VPN («Блокировать подключения без VPN»). При сбое создания блокирующего интерфейса статус защиты не выставляется как активный. Для защиты при завершении процесса приложения включите системную блокировку подключений без VPN.
- В интерфейсе появляется контрастный баннер с кнопками «Переподключить» и «Снять блокировку».

### Системный трей, сворачивание, автозапуск, автоподключение и сон
- **Системный трей** (без CGO):
  - Linux: D-Bus **StatusNotifierItem** (`org.kde.StatusNotifierItem` + `com.canonical.dbusmenu`) — работает в Waybar/Niri, KDE, GNOME AppIndicator, Sway, Hyprland.
  - Windows: Win32 `Shell_NotifyIconW`.
  - В меню трея: Показать/Скрыть, Подключить/Отключить, переключение режима (`local`/`system-proxy`/`tun`), текущий статус и Выход.
- **Сворачивание в трей**: при включённой настройке закрытие окна `protom-gui` прячет окно в трей без разрыва VPN; флаг `-minimized` запускает сразу в трее.
- **Автозапуск**: Linux — `~/.config/autostart/protom.desktop` (с `-minimized`); Windows — `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`; Android — `BootReceiver` (`BOOT_COMPLETED`).
- **Автоподключение и сохранение выбора**: выбранный профиль, режим и все параметры сохраняются в `settings.json` (или Android-хранилище) и восстанавливаются при запуске.
- **Восстановление после сна**: отслеживаются `PrepareForSleep` (Linux D-Bus `login1`), `WM_POWERBROADCAST` (Windows), скачки системных часов и Doze/ScreenOn (Android) — при пробуждении сбрасываются зависшие пулы соединений и обновляются обходные маршруты.

### График скорости, журнал, диагностика и экспорт бандла
- На главном экране (Desktop + Android) во время работы отображается живая скорость (`↑ / ↓`) и 60-секундный монохромный график TX/RX.
- В окне **Диагностика** (`DiagnosticsSheet`) доступны две вкладки:
  - **Диагностика**: проверка доступности серверов (`Probe`) и полная отменяемая проверка канала (`Diagnose`).
  - **Журнал**: кольцевой буфер событий с фильтрацией по уровню (`Все`/`Info`/`Warn`/`Error`), поиском, копированием и очисткой. Все секреты, ключи, `protom://` и токены `/sub/` автоматически вырезаются.
- **Экспорт бандла**: сохраняет очищенный от секретов JSON-отчёт (состояние сессии, диагностика, журнал) с правами `0600` на десктопе или открывает системное меню «Поделиться» на Android.

### Автообновление приложения
- Проверяет релизы (GitHub Releases API или собственный URL манифеста), сравнивает semver-версии, скачивает архив/APK и **строго проверяет SHA-256 по `SHA256SUMS`** (при несовпадении файл удаляется).
- На десктопе безопасно заменяет бинарник с резервной копией `.old` и перезапускает приложение; на Android сохраняет и запускает установку APK.

### Локализация и Android Quick Settings Tile
- Полный интерфейс на **русском и английском** языках с режимом `Авто` (по локали ОС) и мгновенным переключением без перезапуска на Desktop (включая меню трея) и Android.
- На Android добавлена **плитка быстрых настроек (Quick Settings Tile)** в шторке уведомлений для включения/выключения VPN в одно нажатие.

---

## 5. Запуск и справочник команд

### Десктопный GUI (`protom-gui`)

```bash
# Linux amd64 (Wayland / X11 + EGL / Vulkan)
./bin/protom-gui

# Запуск сразу свёрнутым в трей
./bin/protom-gui -minimized

# Эфемерный режим без записи на диск
./bin/protom-gui -memory-only

# Windows amd64 (wintun.dll рядом с exe или через -wintun-dll)
.\protom-gui.exe
```

Флаги `protom-gui`:
- `-state-dir <dir>` — каталог для профилей, настроек и журналов восстановления
- `-memory-only` — работа только в ОЗУ (без `profiles.json` и `settings.json`)
- `-minimized` — запуск скрытым в системном трее (если трей доступен)
- `-wintun-dll <path>` — путь к каталогу или файлу `wintun.dll` (Windows)
- `-tun-name`, `-tun-cidr`, `-tun-dns` — параметры TUN-интерфейса
- `-ipv6 block|tunnel` — политика IPv6 для TUN (по умолчанию `block`)
- `-version` — вывести версию и выйти

Горячие клавиши в GUI: `Ctrl+,` — Настройки.

### Десктопный CLI (`protom-desktop`)

```bash
# Валидация профиля в памяти (без открытия портов)
protom-desktop validate --file configs/client.example.json

# Импорт профиля из файла или stdin
protom-desktop import --file my-profile.json --name "Home"
cat my-profile.link | protom-desktop import --name "VPS"

# Управление профилями
protom-desktop profiles list
protom-desktop profiles rename --id <ID> --name "New Name"
protom-desktop profiles delete --id <ID>

# Запуск сессии (local | system-proxy | tun)
protom-desktop start --profile <ID> --mode tun --kill-switch
protom-desktop start --profile <ID> --mode local --split-mode exclude --split-domain "local.lan,example.org" --split-cidr "10.0.0.0/8"

# Однопроцессный запуск в режиме memory-only из файла или stdin
protom-desktop start --memory-only --file configs/client.example.json --mode local
cat my-profile.json | protom-desktop start --memory-only --file - --mode local

# Управление запущенной сессией по локальному IPC
protom-desktop status
protom-desktop stop

# Проверка доступности и полная диагностика
protom-desktop probe --profile <ID>
protom-desktop diagnose --profile <ID>

# Подписки по URL
protom-desktop sub add --url https://example.com/sub/<TOKEN> --name "Main" --auto-update --interval 12
protom-desktop sub list
protom-desktop sub update                    # обновить все
protom-desktop sub update --id <SUB_ID>      # обновить одну
protom-desktop sub remove --id <SUB_ID> --delete-profiles

# Настройки
protom-desktop settings show
protom-desktop settings set \
  --language ru \
  --autostart=true \
  --auto-connect=true \
  --minimize-to-tray=true \
  --kill-switch=true \
  --split-mode exclude \
  --split-domain "local.lan" \
  --split-cidr "192.168.0.0/16"

# Проверка и установка обновлений
protom-desktop update check
protom-desktop update apply

# Привилегированный TUN helper (для работы GUI/CLI в режиме TUN без root)
sudo protom-desktop helper --allow-uid "$(id -u)"

# Проверить или снять оставшуюся блокировку Kill Switch в helper после аварии
protom-desktop kill-switch status
protom-desktop kill-switch disengage
```

---

## 6. Сборка из исходников

```bash
# Linux-клиенты (bin/protom-desktop + bin/protom-gui)
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid=" -o bin/protom-desktop ./cmd/protom-desktop
CGO_ENABLED=1 go build -tags novulkan -trimpath -ldflags="-s -w -buildid=" -o bin/protom-gui ./cmd/protom-gui
# (при наличии vulkan-headers флаг -tags novulkan не нужен)

# Все клиентские релиз-артефакты (Linux, Windows и Android при наличии SDK/NDK/gomobile)
bash scripts/build-clients.sh

# Сервер, ретранслятор и консольный клиент (dist/)
bash scripts/build.sh
```

Для Android на хосте с JDK 21, Android SDK 35, NDK `27.2.12479018` и `gomobile` (версии зафиксированы в [scripts/versions.env](../scripts/versions.env)):

```bash
adb install -r dist/clients/protom-android-arm64-debug.apk
(cd android && ./gradlew :app:testDebugUnitTest :app:lintDebug :app:assembleDebug)
```
