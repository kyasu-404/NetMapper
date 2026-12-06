# NetMapper

NetMapper — утилита на Rust для инвентаризации сети и построения карты связей по наблюдениям. Она опрашивает явно заданные адреса, хранит снимки в SQLite и экспортирует результаты в JSON, CSV и Graphviz DOT.

## Графическое приложение

Откройте `netmapper-gui.exe` на Windows или запустите `./netmapper-gui` на Linux. Окно на egui/eframe использует ту же конфигурацию TOML и базу SQLite, что и CLI. Чтобы открыть другую рабочую область, укажите `--config путь` при запуске или выберите файл на странице «Настройки». При первом запуске кнопка «Инициализировать» создаёт пример конфигурации и базу.

- На странице «Сканирование» вставьте адреса и CIDR или импортируйте текстовый файл. Выберите профиль SNMP, нажмите «Проверить цели», затем «Начать сканирование». «Отменить» сохраняет уже полученные данные в частичном снимке.
- Профили доступа берутся из TOML. На вкладке «Данные доступа SNMP» можно ввести секреты для одного запуска. Пустые поля используют переменные окружения из профиля.
- Выберите снимок в верхней панели. В «Устройствах» доступны поиск и инвентаризация, в «Топологии» — интерактивная карта, список связей и их источники. Отдельные страницы позволяют сравнить два снимка и сохранить экспорт в формате JSON, CSV или DOT.

Сборка графического приложения для текущей системы:

```sh
cargo build --release --locked --features gui --bin netmapper-gui
```

Для Linux используйте обычную цель GNU и графическую сессию Wayland, X11 или XWayland с OpenGL. Диалоги выбора файлов на Linux используют XDG Desktop Portal. Путь к конфигурации или файлу экспорта также можно ввести прямо в окне. Консольная сборка по-прежнему запускается командой `cargo run -- …`.

## Быстрый запуск

```text
netmapper init
netmapper scan --target 192.0.2.0/28 --dry-run
netmapper scan --target 192.0.2.10 --profile office
netmapper devices list
netmapper topology
netmapper doctor
```

Файл `config.toml` создаётся в `%LOCALAPPDATA%\netmapper` на Windows и в `$XDG_CONFIG_HOME/netmapper` или `~/.config/netmapper` на Linux. Глобальный параметр `--config путь` задаёт другой файл. Относительный путь к SQLite отсчитывается от каталога конфигурации. Повторный `init` использует существующие настройки.

Встроенный [пример конфигурации](netmapper.example.toml) содержит профиль `office` для SNMPv3 authPriv с SHA-256 и AES-128. Укажите имя пользователя, настройте ему доступ к нужным MIB на чтение и передайте значения `NETMAPPER_OFFICE_AUTH` и `NETMAPPER_OFFICE_PRIV` через окружение процесса. Настройка `auth_protocol = "sha1"` позволяет использовать оборудование с HMAC-SHA-1. Для SNMPv2c раскомментируйте профиль `legacy` и задайте переменную `NETMAPPER_LEGACY_COMMUNITY` с community для чтения. Поле `snmp_versions` задаёт порядок явно разрешённых версий. После ошибки аутентификации утилита завершает SNMP-опрос узла.

Можно повторять `--target`, передавать `--targets-file` с одним IP или CIDR на строку и указывать адреса управления через `--seed`. В файле целей поддерживаются строки с комментариями `#`. IPv4 /31 использует оба адреса, а IPv4 /32 и IPv6 /128 задают один адрес. Соседи, найденные в LLDP или ARP, отображаются в графе без автоматического расширения опроса.

Без выбранного SNMP-профиля работают ICMP и явно настроенные TCP-проверки. Для ICMP используется системная команда `ping`. Успешный SNMP или ответ TCP подтверждают доступность и при отсутствии ответа ICMP. `doctor` показывает результат последнего опроса и ошибки по источникам. Недоступный SNMPv2c и отклонённый community могут одинаково проявляться таймаутом.

По умолчанию действует лимит 4096 целей, 100 запросов в секунду и 16 одновременных запросов. Таймаут SNMP включает ожидание лимита перед отправкой. Чтобы превысить настроенный `max_targets`, укажите `allow_large_scans = true` и `--allow-large`. Абсолютный предел запуска — 65 536 целей. `Ctrl+C` сохраняет собранные данные, помечает снимок как `cancelled` и завершает команду с кодом 130.

## Снимки и экспорт

```text
netmapper scans
netmapper scans --recover
netmapper devices show "<device-id>"
netmapper doctor --device "<device-id>"
netmapper topology --scan 2 --format json
netmapper diff --latest
netmapper diff --from 1 --to 2 --json
netmapper export --format json --output network.json
netmapper export --format csv --table devices --output devices.csv
netmapper export --format csv --table interfaces --output interfaces.csv
netmapper export --format csv --table links --output links.csv
netmapper export --format dot --output topology.dot
dot -Tsvg topology.dot -o topology.svg
```

`diff --latest` сравнивает два последних полностью завершённых снимка. Устройства и связи сравниваются по накопленным наблюдениям. Если различается область опроса или снимок частичный, отчёт отмечает это. Отсутствие во втором снимке означает, что объект в нём не наблюдался.

JSON содержит `schema_version`, параметры запуска, результаты проверок целей, устройства и их интерфейсы, VLAN, наблюдения, узлы сетей и связи. Временные метки — Unix seconds UTC. Для сохранения нормализованных SNMP varbinds отдельно включите `store_raw = true` до сканирования и передайте `--include-raw` при экспорте JSON. Исходные сетевые пакеты и учётные данные не сохраняются.

CSV использует UTF-8, запятую между полями, стандартное экранирование кавычек, `;` внутри списков адресов и VLAN. Пустое поле обозначает отсутствующее значение.

| Таблица | Поля |
|---|---|
| `devices` | `id, label, addresses, kind, vendor, model, serial, snmp, unknown, notes` |
| `interfaces` | `device_id, if_index, name, description, alias, type, mtu, speed_bps, admin_status, oper_status, mac` |
| `links` | `a_device, a_port, a_if_index, b_device, b_port, b_if_index, kind, confidence, vlans, sources, first_seen, last_seen, current, conflict` |

В CSV поле `sources` содержит массив JSON. Текстовые поля с признаками формулы экранируются апострофом для электронных таблиц. Экспорт создаёт новый файл.

## Как читать топологию

- **Confirmed** — две согласующиеся LLDP-записи подтверждают оба конца связи.
- **High** — односторонняя LLDP-запись содержит идентификаторы устройства и портов. Сосед без установленной идентичности остаётся отдельным узлом.
- **Inferred** — MAC найден за портом коммутации, возможно через промежуточное устройство. VLAN берётся из соответствия `dot1qVlanFdbId` и текущей таблицы VLAN.
- **Weak** — косвенное наблюдение IP/MAC или неполные либо противоречивые данные LLDP. Конфликты отмечаются в отчёте с сохранением записей.
- **Manual** — связь добавлена оператором.

Дополнительные подписи и ручные связи отображаются поверх сохранённых наблюдений.

```text
netmapper annotate device "<device-id>" --label "Коммутатор 2" --notes "Шкаф на втором этаже"
netmapper annotate link "<device-id-a>" "<device-id-b>" --notes "По монтажной схеме"
netmapper annotate link "<device-id-a>" "<device-id-b>" --remove
```

Поддерживаются стандартные IF-MIB, LLDP-MIB, BRIDGE-MIB, Q-BRIDGE-MIB, IP-MIB и ENTITY-MIB в пределах доступных OID. Записи VLAN учитываются отдельно для каждого устройства. Где устройство возвращает членство портов, JSON содержит egress, untagged и PVID. Доступность полей, включая модель и серийный номер, зависит от устройства и представления SNMP.

## Сборка и тестирование

Нужны Rust stable с поддержкой edition 2024 и C-компилятор для встроенной SQLite. На Windows команды сборки для MSVC можно выполнять в Developer PowerShell for Visual Studio.

```powershell
$env:RUSTFLAGS = "-C target-feature=+crt-static"
cargo build --release --locked --target x86_64-pc-windows-msvc
```

На Linux `cargo build --release --locked` создаёт бинарник для целевой системы сборки. Для переносимой Linux-сборки используйте окружение Rust с целевой платформой `x86_64-unknown-linux-musl`, например образ `rust:1-alpine` на x86_64. SQLite включена в сборку.

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

Интеграционные тесты запускают SNMP-агент только на loopback и используют временную базу SQLite.
