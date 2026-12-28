# VPN Tunnel Enforcer — рабочее пространство Rust

Исходники клиента 2.0.0 для Windows 10/11 x64: Rust 2024 (rustc 1.99), интерфейс на
Dioxus 0.7.10 desktop в WebView2 в одном процессе с бэкендом, движки sing-box 1.14.4 и Xray 26.11.9 —
дочерние процессы. Режим «Прокси» (loopback-вход `mixed` + системный прокси пользователя) прав не требует.
«Туннель» (TUN Wintun) и WFP kill switch идут через службу-помощник `vpnte-service` (LocalSystem, движок
внутри неё; крейт `service`), которую установщик ставит без вопросов — Windows показывает своё окно один
раз; без службы — только когда приложение запущено от имени администратора, иначе работает «Прокси», а в
настройках есть кнопка «Установить службу-помощник». Поставка — установщик на пользователя и переносной
zip. [Обзор продукта](../README.md).

Прежний клиент на Electron/TypeScript (`src/`, `scripts/`, `native/`, `package.json` и др.) удалён; его
данные приложение один раз импортирует, а следы в системе убирает крейт `cleanup`.

## Что где

```
Cargo.toml          рабочее пространство: версии зависимостей, общие lints, профили сборки
.cargo/config.toml  статический CRT, алиас `cargo xtask`
crates/<имя>/       крейты `vpnte-<имя>`; карты API и журналы прогресса — рядом с кодом
crates/CONTRACT.md  общие решения и правила для всех крейтов
xtask/              сборка: закрепление движков, NSIS, dist, smoke-install
installer/          сценарий NSIS (на пользователя), шимы vpnte-proxy.cmd/.ps1, лицензии
resources/          engines.toml (закрепы SHA-256), наборы правил .srs; движки кладёт `cargo xtask engines`
tools/windows-lab/  проверки на отдельной Windows и наборы тестов для стенда
docs/architecture/  устройство рабочего пространства и порядок ревью
docs/history/       архив: разбор PR #24 (Electron) и справочная записка по Android
```

## Сборка, запуск, тесты

```bash
cargo xtask engines            # скачать закреплённые sing-box, Xray, Wintun, сверить SHA-256, заполнить resources/
cargo xtask verify             # resources/ совпадает с resources/engines.toml
cargo build -p vpnte-app       # target/debug/vpn-tunnel-enforcer.exe
cargo test --workspace --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo xtask nsis               # закреплённый компилятор нужен и тестам WebView2 на Windows
cargo test --manifest-path xtask/Cargo.toml --target-dir target/xtask --locked
cargo xtask dist               # target/dist/: установщик, переносной архив, служба и checksums.txt
cargo xtask                    # список всех команд
```

Переменные окружения:

| Переменная | Значение |
| --- | --- |
| `VPNTE_RESOURCES_DIR` | папка движков; по умолчанию `<папка exe>\resources`. Для `cargo run -p vpnte-app` — абсолютный путь к `resources/` этого каталога |
| `VPNTE_DATA_DIR` | папка данных вместо `%APPDATA%\VPN Tunnel Enforcer\` (удобно, чтобы не трогать свои данные) |
| `VPNTE_LEGACY_DIR` | папка данных старой версии вместо `%APPDATA%\vpn-tunnel-enforcer\` (только чтение) |
| `VPNTE_LAN_TESTS` | включает тесты, которые слушают адрес в локальной сети (в CI; локально брандмауэр спрашивает разрешение) |

Тесты, которые нельзя запускать на рабочей машине, помечены `#[ignore]`: `elevated_*` требуют прав
администратора (настоящие объекты WFP, TUN, захват пакетов), `system_*` меняют реальные настройки
пользователя (системный прокси, значение `Run`). Обе группы запускает только CI на одноразовом раннере с
правами администратора: `cargo test --workspace -- --ignored --test-threads=1`.

## Крейты

В таблице — прямые зависимости от других крейтов проекта на Windows. Названия ведут к контрактам:
у `base` это исходный код, у `app` — карта сервисов, у остальных — `API.md`. Точный состав — в
`Cargo.toml` каждого крейта, общие правила — в [CONTRACT.md](crates/CONTRACT.md).

| Крейт | Зависит от | Что внутри |
| --- | --- | --- |
| [`base`](crates/base/src/) | — | общий контракт: `AppError`, `Msg`, общие перечисления, поиск строк i18n, настройки HTTP/TLS |
| [`core`](crates/core/API.md) | base | папки данных, JSON-документы с атомарной записью, секреты DPAPI, настройки, редактирование логов, журналы, разбор адресов, SOCKS5, разрешение имён, реестр операций, чтение данных старой версии |
| [`winnet`](crates/winnet/API.md) | base | Win32: адаптеры и маршруты, процессы и Job Object, счётчики, ICMP, WFP, экспорт конфигурации, реестр, окружение, системный прокси, права, автозапуск, единственный экземпляр, буфер обмена, события питания, уведомления, схемы ссылок |
| [`profiles`](crates/profiles/API.md) | base | модель профиля, импорт, генератор конфигурации sing-box, граф Xray, экспорт; без ввода-вывода |
| [`view`](crates/view/API.md) | base | чистая логика стартовой страницы и маскота |
| [`ui`](crates/ui/API.md) | base, view | интерфейс Dioxus: окно, оболочка, «Пломба», маскот, трей, все страницы; трейты `XxxApi` и демо-бинарники `demo_*` |
| [`update`](crates/update/API.md) | base, core | подписанная лента обновлений minisign (приложение, движки, служба), загрузка и хранилище движков |
| [`servers`](crates/servers/API.md) | base, core, profiles | список серверов, группы, подписки, выбор, архив, фоновое обновление |
| [`engine`](crates/engine/API.md) | base, core, winnet, profiles, update | конфигурации sing-box и Xray, процессы, Clash API, маршрутизация и DNS, Smart RU, проверка SHA-256 движков |
| [`forensics`](crates/forensics/API.md) | base, core, winnet | статистика трафика, история доменов, код pktmon + ETW (в приложении захват пока не подключён), архив диагностики |
| [`automation`](crates/automation/API.md) | base, core, winnet | расписание, ротация, AutoPilot, адаптивный обход, обратимые настройки «Прокси», защита браузеров |
| [`probes`](crates/probes/API.md) | base, core, winnet, profiles, engine | IP и утечки, диагностика, доступность, скорость, пинги, здоровье ключей, живая проверка |
| [`tunnel`](crates/tunnel/API.md) | base, core, winnet, profiles, engine | актор подключения, захват (TUN или прокси), жизненный цикл, конечный автомат, история |
| [`proxies`](crates/proxies/API.md) | base, core, winnet, profiles, engine | слоты внешних прокси, API управления на `127.0.0.1:17873`, `vpnte-proxy.exe` |
| [`cleanup`](crates/cleanup/API.md) | base, core, winnet | одноразовое удаление следов старой версии (только от администратора) |
| [`service`](crates/service/API.md) | base, core, winnet, profiles, engine, probes, tunnel, update | служба-помощник `vpnte-service.exe` (LocalSystem): SCM-хост, канал (протокол 5), сессия TUN и WFP kill switch, перепроверки, песочница движков, самообновление |
| [`app`](crates/app/SERVICES.md) | все | бинарник `vpn-tunnel-enforcer` (`VPN Tunnel Enforcer.exe`): запуск, реализации `XxxApi` над бэкендом, `--setup`, `--crash-watch`, `--restore-proxy` |

[Схема работы и порядок ревью](docs/architecture/README.md).

## Сторонние сервисы

Каждый внешний адрес, к которому обращается клиент, перечислен в [разделе «Сторонние сервисы»](../README.md#сторонние-сервисы): на нём держится обещание сайта «без аналитики и телеметрии». Новый внешний запрос
добавляйте в тот же коммит туда же: что, зачем, когда и идёт ли он через VPN.

## Что проверено и что нет

[Результаты и ограничения](../README.md#что-проверено-и-что-нет) приведены для конкретной версии кода.
[Сценарии приёмки](../docs/04-приёмочные-тесты/README.md) и [подготовка стенда](tools/windows-lab/README.md)
описывают, что нужно проверить отдельно. [Вопросы владельцу и решения](../ВОПРОСЫ-ВЛАДЕЛЬЦУ.md).
