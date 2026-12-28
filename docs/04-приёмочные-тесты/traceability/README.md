# Проверка структуры приёмочных тестов (`traceability/`)

Скрипт `check-coverage.py` проверяет актуальный набор из 30 приёмочных тестов Rust 2.0 (`../01-*.md` … `../06-*.md`):

- каждый тест имеет уникальный `AT-XX-NNN`, совпадающий с номером файла;
- присутствуют поля `**Уровень:**`, `**Проверка:**` и `**Оракул:**`;
- все упомянутые крейты (`vpnte-*`, `xtask`) реально существуют в `vpn-tunnel-enforcer/`;
- в текстах нет устаревших ссылок на Electron/React/Vitest/PowerShell (`BrowserWindow`, `ipcRenderer`, `safeStorage`, `fast-check`, `netsh advfirewall` и др.).

Запуск:

```bash
python3 check-coverage.py         # exit 0, если структура набора валидна
python3 check-coverage.py --json  # машиночитаемая сводка
python3 -B test_coverage.py       # автотесты самого скрипта
```

Скрипт проверяет структуру и актуальность спецификации тестов, а не заменяет запуск `cargo test --workspace` и Windows 11 Sandbox.
