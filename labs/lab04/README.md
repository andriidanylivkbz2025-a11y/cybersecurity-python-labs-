# Лабораторна робота №4 — Інтеграція із зовнішніми Web API та автоматизоване тестування (Варіант 4)

Консольна утиліта для отримання запису про вразливість CVE з **NVD CVE API 2.0** (або локального JSON-файла), перевірки структури відповіді, вибору оцінки **CVSS v3.1** та формування JSON-звіту за правилом Варіанта №4.

## Варіант та правило відбору

- **Студент:** Данилів Андрій Павлович, група КБ-21з (`shared/student.py`)
- **Варіант:** `4` — *Відсутність потрібної взаємодії користувача*
- **Правило відбору (`review`):** `score >= 8.0` і `cvssData["userInteraction"] == "NONE"` у тій самій вибраній оцінці CVSS v3.1 (пріоритет має перший елемент `type="Primary"`, за його відсутності — перший елемент `cvssMetricV31`).
- **Можливі значення `decision`:** `not_found`, `rejected`, `insufficient_data`, `review`, `other`.

## Встановлення залежностей

Усі команди виконуються з кореня репозиторію `cybersecurity-python-labs-` в активованому `.venv` (Python 3.12+):

```bash
pip install requests pytest ruff
```

## Запуск утиліти

### 1. Локальний режим (без звернень до мережі)

```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

### 2. Онлайн-режим (поодинокий запит до NVD API 2.0)

```bash
python -m labs.lab04.main --cve CVE-2021-44228
```

За потреби можна передати ключ доступу через змінну середовища (не зберігайте реальний ключ у файлах проєкту):

```bash
NVD_API_KEY="your-key-here" python -m labs.lab04.main --cve CVE-2021-44228
```

## Формат JSON-звіту

Успішний запуск (код завершення `0`) друкує у `stdout` один JSON-об'єкт із ключами:
`cve_id`, `variant`, `description`, `vuln_status`, `cvss_version`, `score`, `score_source`, `vector`, `rule` (`threshold`, `field`, `expected`), `observed`, `decision`.

Коди завершення:
- `0` — дані опрацьовано та сформовано звіт (включно з `not_found` і `insufficient_data`);
- `1` — помилка мережі, HTTP-помилка, некоректний JSON, помилка читання файла або порушення структури даних;
- `2` — некоректні аргументи командного рядка або номер варіанта.

## Перевірка тестами та стилем коду

Автоматичні тести повністю ізольовані від мережі (`labs/lab04/tests/conftest.py` блокує `requests.sessions.Session.request` і очищає `NVD_API_KEY`):

```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```
