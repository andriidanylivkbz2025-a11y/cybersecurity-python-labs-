# Лабораторна робота №3 — FastAPI та SQLite (Варіант 4)

## Предметна область
**Облік подій автентифікації** — веб-API сервісу збереження підсумків спостереження за автентифікацією.
* **Категорії:** `failed_login` (`id=1`), `blocked_account` (`id=2`), `mfa_failure` (`id=3`).
* **Поле `value`:** кількість подій у спостереженні (`int >= 0`, SQLite `INTEGER`).
* **Одиниця вимірювання:** `events`.
* **Поріг реагування:** `20` подій.
* **Дозволені статуси (`status`):** `new`, `in_progress`, `done`.

## Встановлення залежностей
З кореня репозиторію в активованому віртуальному середовищі (`.venv`):

```bash
source .venv/bin/activate
pip install -r requirements.txt
```

## Ініціалізація та початкове заповнення бази
```bash
python -m labs.lab03.database
python -m labs.lab03.seed
```
Повторний запуск `python -m labs.lab03.seed` залишає наявні дані без змін і не створює дублікатів.

## Запуск Web API
```bash
uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000
```
* Swagger UI: `http://127.0.0.1:8000/docs`
* OpenAPI JSON: `http://127.0.0.1:8000/openapi.json`

## Приклади запитів (`curl`)

```bash
# Службові маршрути та категорії
curl -i "http://127.0.0.1:8000/ping"
curl -i "http://127.0.0.1:8000/student"
curl -i "http://127.0.0.1:8000/categories"

# Фільтрація та пагінація
curl -i "http://127.0.0.1:8000/records?category_id=1&status=new&limit=5&offset=0"

# Створення запису (201 Created)
curl -i -X POST "http://127.0.0.1:8000/records" \
  -H "Content-Type: application/json" \
  -d '{"code":"V04-TEST","title":"Інтервал автентифікації тест","category_id":1,"value":25,"status":"new"}'

# Перевірка атомарності пакету (409 Conflict — V04-ROLLBACK не зберігається)
curl -i -X POST "http://127.0.0.1:8000/records/bulk" \
  -H "Content-Type: application/json" \
  -d '[{"code":"V04-ROLLBACK","title":"Перший елемент","category_id":1,"value":10,"status":"new"},{"code":"V04-01","title":"Дублікат коду","category_id":2,"value":15,"status":"new"}]'
```

## Перевірка якості коду
```bash
ruff check labs/lab03
ruff format --check labs/lab03
ruff check .
ruff format --check .
```
