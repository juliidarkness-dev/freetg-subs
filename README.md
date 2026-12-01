🌐 Free_TG — Автоматические подписки

![Auto Update](https://img.shields.io/badge/Обновление-Каждый%20час-brightgreen?style=for-the-badge&logo=githubactions)
![Xray Checked](https://img.shields.io/badge/Проверка-Xray--core-blue?style=for-the-badge)
![Protocols](https://img.shields.io/badge/Протоколы-VLESS%20%7C%20VMess%20%7C%20Trojan%20%7C%20SS-purple?style=for-the-badge)

Автоматический парсер и валидатор прокси-конфигов для проекта **Free_TG**.  
Скрипт каждый час собирает ключи из открытых источников, очищает дубликаты, проверяет реальное прохождение трафика через ядро **Xray-core**, определяет страну по IP и сортирует серверы по задержке.

---

## ✨ Возможности

* ⏱ **Ежечасное автообновление** через GitHub Actions.
* ✅ **Реальная проверка трафика** (URL-тест `generate_204` через Xray-core) — отсеиваются неработающие серверы.
* 🛡 **Умная сортировка:** автоматическое разделение на **Белые списки (`[WL]`)** и **Обычные (`[BL]`)** по SNI и меткам.
* 🌍 **GeoIP и задержка:** автоматическая подстановка флага страны и реального пинга в название каждого узла.

---

## 🔗 Ссылки на подписки

### Основные (GitHub Raw)

| Категория | Обычный список (Plain) | Base64 |
| :--- | :--- | :--- |
| 🛡 **Белые списки `[WL]`** | `https://raw.githubusercontent.com/juliidarkness-dev/freetg-subs/main/subs/wl.txt` | `https://raw.githubusercontent.com/juliidarkness-dev/freetg-subs/main/subs/wl_b64.txt` |
| 🌍 **Обычные `[BL]`** | `https://raw.githubusercontent.com/juliidarkness-dev/freetg-subs/main/subs/bl.txt` | `https://raw.githubusercontent.com/juliidarkness-dev/freetg-subs/main/subs/bl_b64.txt` |
| 📦 **Общая подписка `All`** | `https://raw.githubusercontent.com/juliidarkness-dev/freetg-subs/main/subs/all.txt` | `https://raw.githubusercontent.com/juliidarkness-dev/freetg-subs/main/subs/all_b64.txt` |

### Резервные зеркала (CDN jsDelivr)
*Если провайдер ограничивает доступ к `raw.githubusercontent.com`:*

* **`[WL]`:** `https://cdn.jsdelivr.net/gh/juliidarkness-dev/freetg-subs@main/subs/wl.txt`
* **`[BL]`:** `https://cdn.jsdelivr.net/gh/juliidarkness-dev/freetg-subs@main/subs/bl.txt`
* **`All`:** `https://cdn.jsdelivr.net/gh/juliidarkness-dev/freetg-subs@main/subs/all.txt`

---

## 📱 Совместимые клиенты

Подписки подходят для большинства современных приложений:
* **Android:** v2rayNG, Nekobox, Happ, Karing, Hiddify
* **iOS / macOS:** Happ, Streisand, V2Box, Karing, FoXray
* **Windows / Linux:** Nekoray, v2rayN, Hiddify, Karing

---

> ⚠️ *Проект создан в ознакомительных целях. Все конфигурации собираются автоматически из открытых публичных источников.*
