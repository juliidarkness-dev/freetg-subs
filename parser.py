import asyncio
import base64
import json
import os
import re
import socket
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

# Источники (дубликат удалён автоматически)
SOURCES = [
    "https://raw.githubusercontent.com/andrewvpnfree/dsnowa/refs/heads/main/extracted_keys.txt",
    "https://bobrrvpn.neocities.org/whitelist.txt",
    "https://raw.githubusercontent.com/GooseDev72/netherite-parser/refs/heads/main/sub/default",
    "https://pozor.bond/sub/h29399r90wnq",
    "https://raw.githubusercontent.com/OceaniaVPN/StekloVPN/refs/heads/main/configs/okeania_auto.txt",
    "https://halyavavpnz.aeryxvpn.workers.dev",
]

# Ключевые слова и домены для определения Белых списков [WL]
WL_KEYWORDS = [
    "wl", "whitelist", "белый", "белые", "белых", "рф", "ru", "russia", "мтс", "mts", "билайн", "beeline",
    "мегафон", "megafon", "теле2", "tele2", "t2", "йота", "yota", "ростелеком", "rostelecom", "сбер", "sber",
    "vk", "вк", "yandex", "яндекс", "mail.ru", "ozon", "wildberries", "gosuslugi", "госуслуги", "tinkoff", "т-банк"
]

# Маскировочные российские домены (SNI), характерные для обхода БС
RU_SNI_MARKERS = (
    ".ru", ".рф", ".su", "vk.com", "yandex.", "mail.ru", "ozon.ru", "wildberries.ru",
    "sberbank.ru", "tbank.ru", "gosuslugi.ru", "avito.ru", "kinopoisk.ru", "dzen.ru",
    "rutube.ru", "ok.ru", "2gis.ru", "kp.ru", "rbc.ru", "ria.ru", "gazprom", "mts.ru", "megafon.ru", "beeline.ru"
)

SUPPORTED_SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://")

GEO_CACHE = {}


def fetch_url(url: str) -> str:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) FreeTG-Parser/1.0"}
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8", errors="ignore").strip()
            return try_decode_base64(raw)
    except Exception as e:
        print(f"[ERR] Не удалось загрузить {url}: {e}")
        return ""


def try_decode_base64(text: str) -> str:
    # Если уже есть открытые ссылки — возвращаем как есть
    if any(scheme in text for scheme in SUPPORTED_SCHEMES):
        return text
    cleaned = "".join(text.split())
    # Дополняем padding при необходимости
    pad = len(cleaned) % 4
    if pad:
        cleaned += "=" * (4 - pad)
    try:
        decoded = base64.b64decode(cleaned).decode("utf-8", errors="ignore")
        if any(scheme in decoded for scheme in SUPPORTED_SCHEMES):
            return decoded
    except Exception:
        pass
    return text


def extract_meta(link: str):
    """Извлекает (host, port, sni, remark, dedup_key) из прокси-ссылки."""
    link = link.strip()
    if not link.startswith(SUPPORTED_SCHEMES):
        return None

    try:
        if link.startswith("vmess://"):
            b64_part = link[8:].split("#")[0].strip()
            pad = len(b64_part) % 4
            if pad:
                b64_part += "=" * (4 - pad)
            data = json.loads(base64.b64decode(b64_part).decode("utf-8", errors="ignore"))
            host = str(data.get("add", "")).strip()
            port = int(data.get("port", 0))
            sni = str(data.get("sni") or data.get("host") or "").lower()
            remark = str(data.get("ps", ""))
            uid = str(data.get("id", ""))
            if not host or not port:
                return None
            return host, port, sni, remark, f"vmess:{host}:{port}:{uid}", data

        # Для vless, trojan, ss, hy2, tuic
        parsed = urllib.parse.urlsplit(link)
        remark = urllib.parse.unquote(parsed.fragment or "")
        netloc = parsed.netloc
        if "@" in netloc:
            userinfo, hostport = netloc.rsplit("@", 1)
        else:
            userinfo, hostport = "", netloc

        # IPv6 или IPv4/домен
        if hostport.startswith("["):
            host, port_str = hostport[1:].split("]:", 1)
        elif ":" in hostport:
            host, port_str = hostport.rsplit(":", 1)
        else:
            return None

        port = int(port_str)
        qs = urllib.parse.parse_qs(parsed.query)
        sni = (
            qs.get("sni", [""])[0]
            or qs.get("peer", [""])[0]
            or qs.get("host", [""])[0]
            or ""
        ).lower()

        dedup_key = f"{parsed.scheme}:{host}:{port}:{userinfo}:{sni}"
        return host, port, sni, remark, dedup_key, None
    except Exception:
        return None


def is_whitelist(source_url: str, host: str, sni: str, remark: str) -> bool:
    # 1. Источник явно помечен как whitelist
    if "whitelist" in source_url.lower():
        return True

    # 2. Проверка SNI на российские домены
    if sni and any(marker in sni for marker in RU_SNI_MARKERS):
        return True

    # 3. Проверка ключевых слов в названии узла (remark)
    rem_low = remark.lower()
    for kw in WL_KEYWORDS:
        if re.search(rf"(?<![a-zа-я0-9]){re.escape(kw)}(?![a-zа-я0-9])", rem_low):
            return True

    return False


def country_to_flag(code: str) -> str:
    if not code or len(code) != 2 or not code.isalpha():
        return "🌐"
    return "".join(chr(127397 + ord(c)) for c in code.upper())


def get_geo(host: str) -> tuple[str, str]:
    """Возвращает (код_страны, эмодзи_флага) по домену или IP."""
    try:
        ip = socket.gethostbyname(host)
    except Exception:
        return "UN", "🌐"

    if ip in GEO_CACHE:
        return GEO_CACHE[ip]

    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,countryCode"
        with urllib.request.urlopen(url, timeout=4) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if data.get("status") == "success":
                cc = data.get("countryCode", "UN")
                res = (cc, country_to_flag(cc))
                GEO_CACHE[ip] = res
                return res
    except Exception:
        pass

    GEO_CACHE[ip] = ("UN", "🌐")
    return "UN", "🌐"


async def check_tcp(host: str, port: int, timeout: float = 2.5) -> int | None:
    """Возвращает задержку в мс или None, если порт закрыт/недоступен."""
    loop = asyncio.get_running_loop()
    start = loop.time()
    try:
        conn = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        latency = int((loop.time() - start) * 1000)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return latency
    except Exception:
        return None


def rebuild_link(link: str, new_remark: str, vmess_data: dict | None) -> str:
    if vmess_data is not None:
        vmess_data["ps"] = new_remark
        encoded = base64.b64encode(json.dumps(vmess_data, ensure_ascii=False).encode("utf-8")).decode("utf-8")
        return f"vmess://{encoded}"
    base = link.split("#")[0]
    return f"{base}#{urllib.parse.quote(new_remark)}"


async def main():
    print("Загрузка источников...")
    raw_items = []
    for url in SOURCES:
        content = fetch_url(url)
        lines = [line.strip() for line in content.splitlines() if line.strip()]
        print(f" -> {url}: получено строк {len(lines)}")
        for line in lines:
            raw_items.append((url, line))

    # Парсинг и дедупликация
    unique_nodes = {}
    for src_url, line in raw_items:
        meta = extract_meta(line)
        if not meta:
            continue
        host, port, sni, remark, dedup_key, vmess_data = meta
        wl = is_whitelist(src_url, host, sni, remark)

        if dedup_key not in unique_nodes:
            unique_nodes[dedup_key] = {
                "link": line,
                "host": host,
                "port": port,
                "sni": sni,
                "remark": remark,
                "wl": wl,
                "vmess": vmess_data,
            }
        else:
            # Если дубль в одном из источников помечен как WL — сохраняем статус WL
            if wl:
                unique_nodes[dedup_key]["wl"] = True

    nodes = list(unique_nodes.values())
    print(f"Уникальных конфигов после очистки дублей: {len(nodes)}")

    # Асинхронная проверка доступности (TCP-пинг)
    sem = asyncio.Semaphore(80)

    async def probe(node):
        async with sem:
            ping = await check_tcp(node["host"], node["port"])
            node["ping"] = ping
            return node

    checked = await asyncio.gather(*(probe(n) for n in nodes))
    alive = [n for n in checked if n["ping"] is not None]
    alive.sort(key=lambda x: x["ping"])
    print(f"Живых серверов после проверки TCP: {len(alive)}")

    # Определение стран (в пуле потоков, чтобы не тормозить)
    unique_hosts = list({n["host"] for n in alive})
    with ThreadPoolExecutor(max_workers=10) as pool:
        list(pool.map(get_geo, unique_hosts))

    wl_links = []
    bl_links = []
    all_links = []

    for idx, n in enumerate(alive, 1):
        cc, flag = get_geo(n["host"])
        tag = "[WL]" if n["wl"] else "[BL]"
        proto = n["link"].split("://")[0].upper()
        new_name = f"{flag} {cc} | Free_TG {tag} | {proto} ({n['ping']}ms)"
        final_link = rebuild_link(n["link"], new_name, n["vmess"])

        all_links.append(final_link)
        if n["wl"]:
            wl_links.append(final_link)
        else:
            bl_links.append(final_link)

    os.makedirs("subs", exist_ok=True)

    outputs = {
        "subs/all.txt": "\n".join(all_links),
        "subs/wl.txt": "\n".join(wl_links),
        "subs/bl.txt": "\n".join(bl_links),
        "subs/all_b64.txt": base64.b64encode("\n".join(all_links).encode("utf-8")).decode("utf-8"),
        "subs/wl_b64.txt": base64.b64encode("\n".join(wl_links).encode("utf-8")).decode("utf-8"),
        "subs/bl_b64.txt": base64.b64encode("\n".join(bl_links).encode("utf-8")).decode("utf-8"),
    }

    for path, data in outputs.items():
        with open(path, "w", encoding="utf-8") as f:
            f.write(data)

    print(f"Готово! Всего: {len(all_links)} | [WL]: {len(wl_links)} | [BL]: {len(bl_links)}")


if __name__ == "__main__":
    asyncio.run(main())
