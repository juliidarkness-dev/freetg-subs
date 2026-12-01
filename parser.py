import asyncio
import base64
import json
import os
import re
import socket
import sslimport asyncio
import base64
import json
import os
import re
import socket
import ssl
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

# Список всех источников подписок
SOURCES = [
    "https://raw.githubusercontent.com/andrewvpnfree/dsnowa/refs/heads/main/extracted_keys.txt",
    "https://bobrrvpn.neocities.org/whitelist.txt",
    "https://raw.githubusercontent.com/GooseDev72/netherite-parser/refs/heads/main/sub/default",
    "https://pozor.bond/sub/h29399r90wnq",
    "https://raw.githubusercontent.com/OceaniaVPN/StekloVPN/refs/heads/main/configs/okeania_auto.txt",
    "https://halyavavpnz.aeryxvpn.workers.dev",
    "https://hub.mos.ru/akelladejavu/bunker/-/raw/main/BLWL_MIX.txt",
    "https://whitelist-free-zloy201107.apruxdomain.online/CHS.txt",
    "https://whitelist-free-zloy201107.apruxdomain.online/BS.txt",
]

# Файлы, которые гарантированно содержат только ключи для белых списков [WL]
EXPLICIT_WL_SUFFIXES = (
    "/whitelist.txt",
    "/bs.txt",
)

# Ключевые слова в названии (remark) ключа для определения [WL]
WL_KEYWORDS = [
    "wl", "бс", "whitelist", "белый", "белые", "белых", "рф", "ru", "russia",
    "мтс", "mts", "билайн", "beeline", "мегафон", "megafon", "теле2", "tele2",
    "t2", "йота", "yota", "ростелеком", "rostelecom", "сбер", "sber", "vk", "вк",
    "yandex", "яндекс", "mail.ru", "ozon", "wildberries", "gosuslugi", "госуслуги",
    "tinkoff", "т-банк"
]

# Российские домены (SNI), характерные для маскировки под белые списки
RU_SNI_MARKERS = (
    ".ru", ".рф", ".su", "vk.com", "yandex.", "mail.ru", "ozon.ru", "wildberries.ru",
    "sberbank.ru", "tbank.ru", "gosuslugi.ru", "avito.ru", "kinopoisk.ru", "dzen.ru",
    "rutube.ru", "ok.ru", "2gis.ru", "kp.ru", "rbc.ru", "ria.ru", "gazprom",
    "mts.ru", "megafon.ru", "beeline.ru", "t2.ru", "tele2.ru", "max.ru"
)

SUPPORTED_SCHEMES = (
    "vless://", "vmess://", "trojan://", "ss://",
    "hysteria2://", "hy2://", "tuic://"
)

GEO_CACHE: dict[str, tuple[str, str]] = {}


def decode_b64_safe(text: str) -> str:
    """Безопасно декодирует стандартный и URL-safe Base64."""
    cleaned = "".join(text.split()).replace("-", "+").replace("_", "/")
    pad = len(cleaned) % 4
    if pad:
        cleaned += "=" * (4 - pad)
    return base64.b64decode(cleaned).decode("utf-8", errors="ignore")


def fetch_url(url: str) -> str:
    """Скачивает содержимое источника и при необходимости декодирует Base64."""
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "v2rayNG/1.8.5"}
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8", errors="ignore").strip()
            if any(scheme in raw for scheme in SUPPORTED_SCHEMES):
                return raw
            try:
                decoded = decode_b64_safe(raw)
                if any(scheme in decoded for scheme in SUPPORTED_SCHEMES):
                    return decoded
            except Exception:
                pass
            return raw
    except Exception as e:
        print(f"[ERR] {url}: {e}")
        return ""


def extract_meta(link: str):
    """Извлекает (host, port, sni, remark, dedup_key, vmess_data, tls_enabled) из ссылки."""
    link = link.strip()
    if not link.startswith(SUPPORTED_SCHEMES):
        return None

    try:
        if link.startswith("vmess://"):
            b64_part = link[8:].split("#")[0].strip()
            data = json.loads(decode_b64_safe(b64_part))
            host = str(data.get("add", "")).strip()
            port = int(data.get("port", 0))
            sni = str(data.get("sni") or data.get("host") or "").strip().lower()
            remark = str(data.get("ps", ""))
            uid = str(data.get("id", "")).strip()
            tls_enabled = str(data.get("tls", "")).lower() in ("tls", "reality", "1", "true")
            if not host or not port or not uid:
                return None
            return host, port, sni, remark, f"vmess:{host}:{port}:{uid}", data, tls_enabled

        parsed = urllib.parse.urlsplit(link)
        remark = urllib.parse.unquote(parsed.fragment or "")
        netloc = parsed.netloc
        if "@" in netloc:
            userinfo, hostport = netloc.rsplit("@", 1)
        else:
            userinfo, hostport = "", netloc

        # Отсеиваем битые VLESS-ссылки с некорректным UUID
        if parsed.scheme == "vless" and len(userinfo) < 10:
            return None

        if hostport.startswith("["):
            host, port_str = hostport[1:].split("]:", 1)
        elif ":" in hostport:
            host, port_str = hostport.rsplit(":", 1)
        else:
            return None

        port = int(port_str)
        if not host or port <= 0 or port > 65535:
            return None

        qs = urllib.parse.parse_qs(parsed.query)
        security = qs.get("security", [""])[0].lower()

        # Отсеиваем битые Reality-ссылки без публичного ключа (pbk)
        if security == "reality" and not qs.get("pbk", [""])[0].strip():
            return None

        sni = (
            qs.get("sni", [""])[0]
            or qs.get("peer", [""])[0]
            or qs.get("host", [""])[0]
            or ""
        ).strip().lower()

        tls_enabled = security in ("tls", "reality") or parsed.scheme in ("trojan",)
        dedup_key = f"{parsed.scheme}:{host}:{port}:{userinfo}:{sni}"
        return host, port, sni, remark, dedup_key, None, tls_enabled
    except Exception:
        return None


def is_whitelist(source_url: str, sni: str, remark: str) -> bool:
    """Определяет, относится ли узел к белым спискам [WL]."""
    url_path = urllib.parse.urlsplit(source_url).path.lower()

    # 1. Явные WL-файлы (проверяем именно имя файла, чтобы не зацепить CHS.txt)
    if url_path.endswith(EXPLICIT_WL_SUFFIXES):
        return True

    # 2. Проверка SNI на российские домены
    if sni and any(marker in sni for marker in RU_SNI_MARKERS):
        return True

    # 3. Проверка ключевых слов (включая WL) в названии узла
    rem_low = remark.lower()
    for kw in WL_KEYWORDS:
        if re.search(rf"(?<![a-zа-я0-9]){re.escape(kw)}(?![a-zа-я0-9])", rem_low):
            return True

    return False


def country_to_flag(code: str) -> str:
    """Преобразует двухбуквенный код страны в эмодзи флага."""
    if not code or len(code) != 2 or not code.isalpha():
        return "🌐"
    return "".join(chr(127397 + ord(c)) for c in code.upper())


def get_geo(host: str) -> tuple[str, str]:
    """Определяет код страны и флаг по IP/домену сервера."""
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


async def check_node(host: str, port: int, sni: str, tls_enabled: bool, timeout: float = 3.0) -> int | None:
    """Проверяет TCP-доступность и (если используется TLS/Reality) TLS Handshake."""
    loop = asyncio.get_running_loop()
    start = loop.time()
    ssl_ctx = None

    if tls_enabled:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

    try:
        server_hostname = (sni or host) if tls_enabled else None
        conn = asyncio.open_connection(
            host,
            port,
            ssl=ssl_ctx,
            server_hostname=server_hostname
        )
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
    """Аккуратно меняет название узла (fragment) без повреждения параметров ссылки."""
    if vmess_data is not None:
        vmess_data["ps"] = new_remark
        encoded = base64.b64encode(
            json.dumps(vmess_data, ensure_ascii=False).encode("utf-8")
        ).decode("utf-8")
        return f"vmess://{encoded}"

    parsed = urllib.parse.urlsplit(link)
    encoded_remark = urllib.parse.quote(new_remark, safe="")
    return urllib.parse.urlunsplit((
        parsed.scheme,
        parsed.netloc,
        parsed.path,
        parsed.query,
        encoded_remark
    ))


async def main():
    print("Загрузка источников...")
    raw_items = []
    for url in SOURCES:
        content = fetch_url(url)
        lines = [line.strip() for line in content.splitlines() if line.strip()]
        print(f" -> {url}: получено строк {len(lines)}")
        for line in lines:
            raw_items.append((url, line))

    unique_nodes = {}
    for src_url, line in raw_items:
        meta = extract_meta(line)
        if not meta:
            continue
        host, port, sni, remark, dedup_key, vmess_data, tls_enabled = meta
        wl = is_whitelist(src_url, sni, remark)

        if dedup_key not in unique_nodes:
            unique_nodes[dedup_key] = {
                "link": line,
                "host": host,
                "port": port,
                "sni": sni,
                "remark": remark,
                "wl": wl,
                "vmess": vmess_data,
                "tls": tls_enabled,
            }
        elif wl:
            unique_nodes[dedup_key]["wl"] = True

    nodes = list(unique_nodes.values())
    print(f"Валидных уникальных конфигов: {len(nodes)}")

    sem = asyncio.Semaphore(60)

    async def probe(node):
        async with sem:
            ping = await check_node(node["host"], node["port"], node["sni"], node["tls"])
            node["ping"] = ping
            return node

    checked = await asyncio.gather(*(probe(n) for n in nodes))
    alive = [n for n in checked if n["ping"] is not None]
    alive.sort(key=lambda x: x["ping"])
    print(f"Прошли проверку (TCP + TLS Handshake): {len(alive)}")

    unique_hosts = list({n["host"] for n in alive})
    with ThreadPoolExecutor(max_workers=10) as pool:
        list(pool.map(get_geo, unique_hosts))

    wl_links, bl_links, all_links = [], [], []

    for n in alive:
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
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

SOURCES = [
    "https://raw.githubusercontent.com/andrewvpnfree/dsnowa/refs/heads/main/extracted_keys.txt",
    "https://bobrrvpn.neocities.org/whitelist.txt",
    "https://raw.githubusercontent.com/GooseDev72/netherite-parser/refs/heads/main/sub/default",
    "https://pozor.bond/sub/h29399r90wnq",
    "https://raw.githubusercontent.com/OceaniaVPN/StekloVPN/refs/heads/main/configs/okeania_auto.txt",
    "https://halyavavpnz.aeryxvpn.workers.dev",
]

WL_KEYWORDS = [
    "wl", "whitelist", "белый", "белые", "белых", "рф", "ru", "russia", "мтс", "mts", "билайн", "beeline",
    "мегафон", "megafon", "теле2", "tele2", "t2", "йота", "yota", "ростелеком", "rostelecom", "сбер", "sber",
    "vk", "вк", "yandex", "яндекс", "mail.ru", "ozon", "wildberries", "gosuslugi", "госуслуги", "tinkoff", "т-банк"
]

RU_SNI_MARKERS = (
    ".ru", ".рф", ".su", "vk.com", "yandex.", "mail.ru", "ozon.ru", "wildberries.ru",
    "sberbank.ru", "tbank.ru", "gosuslugi.ru", "avito.ru", "kinopoisk.ru", "dzen.ru",
    "rutube.ru", "ok.ru", "2gis.ru", "kp.ru", "rbc.ru", "ria.ru", "gazprom", "mts.ru", "megafon.ru", "beeline.ru"
)

SUPPORTED_SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://")
GEO_CACHE = {}


def decode_b64_safe(text: str) -> str:
    cleaned = "".join(text.split()).replace("-", "+").replace("_", "/")
    pad = len(cleaned) % 4
    if pad:
        cleaned += "=" * (4 - pad)
    return base64.b64decode(cleaned).decode("utf-8", errors="ignore")


def fetch_url(url: str) -> str:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "v2rayNG/1.8.5"}
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8", errors="ignore").strip()
            if any(scheme in raw for scheme in SUPPORTED_SCHEMES):
                return raw
            try:
                decoded = decode_b64_safe(raw)
                if any(scheme in decoded for scheme in SUPPORTED_SCHEMES):
                    return decoded
            except Exception:
                pass
            return raw
    except Exception as e:
        print(f"[ERR] {url}: {e}")
        return ""


def extract_meta(link: str):
    link = link.strip()
    if not link.startswith(SUPPORTED_SCHEMES):
        return None

    try:
        if link.startswith("vmess://"):
            b64_part = link[8:].split("#")[0].strip()
            data = json.loads(decode_b64_safe(b64_part))
            host = str(data.get("add", "")).strip()
            port = int(data.get("port", 0))
            sni = str(data.get("sni") or data.get("host") or "").strip().lower()
            remark = str(data.get("ps", ""))
            uid = str(data.get("id", "")).strip()
            tls_enabled = str(data.get("tls", "")).lower() in ("tls", "reality", "1", "true")
            if not host or not port or not uid:
                return None
            return host, port, sni, remark, f"vmess:{host}:{port}:{uid}", data, tls_enabled

        parsed = urllib.parse.urlsplit(link)
        remark = urllib.parse.unquote(parsed.fragment or "")
        netloc = parsed.netloc
        if "@" in netloc:
            userinfo, hostport = netloc.rsplit("@", 1)
        else:
            userinfo, hostport = "", netloc

        # Проверка валидности UUID для VLESS
        if parsed.scheme == "vless" and len(userinfo) < 10:
            return None

        if hostport.startswith("["):
            host, port_str = hostport[1:].split("]:", 1)
        elif ":" in hostport:
            host, port_str = hostport.rsplit(":", 1)
        else:
            return None

        port = int(port_str)
        if not host or port <= 0 or port > 65535:
            return None

        qs = urllib.parse.parse_qs(parsed.query)
        security = qs.get("security", [""])[0].lower()

        # Отсеиваем битые Reality-ссылки без публичного ключа (pbk)
        if security == "reality" and not qs.get("pbk", [""])[0].strip():
            return None

        sni = (
            qs.get("sni", [""])[0]
            or qs.get("peer", [""])[0]
            or qs.get("host", [""])[0]
            or ""
        ).strip().lower()

        tls_enabled = security in ("tls", "reality") or parsed.scheme in ("trojan",)
        dedup_key = f"{parsed.scheme}:{host}:{port}:{userinfo}:{sni}"
        return host, port, sni, remark, dedup_key, None, tls_enabled
    except Exception:
        return None


def is_whitelist(source_url: str, sni: str, remark: str) -> bool:
    if "whitelist" in source_url.lower():
        return True
    if sni and any(marker in sni for marker in RU_SNI_MARKERS):
        return True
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


async def check_node(host: str, port: int, sni: str, tls_enabled: bool, timeout: float = 3.0) -> int | None:
    """Проверяет TCP-соединение и (если включён TLS/Reality) реальный TLS Handshake."""
    loop = asyncio.get_running_loop()
    start = loop.time()
    ssl_ctx = None

    if tls_enabled:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

    try:
        server_hostname = (sni or host) if tls_enabled else None
        conn = asyncio.open_connection(
            host,
            port,
            ssl=ssl_ctx,
            server_hostname=server_hostname
        )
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

    # Аккуратная замена только fragment (#название) без повреждения query-параметров
    parsed = urllib.parse.urlsplit(link)
    encoded_remark = urllib.parse.quote(new_remark, safe="")
    return urllib.parse.urlunsplit((
        parsed.scheme,
        parsed.netloc,
        parsed.path,
        parsed.query,
        encoded_remark
    ))


async def main():
    print("Загрузка источников...")
    raw_items = []
    for url in SOURCES:
        content = fetch_url(url)
        lines = [line.strip() for line in content.splitlines() if line.strip()]
        print(f" -> {url}: получено строк {len(lines)}")
        for line in lines:
            raw_items.append((url, line))

    unique_nodes = {}
    for src_url, line in raw_items:
        meta = extract_meta(line)
        if not meta:
            continue
        host, port, sni, remark, dedup_key, vmess_data, tls_enabled = meta
        wl = is_whitelist(src_url, sni, remark)

        if dedup_key not in unique_nodes:
            unique_nodes[dedup_key] = {
                "link": line,
                "host": host,
                "port": port,
                "sni": sni,
                "remark": remark,
                "wl": wl,
                "vmess": vmess_data,
                "tls": tls_enabled,
            }
        elif wl:
            unique_nodes[dedup_key]["wl"] = True

    nodes = list(unique_nodes.values())
    print(f"Валидных уникальных конфигов: {len(nodes)}")

    sem = asyncio.Semaphore(60)

    async def probe(node):
        async with sem:
            ping = await check_node(node["host"], node["port"], node["sni"], node["tls"])
            node["ping"] = ping
            return node

    checked = await asyncio.gather(*(probe(n) for n in nodes))
    alive = [n for n in checked if n["ping"] is not None]
    alive.sort(key=lambda x: x["ping"])
    print(f"Прошли проверку (TCP + TLS Handshake): {len(alive)}")

    unique_hosts = list({n["host"] for n in alive})
    with ThreadPoolExecutor(max_workers=10) as pool:
        list(pool.map(get_geo, unique_hosts))

    wl_links, bl_links, all_links = [], [], []

    for n in alive:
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
