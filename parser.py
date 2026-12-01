import asyncio
import base64
import json
import os
import re
import socket
import ssl
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

# Не удалять [WL]-серверы, если TCP-проверка с US IP (GitHub Actions) не прошла,
# т.к. российские релеи часто блокируют доступ с зарубежных дата-центров (Azure/AWS).
KEEP_UNREACHABLE_WL = True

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

WL_KEYWORDS = [
    "wl", "whitelist", "бс", "bs", "белый", "белые", "белых", "рф", "ru", "russia",
    "мтс", "mts", "билайн", "beeline", "мегафон", "megafon", "теле2", "tele2", "t2",
    "йота", "yota", "ростелеком", "rostelecom", "сбер", "sber", "vk", "вк",
    "yandex", "яндекс", "mail.ru", "ozon", "wildberries", "gosuslugi", "госуслуги",
    "tinkoff", "т-банк"
]

RU_SNI_MARKERS = (
    ".ru", ".рф", ".su", "vk.com", "yandex.", "mail.ru", "ozon.ru", "wildberries.ru",
    "sberbank.ru", "tbank.ru", "gosuslugi.ru", "avito.ru", "kinopoisk.ru", "dzen.ru",
    "rutube.ru", "ok.ru", "2gis.ru", "kp.ru", "rbc.ru", "ria.ru", "gazprom",
    "mts.ru", "megafon.ru", "beeline.ru"
)

SUPPORTED_SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://")
LINK_REGEX = re.compile(
    r"(?:vless|vmess|trojan|ss|hysteria2|hy2|tuic)://[^\s<>\"']+",
    re.IGNORECASE,
)
GEO_CACHE = {}

UNVERIFIED_SSL = ssl.create_default_context()
UNVERIFIED_SSL.check_hostname = False
UNVERIFIED_SSL.verify_mode = ssl.CERT_NONE


def decode_b64_safe(text: str) -> str:
    cleaned = "".join(text.split()).replace("-", "+").replace("_", "/")
    pad = len(cleaned) % 4
    if pad:
        cleaned += "=" * (4 - pad)
    return base64.b64decode(cleaned).decode("utf-8", errors="ignore")


def fetch_url(url: str) -> str:
    """Загружает подписку с запасным User-Agent на случай блокировки."""
    user_agents = (
        "v2rayNG/1.8.5",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36",
    )
    for ua in user_agents:
        req = urllib.request.Request(url, headers={"User-Agent": ua, "Accept": "*/*"})
        try:
            with urllib.request.urlopen(req, timeout=20, context=UNVERIFIED_SSL) as resp:
                raw = resp.read().decode("utf-8", errors="ignore").strip()
                if not raw:
                    continue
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
            print(f"[WARN] {url} (UA: {ua[:15]}): {e}")
    print(f"[ERR] Не удалось загрузить {url}")
    return ""


def extract_links(text: str) -> list[str]:
    """Извлекает все прокси-ссылки из текста, даже если вокруг них есть мусор или префиксы."""
    links = []
    for match in LINK_REGEX.findall(text):
        # Приводим схему к нижнему регистру (например, VLESS:// -> vless://)
        scheme, rest = match.split("://", 1)
        links.append(f"{scheme.lower()}://{rest.strip()}")
    return links


def extract_meta(link: str):
    """Извлекает параметры узла, включая legacy Shadowsocks и UDP-протоколы."""
    link = link.strip()
    if not link.startswith(SUPPORTED_SCHEMES):
        return None

    try:
        if link.startswith("vmess://"):
            b64_part = link[8:].split("#", 1)[0].strip()
            data = json.loads(decode_b64_safe(b64_part))
            host = str(data.get("add", "")).strip()
            port = int(data.get("port", 0))
            sni = str(data.get("sni") or data.get("host") or "").strip().lower()
            path = str(data.get("path", "")).strip()
            remark = str(data.get("ps", ""))
            uid = str(data.get("id", "")).strip()
            tls_val = str(data.get("tls", "")).lower()
            security = "tls" if tls_val in ("tls", "1", "true") else ("reality" if tls_val == "reality" else "none")
            if not host or not port or not uid:
                return None
            dedup_key = f"vmess:{host}:{port}:{uid}:{sni}:{path}"
            return host, port, sni, remark, dedup_key, data, security, False

        # Отдельный разбор ss://, чтобы слэши '/' внутри Base64 не ломали urlsplit
        if link.startswith("ss://"):
            body_and_frag = link[5:].split("#", 1)
            body = body_and_frag[0].split("?", 1)[0].strip()
            remark = urllib.parse.unquote(body_and_frag[1]) if len(body_and_frag) > 1 else ""
            if "@" in body:
                userinfo, hostport = body.rsplit("@", 1)
            else:
                decoded_body = decode_b64_safe(body)
                if "@" not in decoded_body:
                    return None
                userinfo, hostport = decoded_body.rsplit("@", 1)

            if hostport.startswith("["):
                host, port_str = hostport[1:].split("]:", 1)
            elif ":" in hostport:
                host, port_str = hostport.rsplit(":", 1)
            else:
                return None

            port = int(port_str.split("/", 1)[0])
            if not host or port <= 0 or port > 65535:
                return None
            dedup_key = f"ss:{host}:{port}:{userinfo}"
            return host, port, "", remark, dedup_key, None, "none", False

        parsed = urllib.parse.urlsplit(link)
        remark = urllib.parse.unquote(parsed.fragment or "")
        netloc = parsed.netloc
        is_udp = parsed.scheme in ("hysteria2", "hy2", "tuic")

        if "@" in netloc:
            userinfo, hostport = netloc.rsplit("@", 1)
        else:
            userinfo, hostport = "", netloc

        if parsed.scheme == "vless" and not userinfo:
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

        if security == "reality" and not qs.get("pbk", [""])[0].strip():
            return None

        if not security and parsed.scheme == "trojan":
            security = "tls"

        sni = (
            qs.get("sni", [""])[0]
            or qs.get("peer", [""])[0]
            or qs.get("host", [""])[0]
            or ""
        ).strip().lower()

        path = qs.get("path", [""])[0].strip()
        pbk = qs.get("pbk", [""])[0].strip()
        dedup_key = f"{parsed.scheme}:{host}:{port}:{userinfo}:{sni}:{path}:{pbk}"
        return host, port, sni, remark, dedup_key, None, security, is_udp
    except Exception:
        return None


def is_whitelist(source_url: str, sni: str, remark: str) -> bool:
    path_low = urllib.parse.urlsplit(source_url).path.lower()
    if path_low.endswith(("/whitelist.txt", "/bs.txt")):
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


async def check_node(
    host: str,
    port: int,
    sni: str,
    security: str,
    is_udp: bool,
    is_wl: bool,
    timeout: float = 4.0,
) -> int | None:
    """Проверяет доступность узла: DNS для UDP, TCP для Reality/WL, TLS для обычного TLS."""
    loop = asyncio.get_running_loop()
    start = loop.time()

    # Hysteria2 / TUIC работают по UDP (QUIC) — TCP-проверка для них всегда падает
    if is_udp:
        try:
            await asyncio.wait_for(loop.getaddrinfo(host, port), timeout=timeout)
            return 0
        except Exception:
            return None

    # Для Reality и WL-серверов проверяем TCP без TLS-рукопожатия,
    # т.к. маскировочные российские SNI часто сбрасывают запросы с US IP GitHub Actions
    use_ssl = (security == "tls") and not is_wl
    ssl_ctx = UNVERIFIED_SSL if use_ssl else None
    server_hostname = (sni or host) if use_ssl else None

    try:
        conn = asyncio.open_connection(
            host,
            port,
            ssl=ssl_ctx,
            server_hostname=server_hostname,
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

    base = link.split("#", 1)[0]
    encoded_remark = urllib.parse.quote(new_remark, safe="")
    return f"{base}#{encoded_remark}"


async def main():
    print("Загрузка источников...")
    raw_items = []
    for url in SOURCES:
        content = fetch_url(url)
        links = extract_links(content)
        print(f" -> {url}: найдено ссылок {len(links)}")
        for line in links:
            raw_items.append((url, line))

    unique_nodes = {}
    skipped_invalid = 0
    for src_url, line in raw_items:
        meta = extract_meta(line)
        if not meta:
            skipped_invalid += 1
            continue
        host, port, sni, remark, dedup_key, vmess_data, security, is_udp = meta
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
                "security": security,
                "udp": is_udp,
            }
        elif wl:
            unique_nodes[dedup_key]["wl"] = True

    nodes = list(unique_nodes.values())
    print(f"Валидных уникальных конфигов: {len(nodes)} (отброшено невалидных: {skipped_invalid})")

    sem = asyncio.Semaphore(100)

    async def probe(node):
        async with sem:
            ping = await check_node(
                node["host"],
                node["port"],
                node["sni"],
                node["security"],
                node["udp"],
                node["wl"],
            )
            node["ping"] = ping
            return node

    checked = await asyncio.gather(*(probe(n) for n in nodes))

    alive = []
    wl_kept_without_tcp = 0
    for n in checked:
        if n["ping"] is not None:
            alive.append(n)
        elif KEEP_UNREACHABLE_WL and n["wl"]:
            # Сохраняем [WL]-сервер, даже если он закрыт для US IP GitHub Actions
            n["ping"] = -1
            wl_kept_without_tcp += 1
            alive.append(n)

    alive.sort(key=lambda x: (x["ping"] == -1, x["udp"], x["ping"]))
    print(f"Итого отобрано: {len(alive)} (из них [WL] без TCP с US IP: {wl_kept_without_tcp})")

    unique_hosts = list({n["host"] for n in alive})
    with ThreadPoolExecutor(max_workers=10) as pool:
        list(pool.map(get_geo, unique_hosts))

    wl_links, bl_links, all_links = [], [], []

    for n in alive:
        cc, flag = get_geo(n["host"])
        tag = "[WL]" if n["wl"] else "[BL]"
        proto = n["link"].split("://")[0].upper()
        if n["udp"]:
            ping_label = "UDP"
        elif n["ping"] == -1:
            ping_label = "RU/WL"
        else:
            ping_label = f"{n['ping']}ms"
        new_name = f"{flag} {cc} | Free_TG {tag} | {proto} ({ping_label})"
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
