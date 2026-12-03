import asyncio
import base64
import json
import os
import re
import shutil
import socket
import ssl
import tempfile
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

# Тестовый URL для реальной проверки прохождения трафика через Xray
TEST_HOST = "www.gstatic.com"
TEST_URL = "http://www.gstatic.com/generate_204"
XRAY_BATCH_SIZE = 40
XRAY_TEST_TIMEOUT = 5.0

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
    "https://app.veda.beer/prairieuhnt",
    "https://tunpass.online/sub/internet",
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

SUPPORTED_SCHEMES = ("vless://", "vmess://", "trojan://", "ss://")
LINK_REGEX = re.compile(
    r"(?:vless|vmess|trojan|ss)://[^\s<>\"']+",
    re.IGNORECASE,
)
VALID_SS_METHODS = {
    "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
    "aes-128-cfb", "aes-256-cfb", "rc4-md5", "chacha20-ietf", "none", "plain",
}
GEO_CACHE = {}

UNVERIFIED_SSL = ssl.create_default_context()
UNVERIFIED_SSL.check_hostname = False
UNVERIFIED_SSL.verify_mode = ssl.CERT_NONE


def decode_b64_safe(text: str) -> str:
    """Безопасно декодирует обычный и URL-safe Base64."""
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
                if any(scheme in raw.lower() for scheme in SUPPORTED_SCHEMES):
                    return raw
                try:
                    decoded = decode_b64_safe(raw)
                    if any(scheme in decoded.lower() for scheme in SUPPORTED_SCHEMES):
                        return decoded
                except Exception:
                    pass
                return raw
        except Exception as e:
            print(f"[WARN] {url} (UA: {ua[:15]}): {e}")
    print(f"[ERR] Не удалось загрузить {url}")
    return ""


def extract_links(text: str) -> list[str]:
    """Извлекает все поддерживаемые прокси-ссылки из текста."""
    links = []
    for match in LINK_REGEX.findall(text):
        scheme, rest = match.split("://", 1)
        links.append(f"{scheme.lower()}://{rest.strip()}")
    return links


def build_stream_settings(
    network: str,
    security: str,
    host: str,
    sni: str,
    host_hdr: str,
    path: str,
    service_name: str,
    fp: str,
    pbk: str,
    sid: str,
    spx: str,
    alpn: str,
) -> dict | None:
    """Собирает секцию streamSettings для Xray."""
    net = (network or "tcp").lower()
    if net == "raw":
        net = "tcp"
    elif net == "splithttp":
        net = "xhttp"
    elif net == "h2":
        net = "http"

    if net not in ("tcp", "ws", "grpc", "httpupgrade", "xhttp", "http"):
        return None

    stream: dict = {"network": net}

    if net == "ws":
        ws_cfg: dict = {"path": path or "/"}
        if host_hdr:
            ws_cfg["headers"] = {"Host": host_hdr}
        stream["wsSettings"] = ws_cfg
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": service_name or path.lstrip("/")}
    elif net == "httpupgrade":
        hu_cfg: dict = {"path": path or "/"}
        if host_hdr:
            hu_cfg["host"] = host_hdr
        stream["httpupgradeSettings"] = hu_cfg
    elif net == "xhttp":
        xh_cfg: dict = {"path": path or "/"}
        if host_hdr:
            xh_cfg["host"] = host_hdr
        stream["xhttpSettings"] = xh_cfg
    elif net == "http":
        http_cfg: dict = {"path": path or "/"}
        if host_hdr:
            http_cfg["host"] = [host_hdr]
        stream["httpSettings"] = http_cfg

    sec = (security or "none").lower()
    if sec == "reality":
        if not pbk:
            return None
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "serverName": sni or host,
            "fingerprint": fp or "chrome",
            "publicKey": pbk,
            "shortId": sid or "",
            "spiderX": spx or "/",
        }
    elif sec == "tls":
        stream["security"] = "tls"
        tls_cfg: dict = {
            "serverName": sni or host,
            "allowInsecure": True,
            "fingerprint": fp or "chrome",
        }
        if alpn:
            tls_cfg["alpn"] = [a.strip() for a in alpn.split(",") if a.strip()]
        stream["tlsSettings"] = tls_cfg
    else:
        stream["security"] = "none"

    return stream


def parse_node(link: str) -> dict | None:
    """Парсит ссылку и сразу формирует готовый Xray outbound."""
    link = link.strip()
    if not link.startswith(SUPPORTED_SCHEMES):
        return None

    try:
        if link.startswith("vmess://"):
            b64_part = link[8:].split("#", 1)[0].strip()
            data = json.loads(decode_b64_safe(b64_part))
            host = str(data.get("add", "")).strip()
            port = int(data.get("port", 0))
            uid = str(data.get("id", "")).strip()
            if not host or port <= 0 or port > 65535 or not uid:
                return None

            sni = str(data.get("sni") or data.get("host") or "").strip().lower()
            host_hdr = str(data.get("host") or "").strip()
            path = str(data.get("path") or "").strip()
            net = str(data.get("net") or "tcp").strip().lower()
            tls_val = str(data.get("tls") or "").strip().lower()
            security = "tls" if tls_val in ("tls", "1", "true") else "none"
            fp = str(data.get("fp") or "chrome").strip()
            alpn = str(data.get("alpn") or "").strip()
            aid = int(data.get("aid") or 0)
            scy = str(data.get("scy") or "auto").strip()
            remark = str(data.get("ps") or "")

            stream = build_stream_settings(
                net, security, host, sni, host_hdr, path, path, fp, "", "", "", alpn
            )
            if not stream:
                return None

            outbound = {
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": host,
                        "port": port,
                        "users": [{"id": uid, "alterId": aid, "security": scy}],
                    }]
                },
                "streamSettings": stream,
            }
            return {
                "link": link,
                "host": host,
                "port": port,
                "sni": sni,
                "remark": remark,
                "dedup_key": f"vmess:{host}:{port}:{uid}:{sni}:{path}",
                "vmess": data,
                "outbound": outbound,
            }

        if link.startswith("ss://"):
            body_and_frag = link[5:].split("#", 1)
            body = body_and_frag[0].split("?", 1)[0].strip()
            remark = urllib.parse.unquote(body_and_frag[1]) if len(body_and_frag) > 1 else ""

            if "@" in body:
                userinfo_raw, hostport = body.rsplit("@", 1)
                userinfo = urllib.parse.unquote(userinfo_raw)
                if ":" not in userinfo:
                    userinfo = decode_b64_safe(userinfo)
            else:
                decoded_body = decode_b64_safe(body)
                if "@" not in decoded_body:
                    return None
                userinfo, hostport = decoded_body.rsplit("@", 1)

            if ":" not in userinfo:
                return None
            method, password = userinfo.split(":", 1)
            method = method.strip().lower()
            if method not in VALID_SS_METHODS:
                return None

            if hostport.startswith("["):
                host, port_str = hostport[1:].split("]:", 1)
            elif ":" in hostport:
                host, port_str = hostport.rsplit(":", 1)
            else:
                return None

            port = int(port_str.split("/", 1)[0])
            if not host or port <= 0 or port > 65535:
                return None

            outbound = {
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [{
                        "address": host,
                        "port": port,
                        "method": method,
                        "password": password,
                    }]
                },
            }
            return {
                "link": link,
                "host": host,
                "port": port,
                "sni": "",
                "remark": remark,
                "dedup_key": f"ss:{host}:{port}:{method}:{password}",
                "vmess": None,
                "outbound": outbound,
            }

        # VLESS и Trojan
        parsed = urllib.parse.urlsplit(link)
        remark = urllib.parse.unquote(parsed.fragment or "")
        netloc = parsed.netloc
        if "@" not in netloc:
            return None
        userinfo, hostport = netloc.rsplit("@", 1)
        userinfo = urllib.parse.unquote(userinfo).strip()
        if not userinfo:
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
        net = qs.get("type", ["tcp"])[0].strip().lower()
        security = qs.get("security", [""])[0].strip().lower()
        if not security and parsed.scheme == "trojan":
            security = "tls"

        sni = (
            qs.get("sni", [""])[0]
            or qs.get("peer", [""])[0]
            or qs.get("host", [""])[0]
            or ""
        ).strip().lower()
        host_hdr = qs.get("host", [""])[0].strip()
        path = urllib.parse.unquote(qs.get("path", [""])[0]).strip()
        service_name = urllib.parse.unquote(qs.get("serviceName", [""])[0]).strip()
        fp = qs.get("fp", ["chrome"])[0].strip()
        pbk = qs.get("pbk", [""])[0].strip()
        sid = qs.get("sid", [""])[0].strip()
        spx = urllib.parse.unquote(qs.get("spx", ["/"])[0]).strip()
        alpn = urllib.parse.unquote(qs.get("alpn", [""])[0]).strip()

        stream = build_stream_settings(
            net, security, host, sni, host_hdr, path, service_name, fp, pbk, sid, spx, alpn
        )
        if not stream:
            return None

        if parsed.scheme == "vless":
            flow = qs.get("flow", [""])[0].strip()
            user_obj = {
                "id": userinfo,
                "encryption": qs.get("encryption", ["none"])[0].strip() or "none",
            }
            if flow and stream["network"] == "tcp" and stream["security"] in ("tls", "reality"):
                user_obj["flow"] = flow

            outbound = {
                "protocol": "vless",
                "settings": {"vnext": [{"address": host, "port": port, "users": [user_obj]}]},
                "streamSettings": stream,
            }
        else:
            outbound = {
                "protocol": "trojan",
                "settings": {"servers": [{"address": host, "port": port, "password": userinfo}]},
                "streamSettings": stream,
            }

        dedup_key = f"{parsed.scheme}:{host}:{port}:{userinfo}:{sni}:{path}:{pbk}"
        return {
            "link": link,
            "host": host,
            "port": port,
            "sni": sni,
            "remark": remark,
            "dedup_key": dedup_key,
            "vmess": None,
            "outbound": outbound,
        }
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


async def check_tcp(host: str, port: int, timeout: float = 2.5) -> bool:
    """Быстрая предварительная TCP-проверка перед запуском Xray."""
    try:
        conn = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def test_via_http_proxy(local_port: int, timeout: float = XRAY_TEST_TIMEOUT) -> int | None:
    """Отправляет реальный HTTP-запрос через локальный порт Xray и замеряет задержку."""
    loop = asyncio.get_running_loop()
    start = loop.time()
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", local_port),
            timeout=timeout,
        )
        request_bytes = (
            f"GET {TEST_URL} HTTP/1.1\r\n"
            f"Host: {TEST_HOST}\r\n"
            "User-Agent: Mozilla/5.0\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(request_bytes)
        await writer.drain()

        status_line = await asyncio.wait_for(reader.readline(), timeout=timeout)
        latency = int((loop.time() - start) * 1000)
        if b"204" in status_line or b"200" in status_line:
            return latency
        return None
    except Exception:
        return None
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


async def test_xray_batch(xray_bin: str, batch: list[dict], base_port: int = 21000) -> list[dict]:
    """Запускает Xray на пачке узлов и проверяет реальное прохождение трафика."""
    if not batch:
        return []

    inbounds = []
    outbounds = []
    rules = []

    for idx, node in enumerate(batch):
        in_tag = f"in_{idx}"
        out_tag = f"out_{idx}"
        inbounds.append({
            "tag": in_tag,
            "listen": "127.0.0.1",
            "port": base_port + idx,
            "protocol": "http",
        })
        ob = dict(node["outbound"])
        ob["tag"] = out_tag
        outbounds.append(ob)
        rules.append({
            "type": "field",
            "inboundTag": [in_tag],
            "outboundTag": out_tag,
        })

    config = {
        "log": {"loglevel": "none"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"rules": rules},
    }

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tmp:
        json.dump(config, tmp)
        cfg_path = tmp.name

    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            xray_bin, "run", "-c", cfg_path,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await asyncio.sleep(0.6)

        # Если один битый конфиг уронил всю пачку — делим пачку пополам и проверяем рекурсивно
        if proc.returncode is not None:
            if len(batch) == 1:
                return []
            mid = len(batch) // 2
            left = await test_xray_batch(xray_bin, batch[:mid], base_port)
            right = await test_xray_batch(xray_bin, batch[mid:], base_port)
            return left + right

        tasks = [test_via_http_proxy(base_port + idx) for idx in range(len(batch))]
        results = await asyncio.gather(*tasks)

        working = []
        for node, ping in zip(batch, results):
            if ping is not None:
                node["ping"] = ping
                working.append(node)
        return working
    finally:
        if proc is not None and proc.returncode is None:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except Exception:
                proc.kill()
        if os.path.exists(cfg_path):
            os.remove(cfg_path)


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
        node = parse_node(line)
        if not node:
            skipped_invalid += 1
            continue
        wl = is_whitelist(src_url, node["sni"], node["remark"])
        key = node["dedup_key"]
        if key not in unique_nodes:
            node["wl"] = wl
            unique_nodes[key] = node
        elif wl:
            unique_nodes[key]["wl"] = True

    nodes = list(unique_nodes.values())
    print(f"Валидных уникальных конфигов: {len(nodes)} (отброшено невалидных: {skipped_invalid})")

    # Этап 1: быстрая TCP-фильтрация мёртвых IP/портов
    sem = asyncio.Semaphore(120)

    async def tcp_probe(node):
        async with sem:
            return node if await check_tcp(node["host"], node["port"]) else None

    tcp_results = await asyncio.gather(*(tcp_probe(n) for n in nodes))
    tcp_alive = [n for n in tcp_results if n is not None]
    print(f"Прошли быстрый TCP-тест: {len(tcp_alive)} из {len(nodes)}")

    # Этап 2: реальная проверка туннеля через Xray-core (URL-test generate_204)
    xray_bin = shutil.which("xray") or ("./xray" if os.path.isfile("./xray") else None)
    if xray_bin:
        print(f"Запуск реальной проверки трафика через Xray ({xray_bin})...")
        alive = []
        for i in range(0, len(tcp_alive), XRAY_BATCH_SIZE):
            batch = tcp_alive[i : i + XRAY_BATCH_SIZE]
            batch_ok = await test_xray_batch(xray_bin, batch)
            alive.extend(batch_ok)
            print(f" -> Пачка {i // XRAY_BATCH_SIZE + 1}: рабочих {len(batch_ok)} из {len(batch)}")
    else:
        print("[WARN] Xray не найден! Сохраняем результаты только по TCP-тесту.")
        for n in tcp_alive:
            n["ping"] = 0
        alive = tcp_alive

    alive.sort(key=lambda x: x["ping"])
    print(f"Итого реально рабочих серверов: {len(alive)}")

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
