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

# Тестовый URL для реальной HTTP HEAD проверки через sing-box
TEST_HOST = "www.gstatic.com"
TEST_URL = "http://www.gstatic.com/generate_204"
SINGBOX_BATCH_SIZE = 40
SINGBOX_TEST_TIMEOUT = 5.0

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
    "tinkoff", "т-банк",
]

RU_SNI_MARKERS = (
    ".ru", ".рф", ".su", "vk.com", "yandex.", "mail.ru", "ozon.ru", "wildberries.ru",
    "sberbank.ru", "tbank.ru", "gosuslugi.ru", "avito.ru", "kinopoisk.ru", "dzen.ru",
    "rutube.ru", "ok.ru", "2gis.ru", "kp.ru", "rbc.ru", "ria.ru", "gazprom",
    "mts.ru", "megafon.ru", "beeline.ru",
)

SUPPORTED_SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://")
UDP_SCHEMES = ("hysteria2://", "hy2://", "tuic://")
LINK_REGEX = re.compile(
    r"(?:vless|vmess|trojan|ss|hysteria2|hy2|tuic)://[^\s<>\"']+",
    re.IGNORECASE,
)

VALID_SS_METHODS = {
    "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
    "none",
}
VALID_VMESS_SCY = {"auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305"}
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
        "sing-box/1.10.0",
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


def build_sb_tls(
    security: str,
    host: str,
    sni: str,
    fp: str,
    pbk: str,
    sid: str,
    alpn: str,
) -> tuple[bool, dict | None]:
    """Собирает секцию tls для sing-box. Возвращает (valid, tls_dict)."""
    sec = (security or "none").lower()
    if sec in ("none", ""):
        return True, None

    if sec == "reality":
        if not pbk:
            return False, None
        tls_cfg: dict = {
            "enabled": True,
            "server_name": sni or host,
            "utls": {
                "enabled": True,
                "fingerprint": fp or "chrome",
            },
            "reality": {
                "enabled": True,
                "public_key": pbk,
                "short_id": sid or "",
            },
        }
        return True, tls_cfg

    if sec == "tls":
        tls_cfg = {
            "enabled": True,
            "server_name": sni or host,
            "insecure": True,
        }
        if fp:
            tls_cfg["utls"] = {"enabled": True, "fingerprint": fp}
        if alpn:
            alpn_list = [a.strip() for a in alpn.split(",") if a.strip()]
            if alpn_list:
                tls_cfg["alpn"] = alpn_list
        return True, tls_cfg

    return False, None


def build_sb_transport(
    network: str,
    host_hdr: str,
    path: str,
    service_name: str,
) -> tuple[bool, dict | None]:
    """Собирает секцию transport для sing-box. Возвращает (valid, transport_dict)."""
    net = (network or "tcp").lower()
    if net in ("tcp", "raw", "none", ""):
        return True, None

    if net == "ws":
        tr: dict = {"type": "ws", "path": path or "/"}
        if host_hdr:
            tr["headers"] = {"Host": host_hdr}
        return True, tr

    if net == "grpc":
        return True, {"type": "grpc", "service_name": service_name or path.lstrip("/")}

    if net == "httpupgrade":
        tr = {"type": "httpupgrade", "path": path or "/"}
        if host_hdr:
            tr["host"] = host_hdr
        return True, tr

    if net in ("http", "h2"):
        tr = {"type": "http", "path": path or "/"}
        if host_hdr:
            tr["host"] = [host_hdr]
        return True, tr

    # xhttp/splithttp не поддерживается в sing-box
    return False, None


def parse_host_port(hostport: str) -> tuple[str, int] | None:
    if hostport.startswith("["):
        if "]:" not in hostport:
            return None
        host, port_str = hostport[1:].split("]:", 1)
    elif ":" in hostport:
        host, port_str = hostport.rsplit(":", 1)
    else:
        return None
    port_str = port_str.split("/", 1)[0].split(",", 1)[0]
    port = int(port_str)
    if not host or port <= 0 or port > 65535:
        return None
    return host, port


def parse_node(link: str) -> dict | None:
    """Парсит ссылку и формирует готовый outbound для sing-box."""
    link = link.strip()
    if not link.startswith(SUPPORTED_SCHEMES):
        return None

    try:
        # 1. VMess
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
            fp = str(data.get("fp") or "").strip()
            alpn = str(data.get("alpn") or "").strip()
            aid = int(data.get("aid") or 0)
            scy = str(data.get("scy") or "auto").strip().lower()
            if scy not in VALID_VMESS_SCY:
                scy = "auto"
            remark = str(data.get("ps") or "")

            ok_tls, tls_cfg = build_sb_tls(security, host, sni, fp, "", "", alpn)
            ok_tr, tr_cfg = build_sb_transport(net, host_hdr, path, path)
            if not ok_tls or not ok_tr:
                return None

            outbound: dict = {
                "type": "vmess",
                "server": host,
                "server_port": port,
                "uuid": uid,
                "security": scy,
                "alter_id": aid,
            }
            if tls_cfg:
                outbound["tls"] = tls_cfg
            if tr_cfg:
                outbound["transport"] = tr_cfg

            return {
                "link": link,
                "host": host,
                "port": port,
                "sni": sni,
                "remark": remark,
                "is_udp": False,
                "dedup_key": f"vmess:{host}:{port}:{uid}:{sni}:{path}",
                "vmess": data,
                "outbound": outbound,
            }

        # 2. Shadowsocks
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

            hp = parse_host_port(hostport)
            if not hp:
                return None
            host, port = hp

            outbound = {
                "type": "shadowsocks",
                "server": host,
                "server_port": port,
                "method": method,
                "password": password,
            }
            return {
                "link": link,
                "host": host,
                "port": port,
                "sni": "",
                "remark": remark,
                "is_udp": False,
                "dedup_key": f"ss:{host}:{port}:{method}:{password}",
                "vmess": None,
                "outbound": outbound,
            }

        # 3. Hysteria2 (UDP)
        if link.startswith(("hysteria2://", "hy2://")):
            parsed = urllib.parse.urlsplit(link)
            remark = urllib.parse.unquote(parsed.fragment or "")
            if "@" not in parsed.netloc:
                return None
            password_raw, hostport = parsed.netloc.rsplit("@", 1)
            password = urllib.parse.unquote(password_raw).strip()
            hp = parse_host_port(hostport)
            if not hp or not password:
                return None
            host, port = hp

            qs = urllib.parse.parse_qs(parsed.query)
            sni = (qs.get("sni", [""])[0] or qs.get("peer", [""])[0] or "").strip().lower()
            obfs_type = qs.get("obfs", [""])[0].strip().lower()
            obfs_pw = urllib.parse.unquote(qs.get("obfs-password", [""])[0]).strip()

            outbound = {
                "type": "hysteria2",
                "server": host,
                "server_port": port,
                "password": password,
                "tls": {
                    "enabled": True,
                    "server_name": sni or host,
                    "insecure": True,
                },
            }
            if obfs_type == "salamander" and obfs_pw:
                outbound["obfs"] = {"type": "salamander", "password": obfs_pw}

            return {
                "link": link,
                "host": host,
                "port": port,
                "sni": sni,
                "remark": remark,
                "is_udp": True,
                "dedup_key": f"hy2:{host}:{port}:{password}:{sni}",
                "vmess": None,
                "outbound": outbound,
            }

        # 4. TUIC (UDP)
        if link.startswith("tuic://"):
            parsed = urllib.parse.urlsplit(link)
            remark = urllib.parse.unquote(parsed.fragment or "")
            if "@" not in parsed.netloc:
                return None
            userinfo_raw, hostport = parsed.netloc.rsplit("@", 1)
            userinfo = urllib.parse.unquote(userinfo_raw)
            if ":" not in userinfo:
                return None
            uid, password = userinfo.split(":", 1)
            hp = parse_host_port(hostport)
            if not hp or not uid:
                return None
            host, port = hp

            qs = urllib.parse.parse_qs(parsed.query)
            sni = (qs.get("sni", [""])[0] or "").strip().lower()
            cc = qs.get("congestion_control", ["bbr"])[0].strip().lower()
            if cc not in ("cubic", "new_reno", "bbr"):
                cc = "bbr"
            alpn_raw = urllib.parse.unquote(qs.get("alpn", ["h3"])[0]).strip()
            alpn_list = [a.strip() for a in alpn_raw.split(",") if a.strip()] or ["h3"]

            outbound = {
                "type": "tuic",
                "server": host,
                "server_port": port,
                "uuid": uid.strip(),
                "password": password,
                "congestion_control": cc,
                "tls": {
                    "enabled": True,
                    "server_name": sni or host,
                    "insecure": True,
                    "alpn": alpn_list,
                },
            }
            return {
                "link": link,
                "host": host,
                "port": port,
                "sni": sni,
                "remark": remark,
                "is_udp": True,
                "dedup_key": f"tuic:{host}:{port}:{uid}:{sni}",
                "vmess": None,
                "outbound": outbound,
            }

        # 5. VLESS и Trojan
        parsed = urllib.parse.urlsplit(link)
        remark = urllib.parse.unquote(parsed.fragment or "")
        if "@" not in parsed.netloc:
            return None
        userinfo, hostport = parsed.netloc.rsplit("@", 1)
        userinfo = urllib.parse.unquote(userinfo).strip()
        hp = parse_host_port(hostport)
        if not hp or not userinfo:
            return None
        host, port = hp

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
        alpn = urllib.parse.unquote(qs.get("alpn", [""])[0]).strip()

        ok_tls, tls_cfg = build_sb_tls(security, host, sni, fp, pbk, sid, alpn)
        ok_tr, tr_cfg = build_sb_transport(net, host_hdr, path, service_name)
        if not ok_tls or not ok_tr:
            return None

        if parsed.scheme == "vless":
            outbound = {
                "type": "vless",
                "server": host,
                "server_port": port,
                "uuid": userinfo,
            }
            flow = qs.get("flow", [""])[0].strip()
            if flow.startswith("xtls-rprx-vision") and tr_cfg is None and tls_cfg is not None:
                outbound["flow"] = "xtls-rprx-vision"
        else:
            outbound = {
                "type": "trojan",
                "server": host,
                "server_port": port,
                "password": userinfo,
            }

        if tls_cfg:
            outbound["tls"] = tls_cfg
        if tr_cfg:
            outbound["transport"] = tr_cfg

        dedup_key = f"{parsed.scheme}:{host}:{port}:{userinfo}:{sni}:{path}:{pbk}"
        return {
            "link": link,
            "host": host,
            "port": port,
            "sni": sni,
            "remark": remark,
            "is_udp": False,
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


async def precheck_node(node: dict, timeout: float = 2.5) -> bool:
    """Быстрая предварительная проверка: TCP для обычных и DNS для UDP-протоколов."""
    loop = asyncio.get_running_loop()
    if node["is_udp"]:
        try:
            await asyncio.wait_for(loop.getaddrinfo(node["host"], node["port"]), timeout=timeout)
            return True
        except Exception:
            return False
    try:
        conn = asyncio.open_connection(node["host"], node["port"])
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def test_via_http_head(local_port: int, timeout: float = SINGBOX_TEST_TIMEOUT) -> int | None:
    """Отправляет реальный HTTP HEAD запрос через локальный порт sing-box и замеряет пинг."""
    loop = asyncio.get_running_loop()
    start = loop.time()
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", local_port),
            timeout=timeout,
        )
        request_bytes = (
            f"HEAD {TEST_URL} HTTP/1.1\r\n"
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


async def test_singbox_batch(sb_bin: str, batch: list[dict], base_port: int = 22000) -> list[dict]:
    """Запускает sing-box на пачке узлов и проверяет реальное прохождение трафика через HTTP HEAD."""
    if not batch:
        return []

    inbounds = []
    outbounds = []
    rules = []

    for idx, node in enumerate(batch):
        in_tag = f"in_{idx}"
        out_tag = f"out_{idx}"
        inbounds.append({
            "type": "http",
            "tag": in_tag,
            "listen": "127.0.0.1",
            "listen_port": base_port + idx,
        })
        ob = dict(node["outbound"])
        ob["tag"] = out_tag
        outbounds.append(ob)
        rules.append({
            "inbound": [in_tag],
            "outbound": out_tag,
        })

    outbounds.append({"type": "direct", "tag": "direct"})

    config = {
        "log": {"disabled": True},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": "direct",
        },
    }

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tmp:
        json.dump(config, tmp)
        cfg_path = tmp.name

    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            sb_bin, "run", "-c", cfg_path,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await asyncio.sleep(0.6)

        # Если один битый конфиг уронил запуск пачки — делим пополам и проверяем рекурсивно
        if proc.returncode is not None:
            if len(batch) == 1:
                return []
            mid = len(batch) // 2
            left = await test_singbox_batch(sb_bin, batch[:mid], base_port)
            right = await test_singbox_batch(sb_bin, batch[mid:], base_port)
            return left + right

        tasks = [test_via_http_head(base_port + idx) for idx in range(len(batch))]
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

    # Этап 1: быстрый отсев мёртвых IP/портов (TCP для обычных, DNS для UDP)
    sem = asyncio.Semaphore(120)

    async def probe(node):
        async with sem:
            return node if await precheck_node(node) else None

    pre_results = await asyncio.gather(*(probe(n) for n in nodes))
    pre_alive = [n for n in pre_results if n is not None]
    print(f"Прошли предварительную проверку: {len(pre_alive)} из {len(nodes)}")

    # Этап 2: реальная HTTP HEAD проверка через sing-box
    sb_bin = shutil.which("sing-box") or ("./sing-box" if os.path.isfile("./sing-box") else None)
    if sb_bin:
        print(f"Запуск реальной HTTP HEAD проверки через sing-box ({sb_bin})...")
        alive = []
        for i in range(0, len(pre_alive), SINGBOX_BATCH_SIZE):
            batch = pre_alive[i : i + SINGBOX_BATCH_SIZE]
            batch_ok = await test_singbox_batch(sb_bin, batch)
            alive.extend(batch_ok)
            print(f" -> Пачка {i // SINGBOX_BATCH_SIZE + 1}: рабочих {len(batch_ok)} из {len(batch)}")
    else:
        print("[WARN] sing-box не найден! Сохраняем результаты только после предварительной проверки.")
        for n in pre_alive:
            n["ping"] = 0
        alive = pre_alive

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
        if proto == "HYSTERIA2":
            proto = "HY2"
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
