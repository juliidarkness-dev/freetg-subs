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

# Тестовые URL для реальной HTTP HEAD проверки через sing-box (основной + резервный)
TEST_TARGETS = (
    ("cp.cloudflare.com", "http://cp.cloudflare.com/generate_204"),
    ("www.gstatic.com", "http://www.gstatic.com/generate_204"),
)
SINGBOX_BATCH_SIZE = 25
SINGBOX_TEST_TIMEOUT = 7.5
PRECHECK_TIMEOUT = 4.0

# Информационная строка, которая будет отображаться первой в списке серверов
BANNER_TEXT = "📢 канал @url_free_tg"

# Названия подписок, которые автоматически подтянутся в прокси-клиент
PROFILE_TITLE_ALL = "URL://FREE_TG(ALL)"
PROFILE_TITLE_WL = "URL://FREE_TG(WL)"
PROFILE_TITLE_BL = "URL://FREE_TG(BL)"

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

SUPPORTED_SCHEMES = ("vless://", "vmess://", "trojan://", "hysteria2://", "hy2://", "tuic://")
LINK_REGEX = re.compile(
    r"(?:vless|vmess|trojan|hysteria2|hy2|tuic)://[^\s<>\"']+",
    re.IGNORECASE,
)

VALID_VMESS_SCY = {"auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305"}
VALID_UTLS_FP = {"chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized"}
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
    """Извлекает все поддерживаемые прокси-ссылки из текста (без Shadowsocks)."""
    links = []
    for match in LINK_REGEX.findall(text):
        scheme, rest = match.split("://", 1)
        links.append(f"{scheme.lower()}://{rest.strip()}")
    return links


def sanitize_fp(fp: str) -> str:
    """Возвращает валидный для sing-box uTLS fingerprint."""
    fp_low = (fp or "").strip().lower()
    return fp_low if fp_low in VALID_UTLS_FP else "chrome"


def sanitize_sid(sid: str) -> str:
    """Оставляет только валидный hex short_id для Reality."""
    sid_clean = (sid or "").strip()
    if sid_clean and len(sid_clean) <= 16 and re.fullmatch(r"[0-9a-fA-F]+", sid_clean):
        return sid_clean
    return ""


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
                "fingerprint": sanitize_fp(fp),
            },
            "reality": {
                "enabled": True,
                "public_key": pbk,
                "short_id": sanitize_sid(sid),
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
            tls_cfg["utls"] = {"enabled": True, "fingerprint": sanitize_fp(fp)}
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

        # 2. Hysteria2 (UDP)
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

        # 3. TUIC (UDP)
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

        # 4. VLESS и Trojan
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
        pbk = urllib.parse.unquote(qs.get("pbk", [""])[0]).strip()
        sid = urllib.parse.unquote(qs.get("sid", [""])[0]).strip()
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


async def precheck_node(node: dict, timeout: float = PRECHECK_TIMEOUT) -> bool:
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


async def wait_port_ready(proc, port: int, max_wait: float = 3.0) -> bool:
    """Ждёт, пока sing-box откроет локальный порт (или упадёт с ошибкой)."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + max_wait
    while loop.time() < deadline:
        if proc.returncode is not None:
            return False
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", port),
                timeout=0.25,
            )
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return True
        except Exception:
            await asyncio.sleep(0.1)
    return proc.returncode is None


async def test_via_http_head(local_port: int, timeout: float = SINGBOX_TEST_TIMEOUT) -> int | None:
    """Отправляет HTTP HEAD через локальный порт sing-box с резервным URL."""
    loop = asyncio.get_running_loop()
    for target_host, target_url in TEST_TARGETS:
        start = loop.time()
        writer = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", local_port),
                timeout=timeout,
            )
            request_bytes = (
                f"HEAD {target_url} HTTP/1.1\r\n"
                f"Host: {target_host}\r\n"
                "User-Agent: Mozilla/5.0\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(request_bytes)
            await writer.drain()

            status_line = await asyncio.wait_for(reader.readline(), timeout=timeout)
            latency = int((loop.time() - start) * 1000)
            if b"204" in status_line or b"200" in status_line:
                return latency
        except Exception:
            pass
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
    return None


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
        ready = await wait_port_ready(proc, base_port)

        # Если один битый конфиг уронил запуск пачки — делим пополам и проверяем рекурсивно
        if not ready or proc.returncode is not None:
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


def build_banner_link(text: str) -> str:
    """Создаёт информационную строку-заглушку для отображения сверху списка серверов."""
    encoded = urllib.parse.quote(text, safe="")
    return f"vless://00000000-0000-0000-0000-000000000000@127.0.0.1:80?encryption=none&security=none&type=tcp#{encoded}"


def build_subscription_content(title: str, links: list[str]) -> str:
    """Добавляет мета-заголовки профиля (название и автообновление) перед списком серверов."""
    title_b64 = base64.b64encode(title.encode("utf-8")).decode("utf-8")
    headers = [
        f"#profile-title: base64:{title_b64}",
        "#profile-update-interval: 1",
        "#support-url: https://t.me/url_free_tg",
        "#profile-web-page-url: https://t.me/url_free_tg",
    ]
    return "\n".join(headers + links)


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
    print(f"Валидных уникальных конфигов: {len(nodes)} (отброшено невалидных/неподдерживаемых: {skipped_invalid})")

    # Этап 1: быстрый отсев мёртвых IP/портов (TCP для обычных, DNS для UDP)
    sem = asyncio.Semaphore(100)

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

    # Сортируем по скорости ответа, но сам пинг в названии не показываем
    alive.sort(key=lambda x: x["ping"])
    print(f"Итого реально рабочих серверов: {len(alive)}")

    unique_hosts = list({n["host"] for n in alive})
    with ThreadPoolExecutor(max_workers=10) as pool:
        list(pool.map(get_geo, unique_hosts))

    banner_link = build_banner_link(BANNER_TEXT)
    wl_links = [banner_link]
    bl_links = [banner_link]
    all_links = [banner_link]

    for n in alive:
        cc, flag = get_geo(n["host"])
        tag = "[WL]" if n["wl"] else "[BL]"
        proto = n["link"].split("://")[0].upper()
        if proto == "HYSTERIA2":
            proto = "HY2"
        new_name = f"{flag} {cc} | Free_TG {tag} | {proto}"
        final_link = rebuild_link(n["link"], new_name, n["vmess"])

        all_links.append(final_link)
        if n["wl"]:
            wl_links.append(final_link)
        else:
            bl_links.append(final_link)

    all_text = build_subscription_content(PROFILE_TITLE_ALL, all_links)
    wl_text = build_subscription_content(PROFILE_TITLE_WL, wl_links)
    bl_text = build_subscription_content(PROFILE_TITLE_BL, bl_links)

    os.makedirs("subs", exist_ok=True)
    outputs = {
        "subs/all.txt": all_text,
        "subs/wl.txt": wl_text,
        "subs/bl.txt": bl_text,
        "subs/all_b64.txt": base64.b64encode(all_text.encode("utf-8")).decode("utf-8"),
        "subs/wl_b64.txt": base64.b64encode(wl_text.encode("utf-8")).decode("utf-8"),
        "subs/bl_b64.txt": base64.b64encode(bl_text.encode("utf-8")).decode("utf-8"),
    }

    for path, data in outputs.items():
        with open(path, "w", encoding="utf-8") as f:
            f.write(data)

    print(
        f"Готово! Всего: {len(all_links) - 1} | "
        f"[WL]: {len(wl_links) - 1} | [BL]: {len(bl_links) - 1}"
    )


if __name__ == "__main__":
    asyncio.run(main())
