#!/usr/bin/env python3
"""Проверка VPN-серверов из подписок через реальный xray.

Этапы:
1. Скачать все подписки из списка SUBS (вверху файла), убрать дубли.
2. Быстрый TCP-фильтр (отсекает мёртвые порты).
3. Реальная проверка: xray поднимает SOCKS на каждый сервер, запрос на generate_204.
4. Рабочие серверы -> vpn.json (отсортированы по задержке).
"""
import asyncio
import base64
import json
import os
import socket
import subprocess
import sys
import statistics
import tempfile
import time
import urllib.parse as up
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import requests

# Подписки (репозиторий приватный, поэтому ссылки лежат прямо в коде)
SUBS = [
    "https://sub.vlessfo.ru/vlessforu/working_configs.txt",
    "https://warp-gen.cyb-portal.org/CP-035",
    "https://raw.githubusercontent.com/dangerden41k/vpn-checker/main/white",
    "https://pozor.bond/sub/fdxvhj7zoh",
]
OUT = os.environ.get("OUT_FILE", "vpn.json")
TCP_TIMEOUT = float(os.environ.get("TCP_TIMEOUT", "2.5"))
TCP_CONCURRENCY = int(os.environ.get("TCP_CONCURRENCY", "500"))
BATCH = int(os.environ.get("BATCH", "80"))
BASE_PORT = 21000
TEST_URL = os.environ.get("TEST_URL", "http://cp.cloudflare.com/generate_204")
HTTP_TIMEOUT = float(os.environ.get("HTTP_TIMEOUT", "8"))


def b64d(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", "ignore")


# ---------- подписки ----------
def fetch_sub(url):
    try:
        r = requests.get(url, timeout=30, headers={"User-Agent": "v2rayN/6.0"})
        r.raise_for_status()
        text = r.text.strip()
    except Exception as e:
        print(f"[!] подписка не скачалась: {type(e).__name__}")
        return None
    first = text.split("\n")[0] if text else ""
    if "://" not in first:
        try:
            text = b64d(text)
        except Exception:
            pass
    return [l.strip() for l in text.splitlines() if "://" in l]


# ---------- парсинг ссылок -> outbound для xray ----------
def make_stream(p, default_sec="none"):
    net = p.get("type", "tcp") or "tcp"
    if net == "raw":
        net = "tcp"
    sec = p.get("security", default_sec) or "none"
    if sec not in ("none", "tls", "reality"):
        return None
    st = {"network": net, "security": sec}
    if sec == "tls":
        tls = {
            "serverName": p.get("sni") or p.get("host", ""),
            "fingerprint": p.get("fp") or "chrome",
            "allowInsecure": p.get("allowInsecure") == "1" or p.get("insecure") == "1",
        }
        if p.get("alpn"):
            tls["alpn"] = p["alpn"].split(",")
        st["tlsSettings"] = tls
    elif sec == "reality":
        st["realitySettings"] = {
            "serverName": p.get("sni", ""),
            "fingerprint": p.get("fp") or "chrome",
            "publicKey": p.get("pbk", ""),
            "shortId": p.get("sid", ""),
            "spiderX": p.get("spx", ""),
        }
    if net == "ws":
        ws = {"path": p.get("path") or "/"}
        if p.get("host"):
            ws["headers"] = {"Host": p["host"]}
        st["wsSettings"] = ws
    elif net == "grpc":
        st["grpcSettings"] = {"serviceName": p.get("serviceName", "")}
    elif net == "httpupgrade":
        st["httpupgradeSettings"] = {"path": p.get("path") or "/", "host": p.get("host", "")}
    elif net in ("xhttp", "splithttp"):
        st["network"] = "xhttp"
        st["xhttpSettings"] = {
            "path": p.get("path") or "/",
            "host": p.get("host", ""),
            "mode": p.get("mode", "auto"),
        }
    elif net != "tcp":
        return None
    return st


def parse_link(link):
    try:
        proto = link.split("://", 1)[0].lower()
        if proto in ("vless", "trojan"):
            u = up.urlparse(link)
            p = {k: v[0] for k, v in up.parse_qs(u.query).items()}
            host, port = u.hostname, u.port
            secret = up.unquote(u.username or "")
            name = up.unquote(u.fragment)
            if proto == "vless":
                st = make_stream(p)
                if st is None:
                    return None
                user = {"id": secret, "encryption": p.get("encryption", "none")}
                if p.get("flow"):
                    user["flow"] = p["flow"]
                out = {"protocol": "vless",
                       "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
                       "streamSettings": st}
            else:
                st = make_stream(p, default_sec="tls")
                if st is None:
                    return None
                out = {"protocol": "trojan",
                       "settings": {"servers": [{"address": host, "port": port, "password": secret}]},
                       "streamSettings": st}
        elif proto == "vmess":
            d = json.loads(b64d(link[8:]))
            host, port = d["add"], int(d["port"])
            secret, name = d["id"], d.get("ps", "")
            p = {"type": d.get("net", "tcp"),
                 "security": "tls" if d.get("tls") == "tls" else "none",
                 "sni": d.get("sni", ""), "host": d.get("host", ""),
                 "path": d.get("path", ""), "alpn": d.get("alpn", ""),
                 "fp": d.get("fp", ""), "serviceName": d.get("path", "")}
            st = make_stream(p)
            if st is None:
                return None
            out = {"protocol": "vmess",
                   "settings": {"vnext": [{"address": host, "port": port, "users": [
                       {"id": secret, "alterId": int(d.get("aid") or 0),
                        "security": d.get("scy") or "auto"}]}]},
                   "streamSettings": st}
        elif proto == "ss":
            if "plugin=" in link:
                return None
            body, name = link[5:], ""
            if "#" in body:
                body, name = body.split("#", 1)
                name = up.unquote(name)
            body = body.split("?")[0]
            if "@" not in body:
                body = b64d(body)
            userinfo, hostport = body.rsplit("@", 1)
            if ":" not in userinfo:
                userinfo = b64d(userinfo)
            method, secret = userinfo.split(":", 1)
            host, port = hostport.rsplit(":", 1)
            host, port = host.strip("[]"), int(port)
            out = {"protocol": "shadowsocks",
                   "settings": {"servers": [{"address": host, "port": port,
                                             "method": method, "password": secret}]}}
        else:
            return None
        if not host or not port:
            return None
        return {"proto": proto, "host": host, "port": int(port), "name": name,
                "key": (proto, host, int(port), secret), "out": out, "link": link}
    except Exception:
        return None


# ---------- этап 1: TCP ----------
async def _tcp_ok(host, port, sem):
    async with sem:
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(host, port), TCP_TIMEOUT)
            w.close()
            return True
        except Exception:
            return False


async def tcp_filter(servers):
    asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(200))
    sem = asyncio.Semaphore(TCP_CONCURRENCY)
    res = await asyncio.gather(*(_tcp_ok(s["host"], s["port"], sem) for s in servers))
    return [s for s, ok in zip(servers, res) if ok]


# ---------- этап 2: реальная проверка через xray ----------
def probe(port):
    px = {"http": f"socks5h://127.0.0.1:{port}", "https": f"socks5h://127.0.0.1:{port}"}
    best = None
    for _ in range(2):  # первый запрос = рукопожатие, второй = реальная задержка
        try:
            t = time.perf_counter()
            r = requests.get(TEST_URL, proxies=px, timeout=HTTP_TIMEOUT, allow_redirects=False)
            if r.status_code != 204:
                return None
            ms = int((time.perf_counter() - t) * 1000)
            best = ms if best is None else min(best, ms)
        except Exception:
            return None
    return best


def test_batch(batch, wd):
    if not batch:
        return []
    cfg = {"log": {"loglevel": "none"}, "inbounds": [], "outbounds": [],
           "routing": {"rules": []}}
    for i, s in enumerate(batch):
        cfg["inbounds"].append({"tag": f"in{i}", "listen": "127.0.0.1", "port": BASE_PORT + i,
                                "protocol": "socks", "settings": {"udp": False}})
        cfg["outbounds"].append({**s["out"], "tag": f"out{i}"})
        cfg["routing"]["rules"].append({"type": "field", "inboundTag": [f"in{i}"],
                                        "outboundTag": f"out{i}"})
    path = os.path.join(wd, "cfg.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    proc = subprocess.Popen(["xray", "run", "-c", path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(40):  # ждём запуска xray
            if proc.poll() is not None:
                break
            try:
                socket.create_connection(("127.0.0.1", BASE_PORT + len(batch) - 1), 0.2).close()
                break
            except OSError:
                time.sleep(0.2)
        if proc.poll() is not None:  # битый конфиг в пачке -> делим пополам
            if len(batch) == 1:
                return []
            mid = len(batch) // 2
            return test_batch(batch[:mid], wd) + test_batch(batch[mid:], wd)
        with ThreadPoolExecutor(len(batch)) as ex:
            lat = list(ex.map(probe, [BASE_PORT + i for i in range(len(batch))]))
        return [{**s, "latency": ms} for s, ms in zip(batch, lat) if ms is not None]
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def pct(a, b):
    return f"{a / b * 100:.1f}%" if b else "0%"


def fmt_dur(sec):
    m, s = divmod(int(sec), 60)
    return f"{m} мин {s} с"


def write_report(lines):
    text = "\n".join(lines)
    print(text)
    path = os.environ.get("GITHUB_STEP_SUMMARY")  # отчёт на странице запуска в Actions
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(text + "\n")


def main():
    t0 = time.time()
    subs = list(SUBS)
    if not subs:
        sys.exit("Список подписок пуст")

    servers, seen, st = [], set(), {}
    for idx, url in enumerate(subs, 1):
        links = fetch_sub(url)
        d = {"host": up.urlparse(url).netloc, "ok": links is not None, "links": 0,
             "parsed": 0, "dups": 0, "unique": 0, "tcp": 0, "good": 0, "skipped": Counter()}
        st[idx] = d
        for link in links or []:
            d["links"] += 1
            s = parse_link(link)
            if not s:
                d["skipped"][link.split("://", 1)[0].lower()[:20]] += 1
                continue
            d["parsed"] += 1
            if s["key"] in seen:
                d["dups"] += 1
                continue
            seen.add(s["key"])
            s["sub"] = idx
            servers.append(s)
            d["unique"] += 1
        print(f"подписка {idx} ({d['host']}): ссылок {d['links']}, новых {d['unique']}")
    t1 = time.time()

    alive = asyncio.run(tcp_filter(servers))
    for s in alive:
        st[s["sub"]]["tcp"] += 1
    print(f"после TCP-фильтра: {len(alive)}")
    t2 = time.time()

    good = []
    with tempfile.TemporaryDirectory() as wd:
        for i in range(0, len(alive), BATCH):
            good += test_batch(alive[i:i + BATCH], wd)
            print(f"проверено {min(i + BATCH, len(alive))}/{len(alive)}, рабочих {len(good)}")
    t3 = time.time()

    good.sort(key=lambda s: s["latency"])
    for s in good:
        st[s["sub"]]["good"] += 1

    # ---------- отчёт ----------
    total_links = sum(d["links"] for d in st.values())
    total_parsed = sum(d["parsed"] for d in st.values())
    total_dups = sum(d["dups"] for d in st.values())
    skipped = Counter()
    for d in st.values():
        skipped.update(d["skipped"])
    n_unique, n_tcp, n_good = len(servers), len(alive), len(good)

    L = ["# Отчёт проверки VPN-серверов", "",
         f"Дата: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} · "
         f"общее время: {fmt_dur(t3 - t0)}", "",
         "## Итого", "",
         "| Показатель | Значение |", "|---|---|",
         f"| Ссылок во всех подписках | {total_links} |",
         f"| Не поддерживаются / не разобраны | {total_links - total_parsed} |",
         f"| Дубли (убраны) | {total_dups} |",
         f"| Уникальных серверов к проверке | {n_unique} |",
         f"| Прошли TCP-фильтр | {n_tcp} ({pct(n_tcp, n_unique)}) |",
         f"| Прошли реальную проверку (xray) | {n_good} ({pct(n_good, n_tcp)} от TCP) |",
         f"| **Записано в {OUT}** | **{n_good}** |", "",
         "## По подпискам", "",
         "| # | Источник | Статус | Ссылок | Дублей | Уникальных | TCP | Рабочих |",
         "|---|---|---|---|---|---|---|---|"]
    for idx, d in st.items():
        status = "✅" if d["ok"] else "❌ не скачалась"
        L.append(f"| {idx} | {d['host']} | {status} | {d['links']} | {d['dups']} | "
                 f"{d['unique']} | {d['tcp']} | {d['good']} |")
    L.append("")
    L.append("Дубль засчитывается подписке, которая стоит в списке позже.")
    if skipped:
        L += ["", "Пропущено (формат не поддерживается): " +
              ", ".join(f"{k}: {v}" for k, v in skipped.most_common(8))]
    L += ["", "## Время этапов", "",
          f"- Скачивание и разбор подписок: {fmt_dur(t1 - t0)}",
          f"- TCP-фильтр: {fmt_dur(t2 - t1)}",
          f"- Проверка через xray: {fmt_dur(t3 - t2)}"]

    if good:
        lat = [s["latency"] for s in good]
        protos = Counter(s["proto"] for s in good)
        L += ["", "## Рабочие серверы", "",
              f"- Задержка: мин {min(lat)} мс · медиана {int(statistics.median(lat))} мс · "
              f"средняя {int(statistics.mean(lat))} мс · макс {max(lat)} мс",
              "- Протоколы: " + ", ".join(f"{k}: {v}" for k, v in protos.most_common()),
              "", "Топ-5 самых быстрых:", ""]
        for s in good[:5]:
            L.append(f"- {s['name'] or s['host']} — {s['latency']} мс (подписка {s['sub']})")
    else:
        L += ["", "❌ Рабочих серверов нет, файл не изменён."]
    write_report(L)

    if not good:
        sys.exit(1)

    data = {
        "updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "count": n_good,
        "stats": {"links": total_links, "unique": n_unique, "tcp_ok": n_tcp,
                  "working": n_good, "duration_sec": int(t3 - t0)},
        "servers": [{"name": s["name"], "link": s["link"], "protocol": s["proto"],
                     "sub": s["sub"], "latency": s["latency"]} for s in good],
    }
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
