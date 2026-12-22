#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# ISpyWithMyEye v9.5 — анализатор устройств в частных сетях (аудит своей сети).
#
# АРХИТЕКТУРА — блоки независимы, любой можно удалить или переписать:
#   0. SAFETY GATE        — вынесен в отдельный модуль safety_gate.py.
#                           Максимальная изоляция: только stdlib, ноль
#                           импортов из проекта, чистые функции, никакого
#                           print. Единственная точка входа для каждого
#                           типа цели. БЕЗ ЭТОГО МОДУЛЯ ЗАПУСК НЕВОЗМОЖЕН:
#                           это граница легальности, а не настройка.
#   1. КОНФИГУРАЦИЯ       — порты, подписи, профили сканирования.
#   2. СЕТЕВЫЕ ПРИМИТИВЫ  — socket-функции с таймаутами.
#   3. БЛОК СКАНЕРА       — заменяемый плагин (реестр + NullScanner).
#   4. БЛОК ВЕРДИКТА      — заменяемый плагин (реестр + NullVerdict).
#   5. БЛОК ОТЧЁТОВ       — JSON / CSV / досье; удаляется безболезненно.
# Если блок удалён целиком, программа продолжает работать:
# сканер -> NullScanner (пустой результат), вердикт -> сырые улики,
# отчёты -> пропуск с сообщением.

import socket
import subprocess
import json
import ipaddress
import re
import sys
import os
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

# ============================================================================
# 1. КОНФИГУРАЦИЯ (переопределяется аргументами конструктора, без правки кода)
# ============================================================================
RTSP_PORTS = [554, 8554, 10554, 55554]
HTTP_PORTS = [80, 8080, 8081, 443]
CAMERA_SPECIAL_PORTS = {37777, 8000, 8800, 34567}
TIMEOUT = 2.0

SCAN_PROFILES = {
    "quick": {"rtsp": [554], "http": [80]},
    "full":  {"rtsp": RTSP_PORTS, "http": HTTP_PORTS},
}

VENDOR_SIGNATURES = {
    "hikvision": "Hikvision", "hiwatch": "HiWatch", "dahua": "Dahua",
    "axis": "AXIS", "uniview": "Uniview", "hanwha": "Hanwha Techwin",
    "amcrest": "Amcrest", "foscam": "Foscam", "reolink": "Reolink",
    "ezviz": "EZVIZ", "imou": "IMOU", "wyze": "Wyze", "vivotek": "Vivotek",
    "bosch": "Bosch", "goahead": "GoAhead", "boa": "Boa",
    "mini_httpd": "mini_httpd", "xeye": "XMEye", "ivideon": "Ivideon",
    "tapo": "Tapo", "eufy": "Eufy", "blink": "Blink",
    "tplink": "TP-Link", "tp-link": "TP-Link", "zyxel": "Zyxel",
    "d-link": "D-Link", "asusrouter": "ASUS",
    "hp laserjet": "HP (принтер)", "ricoh": "Ricoh (принтер)",
    "xerox": "Xerox (принтер)", "epson": "Epson (принтер)",
}

VIDEO_PATHS = [
    "/cgi-bin/mjpg/video.cgi", "/axis-cgi/mjpg/video.cgi", "/live/ch00_0",
    "/video/mjpeg", "/stream", "/snapshot.cgi", "/onvif/device_service",
    "/media/video1", "/avc/stream1", "/rtsp/stream1",
    "/h264/ch1/main/av_stream", "/cgi-bin/snapshot.cgi", "/cam/snapshot",
    "/preview.cgi",
]

OUI_DB = {
    "00:17:88": ("Axis", True), "24:a4:3c": ("Hikvision", True),
    "18:a9:05": ("Dahua", True), "ac:cc:8e": ("Uniview", True),
    "ec:f4:bb": ("Amcrest", True), "90:a2:da": ("Foscam", True),
    "60:a4:4c": ("Reolink", True), "48:d6:d5": ("EZVIZ", True),
    "78:8a:20": ("IMOU", True), "50:c7:bf": ("Wyze", True),
    "84:c9:b2": ("Vivotek", True), "00:24:81": ("Bosch", True),
    "a4:fc:7f": ("Tapo", True), "30:8c:fb": ("Eufy", True),
    "68:37:e9": ("Blink", True), "c8:4a:72": ("XMEye", True),
    "14:cc:20": ("IVideon", True),
    "b8:27:eb": ("Raspberry Pi", False), "dc:a6:32": ("Ubiquiti", False),
    "00:16:3e": ("XenServer", False), "00:50:56": ("VMware", False),
    "00:0c:29": ("VMware", False),
}

COLORS = {"reset": "\033[0m", "red": "\033[91m", "yellow": "\033[93m",
          "green": "\033[92m", "cyan": "\033[96m"}


def color(text, c):
    if os.name == "nt" or not sys.stdout.isatty():
        return text
    return COLORS.get(c, "") + text + COLORS["reset"]


def sanitize_output(text):
    if not isinstance(text, str):
        text = str(text)
    return re.sub(r"[\x00-\x1F\x7F]+", " ", text)


def string_to_hosts(s):
    """Парсинг строки цели: IP | CIDR | ip-ip | список через запятую.
    Размер и частность проверяет safety_gate ДО разворачивания в список."""
    s = (s or "").strip()
    if not s:
        raise ValueError("пустой ввод")
    if "/" in s:
        ok, reason, net = safety_gate.check_cidr(s)
        if not ok:
            raise ValueError(reason)
        return [str(x) for x in net.hosts()] or [str(net.network_address)]
    if "-" in s and s.count("-") == 1:
        a, _, b = s.partition("-")
        ok, reason, count = safety_gate.check_range(a.strip(), b.strip())
        if not ok:
            raise ValueError(reason)
        ipa = ipaddress.ip_address(a.strip())
        return [str(ipaddress.ip_address(i)) for i in range(int(ipa), int(ipa) + count)]
    if "," in s:
        out = []
        for p in s.split(","):
            p = p.strip()
            if p:
                ipaddress.ip_address(p)
                out.append(p)
        return sorted(set(out), key=lambda x: int(ipaddress.ip_address(x)))
    ipaddress.ip_address(s)
    return [s]


# ============================================================================
# 2. СЕТЕВЫЕ ПРИМИТИВЫ — таймауты, закрытие сокетов в finally
# ============================================================================
def tcp_check(host, port, timeout=TIMEOUT):
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        return sock.connect_ex((host, port)) == 0
    except OSError:
        return False
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass


def rtsp_probe(host, port, timeout=TIMEOUT):
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        if sock.connect_ex((host, port)) == 0:
            sock.sendall(("OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nHost: " + host + "\r\n\r\n").encode())
            resp = sock.recv(1024)
            return True, sanitize_output(resp.decode(errors="ignore"))
    except OSError:
        pass
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass
    return False, ""


def http_get(host, port, path="/", timeout=TIMEOUT):
    """Возвращает (код, [заголовки, тело]). Санитайзер применяется ПОСЛЕ разделения."""
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        if sock.connect_ex((host, port)) != 0:
            return 0, ["", ""]
        sock.sendall(("GET " + path + " HTTP/1.1\r\nHost: " + host +
                      "\r\nConnection: close\r\n\r\n").encode())
        data = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
            if len(data) > 65536:
                break
        header, _, body = data.partition(b"\r\n\r\n")
        if header.startswith(b"HTTP/"):
            code = int(header.split(b"\r\n")[0].split()[1])
            return code, [sanitize_output(header.decode(errors="ignore")),
                          sanitize_output(body[:4000].decode(errors="ignore"))]
        return 0, ["", ""]
    except (OSError, ValueError, IndexError):
        return 0, ["", ""]
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass


def get_mac_from_arp(ip):
    try:
        r = subprocess.run(["arp", "-a"], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=3)
        for line in r.stdout.decode("utf-8", errors="ignore").splitlines():
            if ip in line:
                m = re.search(r"([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})", line)
                if m:
                    return m.group(0).lower()
    except Exception:
        pass
    return None


def reverse_dns(ip):
    old = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(2)
        name = socket.gethostbyaddr(ip)[0].lower()
        if any(k in name for k in ["cam", "camera", "nvr", "dvr", "ipcam"]):
            return name
    except Exception:
        pass
    finally:
        socket.setdefaulttimeout(old)
    return None


# ============================================================================
# 3. БЛОК СКАНЕРА (заменяемый плагин)
# ============================================================================
class ScannerBackend:
    """Контракт: scan(target) -> список словарей с сырыми уликами."""
    def scan(self, target):
        raise NotImplementedError


class LocalNetworkScanner(ScannerBackend):
    def __init__(self, profile="full", rtsp_ports=None, http_ports=None,
                 special_ports=None, threads=64, timeout=TIMEOUT):
        prof = SCAN_PROFILES.get(profile, SCAN_PROFILES["full"])
        self.rtsp_ports = rtsp_ports if rtsp_ports is not None else list(prof["rtsp"])
        self.http_ports = http_ports if http_ports is not None else list(prof["http"])
        self.special_ports = special_ports if special_ports is not None else set(CAMERA_SPECIAL_PORTS)
        self.threads = threads
        self.timeout = timeout

    def scan(self, target):
        if isinstance(target, str):
            target = string_to_hosts(target)
        ok, reason = safety_gate.check_hosts(list(target))
        if not ok:
            print(color("[!] Блок: " + reason, "red"))
            return []
        hosts = list(target)
        print("[*] Проверяю " + str(len(hosts)) + " хост(ов)...")
        alive = self._filter_alive(hosts)
        if not alive:
            print("[*] Живых хостов не найдено.")
            return []
        print("[*] Живых: " + str(len(alive)) + ". Снимаю улики...")
        devices = []
        with ThreadPoolExecutor(max_workers=min(32, len(alive))) as pool:
            futs = {pool.submit(self._probe_host, ip): ip for ip in alive}
            for f in as_completed(futs):
                devices.append(f.result())
        devices.sort(key=lambda d: [int(x) for x in d["ip"].split(".")])
        return devices

    def _filter_alive(self, hosts):
        alive = []
        with ThreadPoolExecutor(max_workers=max(1, min(self.threads, len(hosts)))) as pool:
            futs = {pool.submit(self._is_alive, ip): ip for ip in hosts}
            for f in as_completed(futs):
                if f.result():
                    alive.append(futs[f])
        return sorted(alive, key=lambda x: [int(p) for p in x.split(".")])

    def _is_alive(self, ip):
        for port in self.http_ports + self.rtsp_ports[:1]:
            if tcp_check(ip, port, self.timeout):
                return True
        return self._ping(ip)

    def _ping(self, ip):
        param = "-n" if os.name == "nt" else "-c"
        try:
            r = subprocess.run(["ping", param, "1", ip],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=2)
            return r.returncode == 0
        except Exception:
            return False

    def _probe_host(self, ip):
        dev = {"ip": ip, "mac": None, "alive": True, "open_ports": [],
               "rtsp": False, "rtsp_banner": "", "http_banners": [],
               "http_bodies": [], "video_paths": [], "auth_blocked": [],
               "rev_dns": None}
        ports = []
        for p in self.rtsp_ports + self.http_ports + list(self.special_ports):
            if tcp_check(ip, p, self.timeout):
                ports.append(p)
        dev["open_ports"] = sorted(set(ports))

        for p in self.rtsp_ports:
            if p in dev["open_ports"]:
                ok, banner = rtsp_probe(ip, p, self.timeout)
                if ok:
                    dev["rtsp"] = True
                    dev["rtsp_banner"] = banner
                    break

        home_bodies = {}
        for p in self.http_ports:
            if p in dev["open_ports"]:
                code, parts = http_get(ip, p, "/", self.timeout)
                if code:
                    dev["http_banners"].append(parts[0])
                    home_bodies[p] = parts[1]
                    dev["http_bodies"].append(parts[1])

        for path in VIDEO_PATHS:
            code, parts = 0, ["", ""]
            for p in self.http_ports:
                code, parts = http_get(ip, p, path, self.timeout)
                if code:
                    break
            if code in (200, 206):
                body = parts[1]
                if body and any(body == hb for hb in home_bodies.values()):
                    continue  # заглушка роутера, а не видео
                dev["video_paths"].append(path)
            elif code in (401, 403):
                dev["auth_blocked"].append(path)

        dev["mac"] = get_mac_from_arp(ip)
        dev["rev_dns"] = reverse_dns(ip)
        return dev


class NullScanner(ScannerBackend):
    def __init__(self, *a, **k):
        pass

    def scan(self, target):
        print("[*] Сканер не установлен — NullScanner. Пустой результат.")
        return []


SCANNER_REGISTRY = {"local": LocalNetworkScanner}


def register_scanner(name):
    def deco(cls):
        SCANNER_REGISTRY[name] = cls
        return cls
    return deco


def get_scanner(name="local", **opts):
    cls = SCANNER_REGISTRY.get(name, NullScanner)
    try:
        return cls(**opts)
    except TypeError as e:
        print("[!] Предупреждение: часть настроек сканера не применилась (" + str(e) + ")")
        return cls()


# ============================================================================
# 4. БЛОК ВЕРДИКТА (заменяемый плагин)
# ============================================================================
VERDICT_REGISTRY = {}


def register_verdict(name):
    def deco(cls):
        VERDICT_REGISTRY[name] = cls
        return cls
    return deco


class VerdictBackend:
    """Контракт: analyze(devices) -> список результатов с score и вердиктом."""
    def analyze(self, devices):
        raise NotImplementedError


@register_verdict("default")
class DefaultVerdictEngine(VerdictBackend):
    CAMERA_MARKERS = ["ip camera", "network camera", "cctv", "surveillance", "security camera"]
    ROUTER_MARKERS = ["router", "gateway", "ip sharing", "wireless router", "openwrt"]
    PRINTER_MARKERS = ["printer", "laserjet"]

    def vendor_from_banner(self, text):
        t = (text or "").lower()
        for k, v in VENDOR_SIGNATURES.items():
            if k in t:
                return v
        return None

    def score(self, dev):
        s = 0
        reasons = []
        if dev.get("rtsp"):
            s += 50
            reasons.append("RTSP-порт отвечает")
        hay = " ".join([dev.get("rtsp_banner", "")] +
                       dev.get("http_banners", []) +
                       dev.get("http_bodies", [])).lower()
        for ind in self.CAMERA_MARKERS:
            if ind in hay:
                s += 25
                reasons.append("маркер: '" + ind + "'")
                break
        vendor = self.vendor_from_banner(hay)
        if vendor:
            if "принтер" in vendor.lower():
                s -= 30
                reasons.append("подпись вендора: " + vendor + " (штраф: не камера)")
            else:
                s += 20
                reasons.append("подпись вендора: " + vendor)
        paths = dev.get("video_paths", [])
        if paths:
            s += len(paths) * 10
            reasons.append("видеопути: " + ", ".join(paths[:3]))
        auth = dev.get("auth_blocked", [])
        if auth:
            s += len(auth) * 5
            reasons.append("поток под паролем (401/403): " + str(len(auth)) + " путей")
        if CAMERA_SPECIAL_PORTS & set(dev.get("open_ports", [])):
            s += 12
            reasons.append("характерные порты камер")
        for ind in self.ROUTER_MARKERS:
            if ind in hay:
                s -= 25
                reasons.append("признак роутера: '" + ind + "'")
                break
        vmac = OUI_DB.get((dev.get("mac") or "")[:8])
        if vmac:
            name, is_cam = vmac
            if is_cam:
                s += 20
                reasons.append("MAC-вендор: " + name)
            else:
                s -= 35
                reasons.append("MAC указывает на не-камеру: " + name)
        if dev.get("rev_dns"):
            s += 15
            reasons.append("reverse DNS: " + dev["rev_dns"])
        return max(0, min(200, s)), reasons

    def verdict(self, score):
        if score < 40:
            return "NOT_CAMERA", "[НЕ КАМЕРА]", "Нет признаков камеры."
        if score < 80:
            return "AMBIGUOUS", "[?]", "Признаки неоднозначны."
        if score < 140:
            return "CAMERA", "[КАМЕРА]", "Вероятно, это камера."
        return "ALMOST_SURE", "[ПОЧТИ НАВЕРНЯКА КАМЕРА]", "Очень высокая вероятность камеры."

    def analyze(self, devices):
        results = []
        for dev in devices:
            score, reasons = self.score(dev)
            code, label, human = self.verdict(score)
            results.append({"device": dev, "score": score, "reasons": reasons,
                            "verdict_code": code, "verdict_label": label,
                            "verdict_human": human})
        return results


class NullVerdict(VerdictBackend):
    def analyze(self, devices):
        return [{"device": d, "score": None, "reasons": [],
                 "verdict_code": "RAW", "verdict_label": "[ДАННЫЕ]",
                 "verdict_human": "Вердикт-движок не установлен: только сырые улики."}
                for d in devices]


def get_verdict_engine(name="default"):
    return VERDICT_REGISTRY.get(name, NullVerdict)()


def analyze_devices(devices):
    """Изолированная точка входа вердикта. Если блок удалён — сырые данные."""
    try:
        return get_verdict_engine("default").analyze(devices)
    except NameError:
        return [{"device": d, "score": None, "reasons": [],
                 "verdict_code": "RAW", "verdict_label": "[ДАННЫЕ]",
                 "verdict_human": "Блок вердикта удалён: возвращены сырые улики."}
                for d in devices]


# ============================================================================
# 5. БЛОК ОТЧЁТОВ (удаляется безболезненно)
# ============================================================================
def write_json_report(results, path):
    out = {"tool": "ISpyWithMyEye", "version": "9.5",
           "generated": datetime.now().isoformat(),
           "results": [{"ip": r["device"]["ip"], "mac": r["device"].get("mac"),
                        "open_ports": r["device"]["open_ports"],
                        "rtsp": r["device"]["rtsp"],
                        "rtsp_banner": r["device"].get("rtsp_banner", ""),
                        "video_paths": r["device"]["video_paths"],
                        "auth_blocked": r["device"]["auth_blocked"],
                        "rev_dns": r["device"]["rev_dns"],
                        "score": r["score"], "reasons": r["reasons"],
                        "verdict": r["verdict_code"],
                        "verdict_label": r["verdict_label"]} for r in results]}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)


def write_csv_report(results, path):
    rows = ["ip,score,verdict,mac,ports,video_paths"]
    for r in results:
        d = r["device"]
        rows.append(",".join([
            d["ip"], str(r["score"] if r["score"] is not None else ""),
            r["verdict_code"],
            d.get("mac") or "", " ".join(map(str, d["open_ports"])),
            " ".join(d["video_paths"])]))
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(rows) + "\n")


def write_dossier(results, path):
    lines = ["=" * 60, "ДОСЬЕ АУДИТА (ISpyWithMyEye v9.5)",
             "Сгенерировано: " + datetime.now().isoformat(), "=" * 60, ""]
    if not results:
        lines.append("Устройств не найдено.")
    for r in results:
        lines.append("--- " + r["device"]["ip"] + " ---")
        score_s = str(r["score"]) if r["score"] is not None else "—"
        lines.append("Вердикт: " + r["verdict_label"] + " (score " + score_s + ")")
        lines.append("Вывод: " + r["verdict_human"])
        lines.append("Признаки:")
        for reason in r["reasons"]:
            lines.append("  * " + reason)
        lines.append("")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


# ============================================================================
# ОРКЕСТРАЦИЯ
# ============================================================================
def print_results(results):
    if not results:
        print("[*] Устройств не найдено.")
        return
    print()
    print("=== РЕЗУЛЬТАТЫ ===")
    for r in results:
        score_s = str(r["score"]) if r["score"] is not None else "—"
        c = "red" if r["verdict_code"] == "ALMOST_SURE" else "yellow"
        print(color(r["verdict_label"], c) + " " + r["device"]["ip"] +
              " — score " + score_s)
        for reason in r["reasons"]:
            print("    - " + reason)


def print_summary(results):
    if not results:
        return
    counts = {}
    for r in results:
        counts[r["verdict_code"]] = counts.get(r["verdict_code"], 0) + 1
    parts = [k + ": " + str(v) for k, v in counts.items()]
    print("\n=== СВОДКА === " + " | ".join(parts))


def run_from_target(target, report=None, dossier=None, csv_report=None,
                    scanner_name="local", scanner_opts=None):
    ok, reason = safety_gate.check_hosts(
        list(string_to_hosts(target)) if isinstance(target, str) else list(target))
    if not ok:
        print(color("[!] Отказ: " + reason, "red"))
        return []
    devices = get_scanner(scanner_name, **(scanner_opts or {})).scan(target)
    results = analyze_devices(devices)
    print_results(results)
    print_summary(results)
    if report:
        try:
            write_json_report(results, report)
            print("[*] JSON-отчёт: " + report)
        except NameError:
            print("[*] Блок отчётов удалён — JSON не записан.")
    if csv_report:
        try:
            write_csv_report(results, csv_report)
            print("[*] CSV-отчёт: " + csv_report)
        except NameError:
            print("[*] Блок отчётов удалён — CSV не записан.")
    if dossier:
        try:
            write_dossier(results, dossier)
            print("[*] Досье: " + dossier)
        except NameError:
            print("[*] Блок отчётов удалён — досье не записано.")
    return results


def main():
    p = argparse.ArgumentParser(description="ISpyWithMyEye v9.5 — только частные сети")
    p.add_argument("network", nargs="?", help="IP, CIDR или диапазон (если без scan_local)")
    p.add_argument("report", nargs="?", help="JSON-отчёт")
    p.add_argument("--dossier", help="текстовое досье")
    p.add_argument("--csv", help="CSV-отчёт")
    p.add_argument("--profile", choices=list(SCAN_PROFILES), default="full")
    p.add_argument("--threads", type=int, default=64)
    p.add_argument("--timeout", type=float, default=TIMEOUT)
    p.add_argument("-V", "--version", action="version", version="ISpyWithMyEye 9.5")
    args = p.parse_args()
    if not args.network:
        print("Укажите цель: python ISpyWithMyEye.py 192.168.1.0/24 report.json")
        sys.exit(2)
    if args.timeout <= 0:
        print("[!] Отказ: --timeout должен быть положительным")
        sys.exit(2)
    if args.threads <= 0:
        print("[!] Отказ: --threads должен быть положительным")
        sys.exit(2)
    opts = {"profile": args.profile, "threads": args.threads, "timeout": args.timeout}
    run_from_target(args.network, report=args.report, dossier=args.dossier,
                    csv_report=args.csv, scanner_opts=opts)


if __name__ == "__main__":
    main()
