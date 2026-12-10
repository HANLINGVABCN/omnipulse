#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OmniPulse Local 2FA Knock Helper (Windows / Linux / Android Termux)
Zero external dependencies — Python 3 standard library only.
"""

import argparse
import base64
import concurrent.futures
import ctypes
import ctypes.wintypes
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.parse
import urllib.request
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_VERSION = "1.1.0"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 19836
USER_AGENT = f"OmniPulse-KnockHelper/{APP_VERSION}"


# ==============================================================================
# 1. Encrypted Secret Storage (Win DPAPI / POSIX PBKDF2 + Encrypt-then-MAC)
# ==============================================================================

class SecretBox:
    def __init__(self, data_dir: str):
        self.data_dir = os.path.abspath(os.path.expanduser(data_dir))
        self.key_path = os.path.join(self.data_dir, ".master.key")
        os.makedirs(self.data_dir, mode=0o700, exist_ok=True)
        self._chmod_safe(self.data_dir, 0o700)

    @staticmethod
    def _chmod_safe(path: str, mode: int) -> None:
        if os.name != "nt":
            try:
                os.chmod(path, mode)
            except OSError:
                pass

    def _get_or_create_master_key(self) -> bytes:
        if os.path.exists(self.key_path):
            with open(self.key_path, "rb") as f:
                raw = f.read().strip()
            try:
                decoded = base64.b64decode(raw)
                if len(decoded) >= 32:
                    self._chmod_safe(self.key_path, 0o600)
                    return decoded[:32]
            except Exception:
                pass
        key = secrets.token_bytes(32)
        fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, base64.b64encode(key))
        finally:
            os.close(fd)
        self._chmod_safe(self.key_path, 0o600)
        return key

    @staticmethod
    def _win_dpapi_encrypt(plaintext: bytes) -> bytes:
        class DATA_BLOB(ctypes.Structure):
            _fields_ = [
                ("cbData", ctypes.wintypes.DWORD),
                ("pbData", ctypes.POINTER(ctypes.c_char)),
            ]

        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        buf = ctypes.create_string_buffer(plaintext)
        blob_in = DATA_BLOB(len(plaintext), buf)
        blob_out = DATA_BLOB()
        if not crypt32.CryptProtectData(
            ctypes.byref(blob_in), "OmniPulseKnockHelper", None, None, None, 0x1, ctypes.byref(blob_out)
        ):
            raise RuntimeError("Windows DPAPI CryptProtectData failed")
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            kernel32.LocalFree(blob_out.pbData)

    @staticmethod
    def _win_dpapi_decrypt(ciphertext: bytes) -> bytes:
        class DATA_BLOB(ctypes.Structure):
            _fields_ = [
                ("cbData", ctypes.wintypes.DWORD),
                ("pbData", ctypes.POINTER(ctypes.c_char)),
            ]

        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        buf = ctypes.create_string_buffer(ciphertext)
        blob_in = DATA_BLOB(len(ciphertext), buf)
        blob_out = DATA_BLOB()
        if not crypt32.CryptUnprotectData(
            ctypes.byref(blob_in), None, None, None, None, 0x1, ctypes.byref(blob_out)
        ):
            raise RuntimeError("Windows DPAPI CryptUnprotectData failed")
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            kernel32.LocalFree(blob_out.pbData)

    @staticmethod
    def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
        out = bytearray()
        counter = 0
        while len(out) < length:
            out.extend(hmac.new(enc_key, nonce + struct.pack(">I", counter), hashlib.sha256).digest())
            counter += 1
        return bytes(out[:length])

    def _local_encrypt(self, plaintext: bytes) -> str:
        master = self._get_or_create_master_key()
        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(16)
        derived = hashlib.pbkdf2_hmac("sha256", master, salt, 100_000, dklen=64)
        enc_key, mac_key = derived[:32], derived[32:]
        stream = self._keystream(enc_key, nonce, len(plaintext))
        ct = bytes(a ^ b for a, b in zip(plaintext, stream))
        tag = hmac.new(mac_key, b"enc1" + salt + nonce + ct, hashlib.sha256).digest()
        return "enc1:" + base64.b64encode(salt + nonce + tag + ct).decode("ascii")

    def _local_decrypt(self, token: str) -> bytes:
        raw = base64.b64decode(token[5:])
        if len(raw) < 64:
            raise ValueError("corrupted encrypted secret")
        salt, nonce, tag, ct = raw[:16], raw[16:32], raw[32:64], raw[64:]
        master = self._get_or_create_master_key()
        derived = hashlib.pbkdf2_hmac("sha256", master, salt, 100_000, dklen=64)
        enc_key, mac_key = derived[:32], derived[32:]
        expected = hmac.new(mac_key, b"enc1" + salt + nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            raise ValueError("secret integrity check failed")
        stream = self._keystream(enc_key, nonce, len(ct))
        return bytes(a ^ b for a, b in zip(ct, stream))

    def encrypt(self, text: str) -> str:
        if not text:
            return ""
        data = text.encode("utf-8")
        if sys.platform == "win32":
            try:
                return "dpapi:" + base64.b64encode(self._win_dpapi_encrypt(data)).decode("ascii")
            except Exception:
                pass
        return self._local_encrypt(data)

    def decrypt(self, stored: str) -> str:
        if not stored:
            return ""
        if stored.startswith("dpapi:"):
            if sys.platform != "win32":
                raise ValueError("DPAPI secret cannot be decrypted on non-Windows platform")
            return self._win_dpapi_decrypt(base64.b64decode(stored[6:])).decode("utf-8")
        if stored.startswith("enc1:"):
            return self._local_decrypt(stored).decode("utf-8")
        raise ValueError("unsupported encrypted secret format")


# ==============================================================================
# 2. Pure-Stdlib RFC 6238 TOTP & URL / IP Helpers
# ==============================================================================

def normalize_totp_secret(raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    if s.lower().startswith("otpauth://"):
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(s).query)
        vals = qs.get("secret") or qs.get("SECRET") or []
        if vals:
            s = vals[0]
    s = re.sub(r"[\s\-]+", "", s).upper()
    if not s:
        return ""
    pad = (-len(s)) % 8
    try:
        decoded = base64.b32decode(s + ("=" * pad), casefold=True)
    except Exception as exc:
        raise ValueError("2FA 密钥格式无效（支持 Base32 密钥或 otpauth:// 链接）") from exc
    if len(decoded) < 10:
        raise ValueError("2FA 密钥长度过短，请确认输入完整密钥")
    return s


def compute_totp(secret_b32: str, now_ts: float = None, step: int = 30, digits: int = 6):
    if now_ts is None:
        now_ts = time.time()
    clean = normalize_totp_secret(secret_b32)
    pad = (-len(clean)) % 8
    key = base64.b32decode(clean + ("=" * pad), casefold=True)
    counter = int(now_ts) // step
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10 ** digits)).zfill(digits), step - (int(now_ts) % step), counter


def normalize_knock_base_url(raw: str) -> str:
    """Normalizes input into https://panel.example.com/api/<slug>."""
    s = (raw or "").strip()
    if not s:
        return ""
    if not re.match(r"^https?://", s, re.IGNORECASE):
        s = "https://" + s
    p = urllib.parse.urlparse(s)
    if not p.netloc:
        raise ValueError("请输入有效的敲门链接，例如 https://panel.example.com/api/my-knock/")
    parts = [seg for seg in p.path.strip("/").split("/") if seg]
    if len(parts) >= 2 and parts[0] == "api":
        clean_path = f"/api/{parts[1]}"
    elif len(parts) == 1 and parts[0] != "api":
        clean_path = f"/api/{parts[0]}"
    else:
        raise ValueError("敲门链接应包含 /api/<暗号>，例如 https://panel.example.com/api/my-knock/")
    return f"{p.scheme.lower()}://{p.netloc}{clean_path}"


def mask_secret(secret_b32: str) -> str:
    if not secret_b32:
        return ""
    return "****" if len(secret_b32) <= 4 else ("****" + secret_b32[-4:])


def normalize_ip_or_cidr(raw: str):
    s = (raw or "").strip().strip("[]")
    if not s:
        return None
    try:
        if "/" in s:
            net = ipaddress.ip_network(s, strict=False)
            addr = net.network_address
            if addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_link_local:
                return None
            if (net.version == 4 and net.prefixlen == 32) or (net.version == 6 and net.prefixlen == 128):
                return str(addr), ("v6" if net.version == 6 else "v4")
            return str(net), ("v6" if net.version == 6 else "v4")
        addr = ipaddress.ip_address(s)
        if addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_link_local:
            return None
        return str(addr), ("v6" if addr.version == 6 else "v4")
    except ValueError:
        return None


def apply_granularity(ip_str: str, v4_gran: str, v6_gran: str) -> str:
    s = (ip_str or "").strip()
    if "/" in s:
        return s
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return s
    if addr.version == 4:
        return str(ipaddress.ip_network(f"{addr}/24", strict=False)) if v4_gran == "24" else str(addr)
    if v6_gran == "64":
        return str(ipaddress.ip_network(f"{addr}/64", strict=False))
    if v6_gran == "56":
        return str(ipaddress.ip_network(f"{addr}/56", strict=False))
    return str(addr)


def suggested_cidrs_for_ip(ip_str: str):
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return [ip_str]
    if addr.version == 4:
        return [str(addr), str(ipaddress.ip_network(f"{addr}/24", strict=False))]
    return [
        str(addr),
        str(ipaddress.ip_network(f"{addr}/64", strict=False)),
        str(ipaddress.ip_network(f"{addr}/56", strict=False)),
    ]


# ==============================================================================
# 3. Pure-Stdlib Network Layer (Direct AF_INET/AF_INET6 + HTTP/SOCKS5 Proxies)
# ==============================================================================

def _create_forced_family_socket(host: str, port: int, family: str, timeout: float) -> socket.socket:
    af = socket.AF_INET if family == "v4" else (socket.AF_INET6 if family == "v6" else socket.AF_UNSPEC)
    infos = socket.getaddrinfo(host, port, af, socket.SOCK_STREAM)
    if not infos:
        raise OSError(f"no {family} address for {host}")
    last_err = None
    for res_af, socktype, proto, _, sockaddr in infos:
        sock = None
        try:
            sock = socket.socket(res_af, socktype, proto)
            sock.settimeout(timeout)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_err = exc
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    raise last_err or OSError("connect failed")


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("unexpected EOF from proxy")
        buf.extend(chunk)
    return bytes(buf)


def _connect_via_socks5(pp, target_host: str, target_port: int, timeout: float) -> socket.socket:
    sock = socket.create_connection((pp.hostname, pp.port or 1080), timeout=timeout)
    sock.settimeout(timeout)
    try:
        has_auth = bool(pp.username or pp.password)
        sock.sendall(b"\x05\x02\x00\x02" if has_auth else b"\x05\x01\x00")
        ver, method = _recv_exact(sock, 2)
        if ver != 5 or method == 0xFF:
            raise ConnectionError("SOCKS5 handshake rejected")
        if method == 0x02:
            user = urllib.parse.unquote(pp.username or "").encode("utf-8")
            pwd = urllib.parse.unquote(pp.password or "").encode("utf-8")
            sock.sendall(bytes([1, len(user)]) + user + bytes([len(pwd)]) + pwd)
            aver, status = _recv_exact(sock, 2)
            if aver != 1 or status != 0:
                raise ConnectionError("SOCKS5 auth failed")
        hb = target_host.encode("idna")
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack(">H", target_port))
        hdr = _recv_exact(sock, 4)
        if hdr[0] != 5 or hdr[1] != 0:
            raise ConnectionError(f"SOCKS5 connect failed ({hdr[1]})")
        if hdr[3] == 1:
            _recv_exact(sock, 6)
        elif hdr[3] == 3:
            _recv_exact(sock, _recv_exact(sock, 1)[0] + 2)
        elif hdr[3] == 4:
            _recv_exact(sock, 18)
        return sock
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


def _connect_via_http_proxy(pp, target_host: str, target_port: int, timeout: float) -> socket.socket:
    sock = socket.create_connection((pp.hostname, pp.port or 8080), timeout=timeout)
    sock.settimeout(timeout)
    try:
        auth_hdr = ""
        if pp.username is not None:
            raw_cred = f"{urllib.parse.unquote(pp.username)}:{urllib.parse.unquote(pp.password or '')}"
            auth_hdr = f"Proxy-Authorization: Basic {base64.b64encode(raw_cred.encode()).decode('ascii')}\r\n"
        hfmt = f"[{target_host}]" if ":" in target_host else target_host
        sock.sendall(f"CONNECT {hfmt}:{target_port} HTTP/1.1\r\nHost: {hfmt}:{target_port}\r\n{auth_hdr}\r\n".encode("ascii"))
        resp = bytearray()
        while b"\r\n\r\n" not in resp:
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError("HTTP proxy closed during CONNECT")
            resp.extend(chunk)
            if len(resp) > 16384:
                raise ConnectionError("HTTP proxy header too large")
        status_line = resp.split(b"\r\n", 1)[0].decode("latin1", errors="ignore")
        if " 200 " not in status_line:
            raise ConnectionError(f"HTTP proxy CONNECT failed: {status_line}")
        return sock
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


def _resolve_system_proxy(scheme: str) -> str:
    proxies = urllib.request.getproxies()
    for k in (scheme, "https", "http", "all", "socks"):
        val = proxies.get(k) or proxies.get(k.upper())
        if val:
            return val.strip()
    return ""


def raw_http_request(
    url: str,
    method: str = "GET",
    headers: dict = None,
    body: bytes = None,
    proxy_url: str = "",
    family: str = "any",
    timeout: float = 6.0,
):
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname
    port = parsed.port or (443 if scheme == "https" else 80)
    path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")

    effective_proxy = (proxy_url or "").strip()
    if effective_proxy == "system":
        effective_proxy = _resolve_system_proxy(scheme)

    req_headers = {"User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close"}
    if headers:
        req_headers.update(headers)
    if body is not None and "Content-Length" not in req_headers:
        req_headers["Content-Length"] = str(len(body))

    ssl_ctx = ssl.create_default_context() if scheme == "https" else None
    sock = None
    conn = None
    try:
        if effective_proxy:
            pp = urllib.parse.urlparse(effective_proxy if "://" in effective_proxy else "http://" + effective_proxy)
            ps = pp.scheme.lower()
            if ps in ("socks5", "socks5h", "socks"):
                sock = _connect_via_socks5(pp, host, port, timeout)
            elif ps in ("http", "https"):
                if scheme == "https":
                    sock = _connect_via_http_proxy(pp, host, port, timeout)
                else:
                    conn = http.client.HTTPConnection(pp.hostname, pp.port or 8080, timeout=timeout)
                    if pp.username is not None:
                        cred = f"{urllib.parse.unquote(pp.username)}:{urllib.parse.unquote(pp.password or '')}"
                        req_headers["Proxy-Authorization"] = "Basic " + base64.b64encode(cred.encode()).decode("ascii")
                    conn.request(method, url, body=body, headers=req_headers)
                    resp = conn.getresponse()
                    return resp.status, resp.read(256 * 1024).decode("utf-8", errors="ignore")
            else:
                raise ValueError(f"不支持的代理协议：{ps}")
        else:
            sock = _create_forced_family_socket(host, port, family, timeout)

        if scheme == "https":
            sock = ssl_ctx.wrap_socket(sock, server_hostname=host)
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl_ctx)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.sock = sock
        sock = None
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        return resp.status, resp.read(256 * 1024).decode("utf-8", errors="ignore")
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


# ==============================================================================
# 4. Zero-Config Multi-Route IP Scanner
# ==============================================================================

def _parse_plain(text: str):
    tok = (text or "").strip().split()
    return (tok[0] if tok else ""), ""


def _parse_yhl(text: str):
    d = json.loads(text)
    return str(d.get("ip") or ""), str(d.get("location") or "")


def _parse_iqiyi(text: str):
    d = (json.loads(text) or {}).get("data") or {}
    geo = " ".join(x for x in (d.get("country"), d.get("province"), d.get("city"), d.get("isp")) if x)
    return str(d.get("ip") or ""), geo


def _parse_ipify(text: str):
    return str((json.loads(text) or {}).get("ip") or ""), ""


def _parse_cf_trace(text: str):
    ip_m = re.search(r"^ip=(.+)$", text, re.MULTILINE)
    loc_m = re.search(r"^loc=(.+)$", text, re.MULTILINE)
    return (ip_m.group(1).strip() if ip_m else ""), (f"CF · {loc_m.group(1).strip()}" if loc_m else "")


def _parse_ipsb_geo(text: str):
    d = json.loads(text)
    geo = " · ".join(
        str(x)
        for x in (d.get("country_code") or d.get("country"), d.get("city") or d.get("region"), d.get("organization") or d.get("isp"))
        if x
    )
    return str(d.get("ip") or ""), geo


# Default zero-config probes (works seamlessly on VPN / TUN / direct networks)
BUILTIN_PROBES = [
    # Domestic direct routes (v4 & v6)
    ("国内直连", "https://v4.yinghualuo.cn/bejson", "v4", _parse_yhl),
    ("国内直连", "https://ipv4.ddnspod.com/", "v4", _parse_plain),
    ("国内直连", "https://v4.ip.zxinc.org/getip", "v4", _parse_plain),
    ("国内直连", "https://mesh.if.iqiyi.com/aid/ip/info?version=1.1.1", "v4", _parse_iqiyi),
    ("国内直连", "https://v6.yinghualuo.cn/bejson", "v6", _parse_yhl),
    ("国内直连", "https://v6.ip.zxinc.org/getip", "v6", _parse_plain),
    ("国内直连", "https://ipv6.ip.mir6.com/", "v6", _parse_plain),
    # Overseas / proxy / residential routes (v4 & v6 + GeoIP)
    ("海外/代理", "https://api4.ipify.org?format=json", "v4", _parse_ipify),
    ("海外/代理", "https://api-ipv4.ip.sb/ip", "v4", _parse_plain),
    ("海外/代理", "https://1.1.1.1/cdn-cgi/trace", "v4", _parse_cf_trace),
    ("海外/代理", "https://api6.ipify.org?format=json", "v6", _parse_ipify),
    ("海外/代理", "https://api-ipv6.ip.sb/ip", "v6", _parse_plain),
    ("海外/代理", "https://api.ip.sb/geoip", "any", _parse_ipsb_geo),
]

EXTRA_PROXY_PROBES = [
    ("https://api4.ipify.org?format=json", _parse_ipify),
    ("https://api6.ipify.org?format=json", _parse_ipify),
    ("https://api.ip.sb/geoip", _parse_ipsb_geo),
]


def default_config() -> dict:
    return {
        "knock_base_url": "",
        "totp_secret_enc": "",
        "mode": "knock",
        "ttl_hours": -1,
        "unban": True,
        "remark": "",
        "v4_granularity": "host",
        "v6_granularity": "64",
        "knock_transport": "auto",  # "auto" | "direct" | "system"
        "extra_proxies": [],        # optional local proxy URLs for advanced users
        "schedule_enabled": False,
        "interval_hours": 6.0,
        "only_on_change": False,
        "auto_include_v4": True,
        "auto_include_v6": True,
        "extra_cidrs": [],
        "last_submitted_cidrs": [],
        "last_run_at": "",
        "last_run_ok": None,
        "last_run_summary": "",
    }


# ==============================================================================
# 5. Core Application Engine
# ==============================================================================

class KnockHelperApp:
    def __init__(self, data_dir: str, bind_host: str, bind_port: int):
        self.data_dir = os.path.abspath(os.path.expanduser(data_dir))
        self.bind_host = bind_host
        self.bind_port = bind_port
        self.secret_box = SecretBox(self.data_dir)
        self.config_path = os.path.join(self.data_dir, "config.json")
        self.logs_path = os.path.join(self.data_dir, "logs.json")
        self.csrf_token = secrets.token_hex(32)

        self.lock = threading.RLock()
        self.config = self._load_config()
        self.logs = self._load_logs()
        self.last_scan = {"scanned_at": "", "items": []}
        self.next_run_ts = 0.0
        self._last_totp_counter = -1
        self._stop_event = threading.Event()
        self._reset_schedule_timer_locked()

    def _load_config(self) -> dict:
        cfg = default_config()
        if os.path.exists(self.config_path):
            try:
                with open(self.config_path, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    cfg.update(loaded)
            except Exception:
                pass
        return cfg

    def _save_config_locked(self) -> None:
        tmp = self.config_path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps(self.config, ensure_ascii=False, indent=2).encode("utf-8"))
        finally:
            os.close(fd)
        SecretBox._chmod_safe(tmp, 0o600)
        os.replace(tmp, self.config_path)
        SecretBox._chmod_safe(self.config_path, 0o600)

    def _load_logs(self) -> list:
        if os.path.exists(self.logs_path):
            try:
                with open(self.logs_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, list):
                    return data[:30]
            except Exception:
                pass
        return []

    def _append_log_locked(self, trigger: str, ok: bool, cidrs: list, detail: str, duration_ms: int) -> None:
        entry = {
            "ts": datetime.now(timezone.utc).astimezone().strftime("%m-%d %H:%M:%S"),
            "trigger": trigger,
            "ok": bool(ok),
            "cidrs": list(cidrs or []),
            "detail": (detail or "")[:300],
            "duration_ms": int(duration_ms),
        }
        self.logs.insert(0, entry)
        self.logs = self.logs[:30]
        try:
            tmp = self.logs_path + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, json.dumps(self.logs, ensure_ascii=False, indent=2).encode("utf-8"))
            finally:
                os.close(fd)
            os.replace(tmp, self.logs_path)
            SecretBox._chmod_safe(self.logs_path, 0o600)
        except Exception:
            pass

    def _get_decrypted_secret_locked(self) -> str:
        enc = self.config.get("totp_secret_enc") or ""
        if not enc:
            return ""
        try:
            return self.secret_box.decrypt(enc)
        except Exception:
            return ""

    def _reset_schedule_timer_locked(self) -> None:
        if self.config.get("schedule_enabled"):
            hours = max(0.05, min(720.0, float(self.config.get("interval_hours") or 6.0)))
            self.next_run_ts = time.time() + hours * 3600.0
        else:
            self.next_run_ts = 0.0

    def get_public_state(self) -> dict:
        with self.lock:
            secret = self._get_decrypted_secret_locked()
            totp_code, totp_remaining = "", 0
            if secret:
                try:
                    totp_code, totp_remaining, _ = compute_totp(secret)
                except Exception:
                    pass

            base = self.config.get("knock_base_url") or ""
            template_url = f"{base}/<6位2FA>" if base else ""
            live_url = f"{base}/{totp_code}" if (base and totp_code) else ""

            safe_cfg = {k: v for k, v in self.config.items() if k != "totp_secret_enc"}
            safe_cfg["has_secret"] = bool(secret)
            safe_cfg["secret_masked"] = mask_secret(secret) if secret else ""

            return {
                "version": APP_VERSION,
                "config": safe_cfg,
                "totp_preview": totp_code,
                "totp_remaining": totp_remaining,
                "template_url": template_url,
                "live_url": live_url,
                "next_run_in_sec": max(0, int(self.next_run_ts - time.time())) if self.next_run_ts > 0 else 0,
                "last_scan": self.last_scan,
                "logs": self.logs,
            }

    def update_config(self, payload: dict) -> dict:
        with self.lock:
            if "knock_base_url" in payload:
                raw_url = str(payload.get("knock_base_url") or "").strip()
                self.config["knock_base_url"] = normalize_knock_base_url(raw_url) if raw_url else ""

            if payload.get("clear_secret"):
                self.config["totp_secret_enc"] = ""
            elif payload.get("totp_secret") is not None:
                raw_sec = str(payload.get("totp_secret") or "").strip()
                if raw_sec:
                    self.config["totp_secret_enc"] = self.secret_box.encrypt(normalize_totp_secret(raw_sec))

            if "mode" in payload:
                self.config["mode"] = "static" if str(payload.get("mode")).strip().lower() == "static" else "knock"

            if "ttl_hours" in payload:
                try:
                    t = int(payload.get("ttl_hours"))
                except Exception:
                    t = -1
                self.config["ttl_hours"] = max(-1, min(8760, t))

            if "unban" in payload:
                self.config["unban"] = bool(payload.get("unban"))

            if "remark" in payload:
                self.config["remark"] = str(payload.get("remark") or "").strip()[:120]

            if "v4_granularity" in payload:
                self.config["v4_granularity"] = "24" if str(payload.get("v4_granularity")) == "24" else "host"

            if "v6_granularity" in payload:
                g6 = str(payload.get("v6_granularity") or "64")
                self.config["v6_granularity"] = g6 if g6 in ("host", "64", "56") else "64"

            if "knock_transport" in payload:
                tr = str(payload.get("knock_transport") or "auto").strip()
                self.config["knock_transport"] = tr if tr in ("auto", "direct", "system") else "auto"

            if "extra_proxies" in payload:
                raw_p = payload.get("extra_proxies")
                lines = raw_p.splitlines() if isinstance(raw_p, str) else (list(raw_p) if isinstance(raw_p, list) else [])
                cleaned_p = []
                for ln in lines:
                    u = str(ln).strip()
                    if not u:
                        continue
                    if "://" not in u:
                        u = "http://" + u
                    if u not in cleaned_p:
                        cleaned_p.append(u)
                self.config["extra_proxies"] = cleaned_p[:6]

            schedule_changed = False
            if "schedule_enabled" in payload:
                new_en = bool(payload.get("schedule_enabled"))
                if new_en != self.config.get("schedule_enabled"):
                    schedule_changed = True
                self.config["schedule_enabled"] = new_en

            if "interval_hours" in payload:
                try:
                    hrs = max(0.05, min(720.0, float(payload.get("interval_hours"))))
                except Exception:
                    hrs = 6.0
                if hrs != self.config.get("interval_hours"):
                    schedule_changed = True
                self.config["interval_hours"] = round(hrs, 2)

            if "only_on_change" in payload:
                self.config["only_on_change"] = bool(payload.get("only_on_change"))

            if "auto_include_v4" in payload:
                self.config["auto_include_v4"] = bool(payload.get("auto_include_v4"))

            if "auto_include_v6" in payload:
                self.config["auto_include_v6"] = bool(payload.get("auto_include_v6"))

            if "extra_cidrs" in payload:
                raw_ex = payload.get("extra_cidrs")
                tokens = re.split(r"[\s,;]+", raw_ex.strip()) if isinstance(raw_ex, str) else [str(x).strip() for x in (raw_ex or [])]
                norm_ex = []
                for tok in tokens:
                    r = normalize_ip_or_cidr(tok)
                    if r and r[0] not in norm_ex:
                        norm_ex.append(r[0])
                self.config["extra_cidrs"] = norm_ex[:20]

            if schedule_changed or (self.config.get("schedule_enabled") and self.next_run_ts <= 0):
                self._reset_schedule_timer_locked()

            self._save_config_locked()
        return self.get_public_state()

    def scan_all_ips(self) -> dict:
        with self.lock:
            extra_proxies = list(self.config.get("extra_proxies") or [])

        jobs = []
        # 1. Zero-config default network scan (works seamlessly with VPN / TUN / direct)
        for label, url, fam, parser in BUILTIN_PROBES:
            jobs.append((label, "", url, fam, parser))

        # 2. If OS has system proxy env vars, silently probe through it too
        if _resolve_system_proxy("https"):
            for url, parser in EXTRA_PROXY_PROBES:
                jobs.append(("系统代理", "system", url, "any", parser))

        # 3. Optional extra local proxy ports from Advanced Settings
        for idx, purl in enumerate(extra_proxies):
            tag = f"自定义代理#{idx + 1}"
            for url, parser in EXTRA_PROXY_PROBES:
                jobs.append((tag, purl, url, "any", parser))

        def run_one(job):
            label, purl, url, fam, parser = job
            try:
                status, text = raw_http_request(url, proxy_url=purl, family=fam, timeout=5.0)
                if status != 200:
                    return None
                raw_ip, geo = parser(text)
                norm = normalize_ip_or_cidr(raw_ip)
                if not norm:
                    return None
                return {"ip": norm[0], "family": norm[1], "tag": label, "geo": geo}
            except Exception:
                return None

        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(jobs))) as ex:
            for r in ex.map(run_one, jobs):
                if r:
                    results.append(r)

        merged = {}
        for r in results:
            ip = r["ip"]
            entry = merged.get(ip)
            if not entry:
                entry = {
                    "ip": ip,
                    "family": r["family"],
                    "tags": [],
                    "geo": "",
                    "suggested_cidrs": suggested_cidrs_for_ip(ip),
                }
                merged[ip] = entry
            if r["tag"] not in entry["tags"]:
                entry["tags"].append(r["tag"])
            if r["geo"] and len(r["geo"]) > len(entry["geo"]):
                entry["geo"] = r["geo"]

        items = sorted(
            merged.values(),
            key=lambda x: (0 if "国内直连" in x["tags"] else 1, 0 if x["family"] == "v6" else 1, x["ip"]),
        )
        scan = {
            "scanned_at": datetime.now(timezone.utc).astimezone().strftime("%H:%M:%S"),
            "items": items,
        }
        with self.lock:
            self.last_scan = scan
        return scan

    def _resolve_knock_transports_locked(self) -> list:
        tr = self.config.get("knock_transport") or "auto"
        if tr == "direct":
            return [""]
        if tr == "system":
            return ["system"]
        sys_p = _resolve_system_proxy("https")
        return ["", "system"] if sys_p else [""]

    def submit_knock(self, items: list, trigger: str = "手动", overrides: dict = None) -> dict:
        t0 = time.time()
        overrides = overrides or {}
        with self.lock:
            base = self.config.get("knock_base_url") or ""
            secret = self._get_decrypted_secret_locked()
            mode = str(overrides.get("mode") or self.config.get("mode") or "knock")
            ttl_h = int(overrides.get("ttl_hours") if overrides.get("ttl_hours") is not None else self.config.get("ttl_hours", -1))
            unban = bool(overrides.get("unban") if overrides.get("unban") is not None else self.config.get("unban", True))
            remark = str(overrides.get("remark") if overrides.get("remark") is not None else self.config.get("remark") or "").strip()
            transports = self._resolve_knock_transports_locked()

        if not base:
            raise ValueError("请先在「设置」里填写敲门链接")
        if not secret:
            raise ValueError("请先在「设置」里填写 2FA 密钥")

        clean_items, cidrs, seen = [], [], set()
        for it in items:
            raw_c = it if isinstance(it, str) else str((it or {}).get("cidr") or "")
            rem = remark if isinstance(it, str) else str((it or {}).get("remark") or remark or "")
            norm = normalize_ip_or_cidr(raw_c)
            if not norm or norm[0] in seen:
                continue
            seen.add(norm[0])
            cidrs.append(norm[0])
            clean_items.append({"cidr": norm[0], "remark": rem.strip() or "本地敲门助手"})

        if not clean_items:
            raise ValueError("请先勾选至少一个 IP")

        code, remaining, counter = compute_totp(secret)
        with self.lock:
            reused = (counter == self._last_totp_counter)
        if reused:
            if trigger == "定时":
                time.sleep(min(remaining + 1, 31))
                code, _, counter = compute_totp(secret)
            else:
                raise ValueError(f"当前 30 秒内的 2FA 码刚用过，请等 {min(remaining + 1, 31)} 秒再点")

        body_obj = {
            "items": clean_items,
            "mode": "static" if mode == "static" else "knock",
            "unban": unban,
        }
        if body_obj["mode"] == "knock" and ttl_h >= 0:
            body_obj["ttl_hours"] = ttl_h
        if remark:
            body_obj["remark"] = remark

        payload_bytes = json.dumps(body_obj, ensure_ascii=False).encode("utf-8")
        url = f"{base}/{code}"
        headers = {"Content-Type": "application/json", "Accept": "application/json"}

        last_err, resp_data = "", None
        for purl in transports:
            try:
                status, text = raw_http_request(url, method="POST", headers=headers, body=payload_bytes, proxy_url=purl, timeout=12.0)
                if status == 200:
                    try:
                        resp_data = json.loads(text)
                    except Exception:
                        resp_data = {"ok": True}
                    break
                last_err = f"HTTP {status}（请核对面板敲门开关、链接暗号、2FA 密钥和本机时间）"
            except Exception as exc:
                last_err = f"连接失败: {exc}"

        dur_ms = int((time.time() - t0) * 1000)
        now_str = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")
        if resp_data and resp_data.get("ok"):
            added = resp_data.get("added_count", 0) + resp_data.get("preserved_count", 0)
            unbanned = resp_data.get("unbanned_cidrs") or []
            detail = f"已加白 {added} 项" + (f"，同时解封 {len(unbanned)} 项" if unbanned else "")
            with self.lock:
                self._last_totp_counter = counter
                self.config["last_submitted_cidrs"] = sorted(cidrs)
                self.config["last_run_at"] = now_str
                self.config["last_run_ok"] = True
                self.config["last_run_summary"] = detail
                self._save_config_locked()
                self._append_log_locked(trigger, True, cidrs, detail, dur_ms)
            return {"ok": True, "detail": detail, "cidrs": cidrs}

        err_msg = last_err or "请求未通过验证"
        with self.lock:
            self.config["last_run_at"] = now_str
            self.config["last_run_ok"] = False
            self.config["last_run_summary"] = err_msg
            self._save_config_locked()
            self._append_log_locked(trigger, False, cidrs, err_msg, dur_ms)
        return {"ok": False, "error": err_msg, "cidrs": cidrs}

    def run_scheduled_rule_once(self, trigger: str = "定时") -> dict:
        t0 = time.time()
        scan = self.scan_all_ips()
        with self.lock:
            inc_v4 = bool(self.config.get("auto_include_v4", True))
            inc_v6 = bool(self.config.get("auto_include_v6", True))
            g4 = self.config.get("v4_granularity", "host")
            g6 = self.config.get("v6_granularity", "64")
            extra = list(self.config.get("extra_cidrs") or [])
            only_on_change = bool(self.config.get("only_on_change", False))
            last_cidrs = list(self.config.get("last_submitted_cidrs") or [])
            default_remark = self.config.get("remark") or ""

        items, seen = [], set()
        for it in scan.get("items", []):
            if (it["family"] == "v4" and not inc_v4) or (it["family"] == "v6" and not inc_v6):
                continue
            target = apply_granularity(it["ip"], g4, g6)
            if target in seen:
                continue
            seen.add(target)
            tags = "+".join(it.get("tags") or [])
            geo = f" · {it['geo']}" if it.get("geo") else ""
            items.append({"cidr": target, "remark": (default_remark or f"定时: {tags}{geo}")[:120]})

        for ex in extra:
            if ex not in seen:
                seen.add(ex)
                items.append({"cidr": ex, "remark": default_remark or "固定附加"})

        if not items:
            msg = "未扫到有效 IP"
            with self.lock:
                self._append_log_locked(trigger, False, [], msg, int((time.time() - t0) * 1000))
            return {"ok": False, "error": msg}

        target_list = sorted(x["cidr"] for x in items)
        if only_on_change and trigger == "定时" and target_list == sorted(last_cidrs):
            msg = "IP 与上次一致，已跳过"
            with self.lock:
                self._append_log_locked(trigger, True, target_list, msg, int((time.time() - t0) * 1000))
            return {"ok": True, "skipped": True, "detail": msg, "cidrs": target_list}

        return self.submit_knock(items, trigger=trigger)

    def clear_logs(self) -> None:
        with self.lock:
            self.logs = []
            try:
                if os.path.exists(self.logs_path):
                    os.remove(self.logs_path)
            except OSError:
                pass

    def start_scheduler(self) -> None:
        def loop():
            while not self._stop_event.wait(1.0):
                due = False
                with self.lock:
                    if self.config.get("schedule_enabled") and self.next_run_ts > 0 and time.time() >= self.next_run_ts:
                        due = True
                        self._reset_schedule_timer_locked()
                if due:
                    try:
                        self.run_scheduled_rule_once(trigger="定时")
                    except Exception as exc:
                        with self.lock:
                            self._append_log_locked("定时", False, [], f"执行异常: {exc}", 0)

        threading.Thread(target=loop, name="knock-scheduler", daemon=True).start()

    def stop(self) -> None:
        self._stop_event.set()


# ==============================================================================
# 6. Localhost-Only Secure Web Server & Clean 3-Tab UI
# ==============================================================================

def build_http_handler(app: KnockHelperApp):
    allowed_hosts = {f"127.0.0.1:{app.bind_port}", f"localhost:{app.bind_port}", "127.0.0.1", "localhost"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _check_guard(self, require_token: bool) -> bool:
            if (self.headers.get("Host") or "").strip().lower() not in allowed_hosts:
                self.send_error(403, "Forbidden Host")
                return False
            origin = (self.headers.get("Origin") or "").strip().lower()
            if origin and urllib.parse.urlparse(origin).netloc not in allowed_hosts:
                self.send_error(403, "Forbidden Origin")
                return False
            if require_token and not hmac.compare_digest((self.headers.get("X-Local-Token") or "").strip(), app.csrf_token):
                self.send_error(403, "Invalid Local CSRF Token")
                return False
            return True

        def _send_json(self, code: int, obj: dict) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0:
                return {}
            if length > 256 * 1024:
                raise ValueError("body too large")
            return json.loads(self.rfile.read(length).decode("utf-8"))

        def do_GET(self):
            path = urllib.parse.urlparse(self.path).path
            if path in ("/", "/index.html"):
                if not self._check_guard(False):
                    return
                boot = json.dumps({"csrf": app.csrf_token}, ensure_ascii=False).replace("</", r"<\/")
                html = LOCAL_UI_HTML.replace("__HELPER_BOOT_JSON__", boot).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self';",
                )
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)
                return

            if path == "/api/state":
                if not self._check_guard(True):
                    return
                self._send_json(200, app.get_public_state())
                return

            self.send_error(404)

        def do_POST(self):
            path = urllib.parse.urlparse(self.path).path
            if not self._check_guard(True):
                return
            try:
                body = self._read_json()
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": f"参数格式错误: {exc}"})
                return

            try:
                if path == "/api/config":
                    self._send_json(200, {"ok": True, "state": app.update_config(body)})
                elif path == "/api/scan":
                    res = app.scan_all_ips()
                    self._send_json(200, {"ok": True, "scan": res, "state": app.get_public_state()})
                elif path == "/api/apply":
                    res = app.submit_knock(body.get("items") or [], trigger="手动")
                    res["state"] = app.get_public_state()
                    self._send_json(200, res)
                elif path == "/api/run-now":
                    res = app.run_scheduled_rule_once(trigger="立即执行")
                    res["state"] = app.get_public_state()
                    self._send_json(200, res)
                elif path == "/api/logs/clear":
                    app.clear_logs()
                    self._send_json(200, {"ok": True, "state": app.get_public_state()})
                else:
                    self.send_error(404)
            except ValueError as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            except Exception as exc:
                self._send_json(500, {"ok": False, "error": str(exc)})

    return Handler


LOCAL_UI_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
<meta name="referrer" content="no-referrer">
<title>OmniPulse 敲门助手</title>
<style>
:root {
  --bg: #0b0f17;
  --card: #121826;
  --card-2: #182132;
  --border: rgba(148,163,184,0.16);
  --border-s: rgba(148,163,184,0.28);
  --text: #eef2f7;
  --muted: #94a3b8;
  --accent: #e2a85c;
  --accent-bg: rgba(226,168,92,0.15);
  --ok: #10b981;
  --ok-bg: rgba(16,185,129,0.14);
  --danger: #f43f5e;
  --danger-bg: rgba(244,63,94,0.14);
  --info: #38bdf8;
  --info-bg: rgba(56,189,248,0.14);
  --r: 12px;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", sans-serif; line-height: 1.5; overflow-x: hidden; }
.wrap { max-width: 680px; margin: 0 auto; padding: 14px 14px 86px; }
.head { display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 12px; }
.head-l { display: flex; align-items: center; gap: 10px; min-width: 0; }
.logo { width: 34px; height: 34px; border-radius: 9px; background: linear-gradient(135deg, #e2a85c, #b77729); color: #111; font-weight: 800; font-size: 14px; display: flex; align-items: center; justify-content: center; flex-shrink: 0; }
.head h1 { margin: 0; font-size: 16px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.status-pill { font-size: 12px; padding: 4px 10px; border-radius: 999px; background: rgba(148,163,184,0.14); color: var(--muted); white-space: nowrap; flex-shrink: 0; }
.status-pill.on { background: var(--ok-bg); color: #6ee7b7; }
.tabs { display: grid; grid-template-columns: repeat(3, 1fr); gap: 6px; padding: 4px; background: var(--card); border: 1px solid var(--border); border-radius: 11px; margin-bottom: 14px; }
.tab { border: none; background: transparent; color: var(--muted); padding: 9px 6px; border-radius: 8px; font-size: 13.5px; font-weight: 600; cursor: pointer; }
.tab.active { background: var(--accent); color: #111; }
.pane { display: none; }
.pane.active { display: block; }
.card { background: var(--card); border: 1px solid var(--border); border-radius: var(--r); padding: 14px; margin-bottom: 12px; }
.row { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.url-box { font-family: var(--mono); font-size: 12.5px; color: var(--info); word-break: break-all; background: var(--bg); border: 1px solid var(--border); border-radius: 8px; padding: 9px 10px; margin: 8px 0 10px; }
.btn { appearance: none; border: 1px solid var(--border-s); background: var(--card-2); color: var(--text); border-radius: 8px; padding: 8px 13px; font-size: 13px; font-weight: 600; cursor: pointer; display: inline-flex; align-items: center; justify-content: center; gap: 6px; text-decoration: none; }
.btn:disabled { opacity: 0.45; cursor: not-allowed; }
.btn.primary { background: var(--accent); border-color: var(--accent); color: #111; }
.btn.ok { background: var(--ok-bg); border-color: rgba(16,185,129,0.4); color: #6ee7b7; }
.btn.danger { background: var(--danger-bg); border-color: rgba(244,63,94,0.4); color: #fda4af; }
.btn.sm { padding: 5px 10px; font-size: 12px; }
.btn.block { width: 100%; padding: 11px; font-size: 14px; }
.field { margin-bottom: 12px; }
.field:last-child { margin-bottom: 0; }
.field label { display: block; font-size: 12.5px; color: var(--muted); margin-bottom: 5px; }
.input, select, textarea { width: 100%; background: var(--bg); border: 1px solid var(--border-s); color: var(--text); border-radius: 8px; padding: 9px 10px; font-size: 13.5px; outline: none; }
.input:focus, select:focus, textarea:focus { border-color: var(--accent); }
.mono { font-family: var(--mono); }
.muted { color: var(--muted); font-size: 12px; }
.tag { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: 600; background: rgba(148,163,184,0.14); color: var(--muted); }
.tag.ok { background: var(--ok-bg); color: #6ee7b7; }
.tag.info { background: var(--info-bg); color: #7dd3fc; }
.tag.danger { background: var(--danger-bg); color: #fda4af; }
.ip-item { background: var(--card-2); border: 1px solid var(--border); border-radius: 10px; padding: 11px 12px; margin-bottom: 9px; }
.ip-item.sel { border-color: rgba(226,168,92,0.65); background: rgba(226,168,92,0.06); }
.ip-top { display: flex; align-items: flex-start; gap: 10px; }
.ip-cb { width: 18px; height: 18px; margin-top: 2px; accent-color: var(--accent); cursor: pointer; flex-shrink: 0; }
.ip-val { font-family: var(--mono); font-size: 14.5px; font-weight: 700; word-break: break-all; }
.ip-tags { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 5px; }
.pills { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; align-items: center; }
.pill { border: 1px solid var(--border-s); background: var(--bg); color: var(--muted); border-radius: 6px; padding: 3px 8px; font-size: 11.5px; font-family: var(--mono); cursor: pointer; }
.pill.active { border-color: var(--accent); background: var(--accent-bg); color: #f6cf92; font-weight: 700; }
.check { display: inline-flex; align-items: center; gap: 8px; font-size: 13.5px; cursor: pointer; user-select: none; }
.check input { width: 17px; height: 17px; accent-color: var(--accent); cursor: pointer; }
.totp-bar { display: flex; align-items: center; justify-content: space-between; background: var(--bg); border: 1px solid var(--border); border-radius: 9px; padding: 9px 12px; margin-top: 8px; }
.totp-num { font-family: var(--mono); font-size: 20px; font-weight: 800; letter-spacing: 0.16em; color: var(--accent); }
.tip-card { background: rgba(226,168,92,0.1); border: 1px solid rgba(226,168,92,0.35); border-radius: var(--r); padding: 11px 13px; margin-bottom: 12px; display: flex; align-items: center; justify-content: space-between; gap: 10px; font-size: 13px; }
details { border-top: 1px solid var(--border); margin-top: 14px; padding-top: 12px; }
details summary { cursor: pointer; font-size: 13px; color: var(--muted); font-weight: 600; user-select: none; }
.log-row { padding: 9px 0; border-bottom: 1px solid var(--border); font-size: 12.5px; }
.log-row:last-child { border-bottom: none; }
.float-bar { position: fixed; left: 0; right: 0; bottom: 0; background: rgba(11,15,23,0.95); backdrop-filter: blur(8px); border-top: 1px solid var(--border-s); padding: 10px 14px; display: none; z-index: 50; }
.float-bar.show { display: block; }
.float-in { max-width: 680px; margin: 0 auto; display: flex; align-items: center; justify-content: space-between; gap: 10px; }
.toast-box { position: fixed; top: 12px; left: 50%; transform: translateX(-50%); z-index: 99; display: flex; flex-direction: column; gap: 6px; width: min(92vw, 420px); pointer-events: none; }
.toast { padding: 9px 13px; border-radius: 9px; font-size: 13px; text-align: center; background: #162033; border: 1px solid var(--border-s); color: var(--text); box-shadow: 0 8px 22px rgba(0,0,0,0.45); }
.toast.ok { background: #0f2922; border-color: rgba(16,185,129,0.5); color: #a7f3d0; }
.toast.err { background: #2c121a; border-color: rgba(244,63,94,0.5); color: #fecdd3; }
</style>
</head>
<body>
<div id="toastBox" class="toast-box"></div>
<div class="wrap">
  <div class="head">
    <div class="head-l">
      <div class="logo">OP</div>
      <h1>OmniPulse 敲门助手</h1>
    </div>
    <span id="statusPill" class="status-pill">未开启定时</span>
  </div>

  <div class="tabs">
    <button type="button" class="tab active" data-tab="scan">📡 扫描加白</button>
    <button type="button" class="tab" data-tab="sched">⏰ 定时</button>
    <button type="button" class="tab" data-tab="cfg">⚙️ 设置</button>
  </div>

  <!-- Tab 1: 扫描加白 -->
  <section id="pane-scan" class="pane active">
    <div id="setupTip" class="tip-card" style="display:none">
      <span>还没填敲门链接或 2FA 密钥</span>
      <button type="button" id="btnGoCfg" class="btn sm primary">去设置</button>
    </div>

    <div class="card">
      <div class="row">
        <strong style="font-size:13.5px">完整敲门链接</strong>
        <span id="liveCodeTag" class="tag" style="display:none"></span>
      </div>
      <div id="fullUrlBox" class="url-box">请先到「设置」填写敲门链接</div>
      <div class="row">
        <button type="button" id="btnCopyUrl" class="btn sm">📋 复制链接</button>
        <a id="btnOpenPage" class="btn sm ok" href="#" target="_blank" rel="noopener noreferrer" style="display:none">🌐 打开网页版</a>
      </div>
    </div>

    <div class="card">
      <button type="button" id="btnScan" class="btn primary block">🔍 立即扫描全部出口 IP</button>
      <div class="row" style="margin:12px 0 10px">
        <span id="scanMeta" class="muted">点上方按钮，自动扫出真实 IPv4/IPv6 与代理 IP</span>
        <div style="display:flex;gap:6px">
          <button type="button" id="btnSelAll" class="btn sm">全选</button>
          <button type="button" id="btnSelNone" class="btn sm">清空</button>
        </div>
      </div>
      <div id="ipList"></div>
    </div>
  </section>

  <!-- Tab 2: 定时 -->
  <section id="pane-sched" class="pane">
    <div class="card">
      <div class="row" style="margin-bottom:14px">
        <label class="check"><input type="checkbox" id="schedOn"><strong>开启定时自动运行</strong></label>
        <span id="nextRunText" class="muted"></span>
      </div>
      <div class="field">
        <label for="schedHrs">每隔多少小时执行一次</label>
        <input id="schedHrs" type="number" step="0.5" min="0.1" max="720" class="input mono" value="6">
        <div class="pills" style="margin-top:8px">
          <button type="button" class="pill" data-hrs="1">1 小时</button>
          <button type="button" class="pill" data-hrs="3">3 小时</button>
          <button type="button" class="pill" data-hrs="6">6 小时</button>
          <button type="button" class="pill" data-hrs="12">12 小时</button>
          <button type="button" class="pill" data-hrs="24">24 小时</button>
        </div>
      </div>
      <div class="field" style="display:flex;flex-wrap:wrap;gap:14px;padding-top:4px">
        <label class="check"><input type="checkbox" id="autoV4" checked><span>包含 IPv4</span></label>
        <label class="check"><input type="checkbox" id="autoV6" checked><span>包含 IPv6</span></label>
        <label class="check"><input type="checkbox" id="onlyChange"><span>仅 IP 变化时提交</span></label>
      </div>
      <div class="row" style="margin-top:14px">
        <button type="button" id="btnSaveSched" class="btn primary">💾 保存定时</button>
        <button type="button" id="btnRunNow" class="btn ok">⚡ 立即跑一次</button>
      </div>
    </div>

    <div class="card">
      <div class="row" style="margin-bottom:6px">
        <strong style="font-size:13.5px">最近记录</strong>
        <button type="button" id="btnClearLogs" class="btn sm">清空</button>
      </div>
      <div id="logList"><div class="muted" style="text-align:center;padding:12px">暂无记录</div></div>
    </div>
  </section>

  <!-- Tab 3: 设置 -->
  <section id="pane-cfg" class="pane">
    <div class="card">
      <div class="field">
        <label for="cfgUrl">敲门链接（直接粘贴面板里的完整链接）</label>
        <input id="cfgUrl" class="input mono" placeholder="https://panel.example.com/api/my-knock/">
      </div>
      <div class="field">
        <label for="cfgSecret">2FA 密钥（本地加密保存，不存明文）</label>
        <input id="cfgSecret" type="password" class="input mono" placeholder="填入 Base32 密钥或 otpauth://，留空保持不变">
        <div id="secretHint" class="muted" style="margin-top:4px">尚未设置密钥</div>
        <div id="totpBox" class="totp-bar" style="display:none">
          <div>
            <div class="muted">实时验证码（与手机核对是否一致）</div>
            <div id="totpNum" class="totp-num">------</div>
          </div>
          <span id="totpSec" class="tag ok">--s</span>
        </div>
      </div>
      <button type="button" id="btnSaveCfg" class="btn primary block">💾 保存设置</button>

      <details>
        <summary>高级选项（一般不用改）</summary>
        <div style="margin-top:12px">
          <div class="field">
            <label for="cfgMode">白名单类型</label>
            <select id="cfgMode">
              <option value="knock">动态敲门（受有效期管理）</option>
              <option value="static">永久静态白名单</option>
            </select>
          </div>
          <div class="field">
            <label for="cfgTTL">敲门有效期</label>
            <select id="cfgTTL">
              <option value="-1">沿用面板默认</option>
              <option value="1">1 小时</option>
              <option value="6">6 小时</option>
              <option value="24">24 小时</option>
              <option value="168">7 天</option>
              <option value="720">30 天</option>
              <option value="0">永久</option>
            </select>
          </div>
          <div class="field">
            <label for="cfgV6Gran">IPv6 默认范围</label>
            <select id="cfgV6Gran">
              <option value="64">/64 前缀（推荐家宽）</option>
              <option value="56">/56 前缀</option>
              <option value="host">单 IP (/128)</option>
            </select>
          </div>
          <div class="field">
            <label for="cfgV4Gran">IPv4 默认范围</label>
            <select id="cfgV4Gran">
              <option value="host">单 IP（推荐）</option>
              <option value="24">/24 网段</option>
            </select>
          </div>
          <div class="field">
            <label class="check"><input type="checkbox" id="cfgUnban" checked><span>加白同时自动移出全局黑名单</span></label>
          </div>
          <div class="field">
            <label for="cfgRemark">统一备注（可选）</label>
            <input id="cfgRemark" class="input" placeholder="留空自动标注">
          </div>
          <div class="field">
            <label for="cfgExtra">额外固定 IP/网段（可选，逗号或换行分隔）</label>
            <textarea id="cfgExtra" rows="2" class="mono" placeholder="例：2001:db8:abcd:100::/56, 203.0.113.10"></textarea>
          </div>
          <div class="field">
            <label for="cfgProxies">额外本地代理端口（可选，每行一个，如 http://127.0.0.1:7890）</label>
            <textarea id="cfgProxies" rows="2" class="mono" placeholder="平时留空即可，仅在需额外探测其他代理端口时填写"></textarea>
          </div>
          <div class="field">
            <label for="cfgTransport">敲门请求发送方式</label>
            <select id="cfgTransport">
              <option value="auto">自动（推荐）</option>
              <option value="direct">强制直连</option>
              <option value="system">强制系统代理</option>
            </select>
          </div>
          <div class="row" style="margin-top:12px">
            <button type="button" id="btnClearSecret" class="btn sm danger">清空已保存密钥</button>
            <button type="button" id="btnSaveAdv" class="btn sm primary">保存高级选项</button>
          </div>
        </div>
      </details>
    </div>
  </section>
</div>

<div id="floatBar" class="float-bar">
  <div class="float-in">
    <span style="font-size:13.5px">已选 <strong id="selCount" style="color:var(--accent)">0</strong> 项</span>
    <button type="button" id="btnSubmitSel" class="btn primary">✅ 一键加白所选 IP</button>
  </div>
</div>

<script>
(() => {
  const BOOT = __HELPER_BOOT_JSON__;
  let st = null;
  const picks = new Map(); // ip -> { checked, cidr, item }

  function esc(s) {
    return String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  }
  function toast(msg, kind = '') {
    const box = document.getElementById('toastBox');
    const el = document.createElement('div');
    el.className = 'toast ' + kind;
    el.textContent = msg;
    box.appendChild(el);
    setTimeout(() => { el.style.opacity = '0'; setTimeout(() => el.remove(), 220); }, 3200);
  }
  async function api(path, method = 'GET', body = null) {
    const opts = { method, cache: 'no-store', headers: { 'X-Local-Token': BOOT.csrf } };
    if (body !== null) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(path, opts);
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || ('HTTP ' + resp.status));
    return data;
  }
  function switchTab(name) {
    document.querySelectorAll('.tab').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
    document.querySelectorAll('.pane').forEach(p => p.classList.toggle('active', p.id === 'pane-' + name));
  }
  function fmtSec(sec) {
    const s = Math.max(0, Math.floor(sec));
    const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), r = s % 60;
    return [h, m, r].map(n => String(n).padStart(2, '0')).join(':');
  }
  function defaultCidr(it) {
    const c = (st && st.config) || {};
    const sug = it.suggested_cidrs || [it.ip];
    if (it.family === 'v6') {
      if (c.v6_granularity === '56' && sug[2]) return sug[2];
      if (c.v6_granularity === '64' && sug[1]) return sug[1];
      return sug[0];
    }
    return (c.v4_granularity === '24' && sug[1]) ? sug[1] : sug[0];
  }

  function renderIPList() {
    const items = (st && st.last_scan && st.last_scan.items) || [];
    const host = document.getElementById('ipList');
    const meta = document.getElementById('scanMeta');
    meta.textContent = items.length
      ? ('共扫到 ' + items.length + ' 个出口 IP（' + (st.last_scan.scanned_at || '') + '）')
      : '点上方按钮，自动扫出真实 IPv4/IPv6 与代理 IP';

    const curSet = new Set(items.map(x => x.ip));
    for (const k of Array.from(picks.keys())) {
      if (!curSet.has(k)) picks.delete(k);
    }
    items.forEach(it => {
      if (!picks.has(it.ip)) picks.set(it.ip, { checked: false, cidr: defaultCidr(it), item: it });
      else picks.get(it.ip).item = it;
    });

    if (!items.length) {
      host.innerHTML = '';
      updateFloatBar();
      return;
    }

    host.innerHTML = items.map(it => {
      const p = picks.get(it.ip);
      const tags = [
        '<span class="tag">' + (it.family === 'v6' ? 'IPv6' : 'IPv4') + '</span>',
        ...(it.tags || []).map(t => '<span class="tag ' + (t.includes('国内') ? 'ok' : 'info') + '">' + esc(t) + '</span>'),
        ...(it.geo ? ['<span class="tag">' + esc(it.geo) + '</span>'] : []),
      ].join('');
      const pills = (it.suggested_cidrs || [it.ip]).map(c => {
        const lbl = c.includes('/') ? ('/' + c.split('/')[1]) : '单 IP';
        return '<button type="button" class="pill ' + (p.cidr === c ? 'active' : '') + '" data-pick="' + esc(it.ip) + '" data-cidr="' + esc(c) + '">' + esc(lbl) + '</button>';
      }).join('');
      return '<div class="ip-item ' + (p.checked ? 'sel' : '') + '">' +
        '<div class="ip-top">' +
          '<input type="checkbox" class="ip-cb" data-cb="' + esc(it.ip) + '" ' + (p.checked ? 'checked' : '') + '>' +
          '<div style="flex:1;min-width:0">' +
            '<div class="ip-val">' + esc(it.ip) + '</div>' +
            '<div class="ip-tags">' + tags + '</div>' +
          '</div>' +
          '<button type="button" class="btn sm primary" data-one="' + esc(it.ip) + '">加白</button>' +
        '</div>' +
        '<div class="pills">' + pills + (p.cidr.includes('/') ? '<span class="muted mono" style="color:var(--accent)">' + esc(p.cidr) + '</span>' : '') + '</div>' +
      '</div>';
    }).join('');

    host.querySelectorAll('[data-cb]').forEach(el => el.onchange = () => {
      picks.get(el.dataset.cb).checked = el.checked;
      renderIPList();
    });
    host.querySelectorAll('[data-pick]').forEach(el => el.onclick = () => {
      picks.get(el.dataset.pick).cidr = el.dataset.cidr;
      renderIPList();
    });
    host.querySelectorAll('[data-one]').forEach(btn => btn.onclick = async () => {
      const p = picks.get(btn.dataset.one);
      btn.disabled = true;
      try {
        const r = await api('/api/apply', 'POST', { items: [{ cidr: p.cidr, remark: (p.item.tags || []).join('+') }] });
        applyState(r.state, false);
        toast(r.ok ? ('✅ ' + r.detail) : ('❌ ' + r.error), r.ok ? 'ok' : 'err');
      } catch (e) { toast(e.message, 'err'); }
      finally { btn.disabled = false; }
    });
    updateFloatBar();
  }

  function updateFloatBar() {
    const sel = Array.from(picks.values()).filter(x => x.checked);
    document.getElementById('selCount').textContent = String(sel.length);
    document.getElementById('floatBar').classList.toggle('show', sel.length > 0);
  }

  function renderLogs() {
    const logs = (st && st.logs) || [];
    const host = document.getElementById('logList');
    if (!logs.length) {
      host.innerHTML = '<div class="muted" style="text-align:center;padding:12px">暂无记录</div>';
      return;
    }
    host.innerHTML = logs.map(l =>
      '<div class="log-row">' +
        '<div class="row">' +
          '<div><span class="tag ' + (l.ok ? 'ok' : 'danger') + '">' + (l.ok ? '成功' : '失败') + '</span> <span class="tag">' + esc(l.trigger) + '</span></div>' +
          '<span class="muted mono">' + esc(l.ts) + '</span>' +
        '</div>' +
        '<div class="muted" style="margin-top:4px">' + esc(l.detail) + (l.cidrs && l.cidrs.length ? (' · ' + esc(l.cidrs.join(', '))) : '') + '</div>' +
      '</div>'
    ).join('');
  }

  function applyState(next, fillForms = false) {
    if (!next) return;
    st = next;
    const c = st.config || {};
    const pill = document.getElementById('statusPill');
    if (c.schedule_enabled) {
      pill.className = 'status-pill on';
      pill.textContent = '每 ' + (c.interval_hours || 6) + 'h 运行';
      document.getElementById('nextRunText').textContent = '下次：' + fmtSec(st.next_run_in_sec || 0);
    } else {
      pill.className = 'status-pill';
      pill.textContent = '定时未开';
      document.getElementById('nextRunText').textContent = '';
    }

    document.getElementById('setupTip').style.display = (c.knock_base_url && c.has_secret) ? 'none' : 'flex';
    const fullUrl = st.live_url || st.template_url || '请先到「设置」填写敲门链接';
    document.getElementById('fullUrlBox').textContent = fullUrl;
    const tag = document.getElementById('liveCodeTag');
    if (st.totp_preview) {
      tag.style.display = '';
      tag.className = 'tag ok';
      tag.textContent = '实时有效 · ' + st.totp_remaining + 's';
    } else {
      tag.style.display = 'none';
    }
    const openBtn = document.getElementById('btnOpenPage');
    if (st.live_url) {
      openBtn.href = st.live_url;
      openBtn.style.display = '';
    } else {
      openBtn.style.display = 'none';
    }

    document.getElementById('secretHint').textContent = c.has_secret
      ? ('🔒 已加密保存（尾号 ' + c.secret_masked + '）')
      : '尚未设置 2FA 密钥';
    const tb = document.getElementById('totpBox');
    if (st.totp_preview) {
      tb.style.display = 'flex';
      document.getElementById('totpNum').textContent = st.totp_preview;
      document.getElementById('totpSec').textContent = st.totp_remaining + 's';
    } else {
      tb.style.display = 'none';
    }

    if (fillForms) {
      document.getElementById('cfgUrl').value = c.knock_base_url ? (c.knock_base_url + '/') : '';
      document.getElementById('cfgMode').value = c.mode || 'knock';
      document.getElementById('cfgTTL').value = String(c.ttl_hours != null ? c.ttl_hours : -1);
      document.getElementById('cfgV6Gran').value = c.v6_granularity || '64';
      document.getElementById('cfgV4Gran').value = c.v4_granularity || 'host';
      document.getElementById('cfgUnban').checked = c.unban !== false;
      document.getElementById('cfgRemark').value = c.remark || '';
      document.getElementById('cfgExtra').value = (c.extra_cidrs || []).join('\n');
      document.getElementById('cfgProxies').value = (c.extra_proxies || []).join('\n');
      document.getElementById('cfgTransport').value = c.knock_transport || 'auto';
      document.getElementById('schedOn').checked = !!c.schedule_enabled;
      document.getElementById('schedHrs').value = String(c.interval_hours || 6);
      document.getElementById('autoV4').checked = c.auto_include_v4 !== false;
      document.getElementById('autoV6').checked = c.auto_include_v6 !== false;
      document.getElementById('onlyChange').checked = !!c.only_on_change;
    }
    renderIPList();
    renderLogs();
  }

  async function saveCfg(clearSecret = false) {
    const payload = {
      knock_base_url: document.getElementById('cfgUrl').value.trim(),
      mode: document.getElementById('cfgMode').value,
      ttl_hours: Number(document.getElementById('cfgTTL').value),
      v6_granularity: document.getElementById('cfgV6Gran').value,
      v4_granularity: document.getElementById('cfgV4Gran').value,
      unban: document.getElementById('cfgUnban').checked,
      remark: document.getElementById('cfgRemark').value.trim(),
      extra_cidrs: document.getElementById('cfgExtra').value,
      extra_proxies: document.getElementById('cfgProxies').value,
      knock_transport: document.getElementById('cfgTransport').value,
    };
    const sec = document.getElementById('cfgSecret').value.trim();
    if (clearSecret) payload.clear_secret = true;
    else if (sec) payload.totp_secret = sec;
    const r = await api('/api/config', 'POST', payload);
    document.getElementById('cfgSecret').value = '';
    applyState(r.state, true);
    toast(clearSecret ? '已清空密钥' : '✅ 已保存', 'ok');
  }

  async function saveSched() {
    const r = await api('/api/config', 'POST', {
      schedule_enabled: document.getElementById('schedOn').checked,
      interval_hours: Number(document.getElementById('schedHrs').value || 6),
      auto_include_v4: document.getElementById('autoV4').checked,
      auto_include_v6: document.getElementById('autoV6').checked,
      only_on_change: document.getElementById('onlyChange').checked,
    });
    applyState(r.state, true);
    toast('✅ 定时规则已保存', 'ok');
  }

  document.querySelectorAll('.tab').forEach(b => b.onclick = () => switchTab(b.dataset.tab));
  document.getElementById('btnGoCfg').onclick = () => switchTab('cfg');
  document.getElementById('btnSaveCfg').onclick = () => saveCfg(false).catch(e => toast(e.message, 'err'));
  document.getElementById('btnSaveAdv').onclick = () => saveCfg(false).catch(e => toast(e.message, 'err'));
  document.getElementById('btnClearSecret').onclick = () => saveCfg(true).catch(e => toast(e.message, 'err'));
  document.getElementById('btnSaveSched').onclick = () => saveSched().catch(e => toast(e.message, 'err'));
  document.querySelectorAll('[data-hrs]').forEach(b => b.onclick = () => { document.getElementById('schedHrs').value = b.dataset.hrs; });

  document.getElementById('btnCopyUrl').onclick = async () => {
    const u = (st && (st.live_url || st.template_url)) || '';
    if (!u) return toast('请先填写敲门链接', 'err');
    try { await navigator.clipboard.writeText(u); toast('已复制完整链接', 'ok'); } catch { toast(u); }
  };
  document.getElementById('btnScan').onclick = async () => {
    const b = document.getElementById('btnScan');
    b.disabled = true; b.textContent = '⏳ 扫描中…';
    try {
      const r = await api('/api/scan', 'POST', {});
      applyState(r.state, false);
      toast('扫到 ' + (r.scan.items || []).length + ' 个出口 IP', 'ok');
    } catch (e) { toast(e.message, 'err'); }
    finally { b.disabled = false; b.textContent = '🔍 立即扫描全部出口 IP'; }
  };
  document.getElementById('btnSelAll').onclick = () => { picks.forEach(v => { v.checked = true; }); renderIPList(); };
  document.getElementById('btnSelNone').onclick = () => { picks.forEach(v => { v.checked = false; }); renderIPList(); };
  document.getElementById('btnSubmitSel').onclick = async () => {
    const sel = Array.from(picks.values()).filter(x => x.checked);
    if (!sel.length) return;
    const b = document.getElementById('btnSubmitSel');
    b.disabled = true;
    try {
      const items = sel.map(s => ({ cidr: s.cidr, remark: (s.item.tags || []).join('+') }));
      const r = await api('/api/apply', 'POST', { items });
      applyState(r.state, false);
      if (r.ok) { sel.forEach(s => { s.checked = false; }); renderIPList(); toast('✅ ' + r.detail, 'ok'); }
      else toast('❌ ' + r.error, 'err');
    } catch (e) { toast(e.message, 'err'); }
    finally { b.disabled = false; }
  };
  document.getElementById('btnRunNow').onclick = async () => {
    const b = document.getElementById('btnRunNow');
    b.disabled = true; b.textContent = '⏳ 执行中…';
    try {
      await saveSched();
      const r = await api('/api/run-now', 'POST', {});
      applyState(r.state, false);
      toast(r.ok ? ('✅ ' + r.detail) : ('❌ ' + r.error), r.ok ? 'ok' : 'err');
    } catch (e) { toast(e.message, 'err'); }
    finally { b.disabled = false; b.textContent = '⚡ 立即跑一次'; }
  };
  document.getElementById('btnClearLogs').onclick = async () => {
    try { const r = await api('/api/logs/clear', 'POST', {}); applyState(r.state, false); toast('已清空', 'ok'); }
    catch (e) { toast(e.message, 'err'); }
  };

  api('/api/state').then(d => applyState(d, true)).catch(e => toast(e.message, 'err'));
  setInterval(() => api('/api/state').then(d => applyState(d, false)).catch(() => {}), 2000);
})();
</script>
</body>
</html>
"""


def main():
    parser = argparse.ArgumentParser(description="OmniPulse Local 2FA Knock Helper (Win / Linux / Termux)")
    parser.add_argument("--host", default=DEFAULT_HOST, help="仅允许本机 127.0.0.1（默认）")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"本地 Web 端口（默认 {DEFAULT_PORT}）")
    parser.add_argument("--data-dir", default=os.path.join("~", ".omnipulse-knock"), help="加密配置保存目录")
    parser.add_argument("--no-browser", action="store_true", help="启动时不自动打开浏览器")
    parser.add_argument("--run-once", action="store_true", help="按已保存规则立即执行一次并退出")
    args = parser.parse_args()

    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("安全限制：仅允许监听本机回环地址 (127.0.0.1)。", file=sys.stderr)
        sys.exit(2)

    app = KnockHelperApp(data_dir=args.data_dir, bind_host=args.host, bind_port=args.port)
    if args.run_once:
        res = app.run_scheduled_rule_once(trigger="命令行")
        print(json.dumps(res, ensure_ascii=False, indent=2))
        sys.exit(0 if res.get("ok") else 1)

    app.start_scheduler()
    httpd = ThreadingHTTPServer((args.host, args.port), build_http_handler(app))
    url = f"http://{args.host}:{args.port}"
    print(f"OmniPulse 敲门助手已启动：{url} （按 Ctrl+C 退出）")

    if not args.no_browser and sys.platform in ("win32", "darwin"):
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.stop()
        httpd.server_close()


if __name__ == "__main__":
    main()
