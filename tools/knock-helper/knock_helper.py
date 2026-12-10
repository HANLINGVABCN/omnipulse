#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OmniPulse Local 2FA Knock Helper (Windows / Linux / Android Termux)
Zero external dependencies — Python 3 standard library only.

Features:
- Encrypted TOTP secret storage (Windows DPAPI; Linux/macOS/Termux PBKDF2 + Encrypt-then-MAC, 0600 perms)
- Strictly localhost-only Web UI (127.0.0.1) with Host/Origin + CSRF token guards
- Multi-channel concurrent IPv4/IPv6 scanner (direct bypass-proxy, system proxy, custom HTTP/SOCKS5 proxies)
- Interactive manual selection (Select All / IPv6 /64 & /56 prefix pills / single or batch apply)
- Background interval scheduler (every N hours, optional only-on-IP-change mode)
- Full live & template knock URL preview with one-click copy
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

APP_VERSION = "1.0.0"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 19836
GITHUB_HELPER_URL = "https://github.com/HANLINGVABCN/omnipulse/tree/main/tools/knock-helper"

USER_AGENT = f"OmniPulse-KnockHelper/{APP_VERSION}"


# ==============================================================================
# 1. Encrypted Secret Storage (Win DPAPI / POSIX PBKDF2 + Encrypt-then-MAC)
# ==============================================================================

class SecretBox:
    """Stores TOTP secret encrypted at rest using only Python standard library."""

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
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        fd = os.open(self.key_path, flags, 0o600)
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
        # CRYPTPROTECT_UI_FORBIDDEN = 0x1
        if not crypt32.CryptProtectData(
            ctypes.byref(blob_in),
            "OmniPulseKnockHelper",
            None,
            None,
            None,
            0x1,
            ctypes.byref(blob_out),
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
            ctypes.byref(blob_in),
            None,
            None,
            None,
            None,
            0x1,
            ctypes.byref(blob_out),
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
            block = hmac.new(enc_key, nonce + struct.pack(">I", counter), hashlib.sha256).digest()
            out.extend(block)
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
        blob = salt + nonce + tag + ct
        return "enc1:" + base64.b64encode(blob).decode("ascii")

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
                ct = self._win_dpapi_encrypt(data)
                return "dpapi:" + base64.b64encode(ct).decode("ascii")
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

    def storage_backend_label(self) -> str:
        if sys.platform == "win32":
            return "Windows DPAPI 系统用户加密"
        return "PBKDF2-SHA256 + Encrypt-then-MAC (0600 分离密钥)"


# ==============================================================================
# 2. Pure-Stdlib RFC 6238 TOTP & URL / IP Helpers
# ==============================================================================

def normalize_totp_secret(raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    if s.lower().startswith("otpauth://"):
        parsed = urllib.parse.urlparse(s)
        qs = urllib.parse.parse_qs(parsed.query)
        vals = qs.get("secret") or qs.get("SECRET") or []
        if vals:
            s = vals[0]
    s = re.sub(r"[\s\-]+", "", s).upper()
    if not s:
        return ""
    pad = (-len(s)) % 8
    padded = s + ("=" * pad)
    try:
        decoded = base64.b32decode(padded, casefold=True)
    except Exception as exc:
        raise ValueError("无效的 2FA Base32 密钥（也支持直接粘贴 otpauth:// 链接）") from exc
    if len(decoded) < 10:
        raise ValueError("2FA 密钥长度过短，请确认输入完整的 Base32 密钥")
    return s


def compute_totp(secret_b32: str, now_ts: float = None, step: int = 30, digits: int = 6):
    if now_ts is None:
        now_ts = time.time()
    clean = normalize_totp_secret(secret_b32)
    pad = (-len(clean)) % 8
    key = base64.b32decode(clean + ("=" * pad), casefold=True)
    counter = int(now_ts) // step
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    code = str(code_int % (10 ** digits)).zfill(digits)
    remaining = step - (int(now_ts) % step)
    return code, remaining, counter


def normalize_knock_base_url(raw: str) -> str:
    """
    Normalizes user input into https://host[:port]/api/<slug>
    Accepts any of:
      - https://panel.example.com/api/my-knock/
      - https://panel.example.com/api/my-knock/<6位2FA>
      - https://panel.example.com/api/my-knock/123456?auto=1&ips=...
    """
    s = (raw or "").strip()
    if not s:
        return ""
    if not re.match(r"^https?://", s, re.IGNORECASE):
        s = "https://" + s
    p = urllib.parse.urlparse(s)
    if not p.netloc:
        raise ValueError("请输入有效的敲门链接，例如 https://panel.example.com/api/my-knock/")
    path = p.path.strip("/")
    parts = [seg for seg in path.split("/") if seg]
    if len(parts) >= 2 and parts[0] == "api":
        slug = parts[1]
        clean_path = f"/api/{slug}"
    elif len(parts) == 1 and parts[0] != "api":
        clean_path = f"/api/{parts[0]}"
    else:
        raise ValueError("敲门链接格式应包含 /api/<你的暗号>，例如 https://panel.example.com/api/my-knock/")
    return f"{p.scheme.lower()}://{p.netloc}{clean_path}"


def mask_secret(secret_b32: str) -> str:
    if not secret_b32:
        return ""
    if len(secret_b32) <= 4:
        return "****"
    return "****" + secret_b32[-4:]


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
            if net.version == 4 and net.prefixlen == 32:
                return str(addr), "v4"
            if net.version == 6 and net.prefixlen == 128:
                return str(addr), "v6"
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
        if v4_gran == "24":
            return str(ipaddress.ip_network(f"{addr}/24", strict=False))
        return str(addr)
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
    af = socket.AF_UNSPEC
    if family == "v4":
        af = socket.AF_INET
    elif family == "v6":
        af = socket.AF_INET6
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


def _connect_via_socks5(proxy_parsed, target_host: str, target_port: int, timeout: float) -> socket.socket:
    p_host = proxy_parsed.hostname
    p_port = proxy_parsed.port or 1080
    sock = socket.create_connection((p_host, p_port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        has_auth = bool(proxy_parsed.username or proxy_parsed.password)
        if has_auth:
            sock.sendall(b"\x05\x02\x00\x02")
        else:
            sock.sendall(b"\x05\x01\x00")
        ver, method = _recv_exact(sock, 2)
        if ver != 5 or method == 0xFF:
            raise ConnectionError("SOCKS5 handshake rejected")
        if method == 0x02:
            user = urllib.parse.unquote(proxy_parsed.username or "").encode("utf-8")
            pwd = urllib.parse.unquote(proxy_parsed.password or "").encode("utf-8")
            sock.sendall(bytes([1, len(user)]) + user + bytes([len(pwd)]) + pwd)
            aver, status = _recv_exact(sock, 2)
            if aver != 1 or status != 0:
                raise ConnectionError("SOCKS5 authentication failed")

        # Always send domain name (ATYP=0x03) so proxy resolves DNS remotely
        host_bytes = target_host.encode("idna")
        req = b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack(">H", target_port)
        sock.sendall(req)
        hdr = _recv_exact(sock, 4)
        if hdr[0] != 5 or hdr[1] != 0:
            raise ConnectionError(f"SOCKS5 connect failed (rep={hdr[1]})")
        atyp = hdr[3]
        if atyp == 1:
            _recv_exact(sock, 4 + 2)
        elif atyp == 3:
            dlen = _recv_exact(sock, 1)[0]
            _recv_exact(sock, dlen + 2)
        elif atyp == 4:
            _recv_exact(sock, 16 + 2)
        return sock
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


def _connect_via_http_proxy(proxy_parsed, target_host: str, target_port: int, timeout: float) -> socket.socket:
    p_host = proxy_parsed.hostname
    p_port = proxy_parsed.port or 8080
    sock = socket.create_connection((p_host, p_port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        auth_hdr = ""
        if proxy_parsed.username is not None:
            raw_cred = f"{urllib.parse.unquote(proxy_parsed.username)}:{urllib.parse.unquote(proxy_parsed.password or '')}"
            b64 = base64.b64encode(raw_cred.encode("utf-8")).decode("ascii")
            auth_hdr = f"Proxy-Authorization: Basic {b64}\r\n"
        host_fmt = f"[{target_host}]" if ":" in target_host else target_host
        connect_req = (
            f"CONNECT {host_fmt}:{target_port} HTTP/1.1\r\n"
            f"Host: {host_fmt}:{target_port}\r\n"
            f"{auth_hdr}"
            f"Proxy-Connection: Keep-Alive\r\n\r\n"
        )
        sock.sendall(connect_req.encode("ascii"))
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
    """
    Performs an HTTP(S) request with optional direct family enforcement (v4/v6)
    or HTTP/SOCKS5 proxy tunneling, zero external libraries.
    """
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    effective_proxy = (proxy_url or "").strip()
    if effective_proxy == "system":
        effective_proxy = _resolve_system_proxy(scheme)

    req_headers = {
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "Connection": "close",
    }
    if headers:
        req_headers.update(headers)
    if body is not None and "Content-Length" not in req_headers:
        req_headers["Content-Length"] = str(len(body))

    ssl_ctx = ssl.create_default_context() if scheme == "https" else None

    sock = None
    conn = None
    try:
        if effective_proxy:
            p_norm = effective_proxy if "://" in effective_proxy else "http://" + effective_proxy
            pp = urllib.parse.urlparse(p_norm)
            pscheme = pp.scheme.lower()
            if pscheme in ("socks5", "socks5h", "socks"):
                sock = _connect_via_socks5(pp, host, port, timeout)
            elif pscheme in ("http", "https"):
                if scheme == "https":
                    sock = _connect_via_http_proxy(pp, host, port, timeout)
                else:
                    # Plain HTTP through HTTP proxy uses absolute URI
                    conn = http.client.HTTPConnection(pp.hostname, pp.port or 8080, timeout=timeout)
                    if pp.username is not None:
                        raw_cred = f"{urllib.parse.unquote(pp.username)}:{urllib.parse.unquote(pp.password or '')}"
                        req_headers["Proxy-Authorization"] = "Basic " + base64.b64encode(raw_cred.encode()).decode("ascii")
                    conn.request(method, url, body=body, headers=req_headers)
                    resp = conn.getresponse()
                    return resp.status, resp.read(256 * 1024).decode("utf-8", errors="ignore")
            else:
                raise ValueError(f"不支持的代理协议：{pscheme}")
        else:
            sock = _create_forced_family_socket(host, port, family, timeout)

        if scheme == "https":
            sock = ssl_ctx.wrap_socket(sock, server_hostname=host)
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl_ctx)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)

        conn.sock = sock
        sock = None  # owned by conn
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        data = resp.read(256 * 1024).decode("utf-8", errors="ignore")
        return resp.status, data
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


# ==============================================================================
# 4. Multi-Channel IP Scanner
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
    d = json.loads(text)
    return str(d.get("ip") or ""), ""


def _parse_cf_trace(text: str):
    ip_m = re.search(r"^ip=(.+)$", text, re.MULTILINE)
    loc_m = re.search(r"^loc=(.+)$", text, re.MULTILINE)
    return (ip_m.group(1).strip() if ip_m else ""), (f"CF · {loc_m.group(1).strip()}" if loc_m else "")


def _parse_ipsb_geo(text: str):
    d = json.loads(text)
    geo = " · ".join(
        str(x)
        for x in (
            d.get("country_code") or d.get("country"),
            d.get("city") or d.get("region"),
            d.get("organization") or d.get("isp"),
        )
        if x
    )
    return str(d.get("ip") or ""), geo


DIRECT_V4_PROBES = [
    ("国内直连 IPv4 (樱花落)", "https://v4.yinghualuo.cn/bejson", "v4", _parse_yhl),
    ("国内直连 IPv4 (DNSPod)", "https://ipv4.ddnspod.com/", "v4", _parse_plain),
    ("国内直连 IPv4 (ZXInc)", "https://v4.ip.zxinc.org/getip", "v4", _parse_plain),
    ("国内直连 IPv4 (爱奇艺)", "https://mesh.if.iqiyi.com/aid/ip/info?version=1.1.1", "v4", _parse_iqiyi),
    ("直连海外兜底 IPv4 (ipify)", "https://api4.ipify.org?format=json", "v4", _parse_ipify),
]

DIRECT_V6_PROBES = [
    ("国内直连 IPv6 (樱花落)", "https://v6.yinghualuo.cn/bejson", "v6", _parse_yhl),
    ("国内直连 IPv6 (ZXInc)", "https://v6.ip.zxinc.org/getip", "v6", _parse_plain),
    ("国内直连 IPv6 (Mir6)", "https://ipv6.ip.mir6.com/", "v6", _parse_plain),
    ("直连海外兜底 IPv6 (ipify)", "https://api6.ipify.org?format=json", "v6", _parse_ipify),
]

PROXY_PROBES = [
    ("海外/代理 IPv4 (ipify)", "https://api4.ipify.org?format=json", "any", _parse_ipify),
    ("海外/代理 IPv4 (ip.sb)", "https://api-ipv4.ip.sb/ip", "any", _parse_plain),
    ("海外/代理 IPv4 (1.1.1.1)", "https://1.1.1.1/cdn-cgi/trace", "any", _parse_cf_trace),
    ("海外/代理 IPv6 (ipify)", "https://api6.ipify.org?format=json", "any", _parse_ipify),
    ("海外/代理 IPv6 (ip.sb)", "https://api-ipv6.ip.sb/ip", "any", _parse_plain),
    ("海外 GeoIP (ip.sb)", "https://api.ip.sb/geoip", "any", _parse_ipsb_geo),
    ("代理下国内分流 IPv4", "https://v4.yinghualuo.cn/bejson", "any", _parse_yhl),
    ("代理下国内分流 IPv6", "https://v6.yinghualuo.cn/bejson", "any", _parse_yhl),
]


def default_config() -> dict:
    return {
        "knock_base_url": "",
        "totp_secret_enc": "",
        "mode": "knock",            # "knock" | "static"
        "ttl_hours": -1,            # -1 = panel default, 0 = permanent, >0 = hours
        "unban": True,
        "remark": "",
        "v4_granularity": "host",   # "host" | "24"
        "v6_granularity": "64",     # "host" | "64" | "56"
        "knock_transport": "auto",  # "auto" (direct -> fallback system proxy) | "direct" | "system" | "<channel_id>"
        "channels": [
            {
                "id": "direct",
                "name": "本机直连（绕过代理）",
                "kind": "direct",
                "proxy_url": "",
                "enabled": True,
                "auto_include": True,
            },
            {
                "id": "system_proxy",
                "name": "系统默认代理（主力梯子）",
                "kind": "system",
                "proxy_url": "system",
                "enabled": True,
                "auto_include": True,
            },
        ],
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
# 5. Core Application Engine (Config, Scanner, Knock Client, Scheduler)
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
        self.last_scan = {"scanned_at": "", "items": [], "probes": []}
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
        if not isinstance(cfg.get("channels"), list) or not cfg["channels"]:
            cfg["channels"] = default_config()["channels"]
        return cfg

    def _save_config_locked(self) -> None:
        tmp = self.config_path + ".tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        fd = os.open(tmp, flags, 0o600)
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
                    return data[:40]
            except Exception:
                pass
        return []

    def _append_log_locked(self, trigger: str, ok: bool, cidrs: list, detail: str, duration_ms: int) -> None:
        entry = {
            "ts": datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S"),
            "trigger": trigger,
            "ok": bool(ok),
            "cidrs": list(cidrs or []),
            "detail": (detail or "")[:400],
            "duration_ms": int(duration_ms),
        }
        self.logs.insert(0, entry)
        self.logs = self.logs[:40]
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
            hours = float(self.config.get("interval_hours") or 6.0)
            hours = max(0.05, min(720.0, hours))
            self.next_run_ts = time.time() + hours * 3600.0
        else:
            self.next_run_ts = 0.0

    def get_public_state(self) -> dict:
        with self.lock:
            secret = self._get_decrypted_secret_locked()
            totp_code = ""
            totp_remaining = 0
            if secret:
                try:
                    totp_code, totp_remaining, _ = compute_totp(secret)
                except Exception:
                    pass

            base = self.config.get("knock_base_url") or ""
            preview_ips = []
            if self.last_scan.get("items"):
                for it in self.last_scan["items"][:3]:
                    preview_ips.append(
                        apply_granularity(
                            it["ip"],
                            self.config.get("v4_granularity", "host"),
                            self.config.get("v6_granularity", "64"),
                        )
                    )
            ips_q = ",".join(preview_ips) if preview_ips else "<IPv4>,<IPv6>"
            mode = self.config.get("mode") or "knock"
            ttl_h = int(self.config.get("ttl_hours", -1))
            unban_v = "1" if self.config.get("unban", True) else "0"
            qparts = [f"auto=1", f"unban={unban_v}", f"mode={mode}"]
            if mode == "knock" and ttl_h >= 0:
                qparts.append(f"ttl_hours={ttl_h}")
            qparts.append(f"ips={ips_q}")
            query_str = "&".join(qparts)

            template_url = f"{base}/<6位2FA>?{query_str}" if base else ""
            live_url = f"{base}/{totp_code}?{query_str}" if (base and totp_code) else ""
            workbench_live_url = f"{base}/{totp_code}" if (base and totp_code) else ""

            safe_cfg = {k: v for k, v in self.config.items() if k != "totp_secret_enc"}
            safe_cfg["has_secret"] = bool(secret)
            safe_cfg["secret_masked"] = mask_secret(secret) if secret else ""

            sys_proxy_detected = _resolve_system_proxy("https")

            return {
                "version": APP_VERSION,
                "storage_backend": self.secret_box.storage_backend_label(),
                "data_dir": self.data_dir,
                "system_proxy_detected": sys_proxy_detected,
                "config": safe_cfg,
                "totp_preview": totp_code,
                "totp_remaining": totp_remaining,
                "template_url": template_url,
                "live_url": live_url,
                "workbench_live_url": workbench_live_url,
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
                    norm_sec = normalize_totp_secret(raw_sec)
                    self.config["totp_secret_enc"] = self.secret_box.encrypt(norm_sec)

            if "mode" in payload:
                m = str(payload.get("mode") or "knock").strip().lower()
                self.config["mode"] = "static" if m == "static" else "knock"

            if "ttl_hours" in payload:
                try:
                    t = int(payload.get("ttl_hours"))
                except Exception:
                    t = -1
                if t < -1:
                    t = -1
                if t > 8760:
                    t = 8760
                self.config["ttl_hours"] = t

            if "unban" in payload:
                self.config["unban"] = bool(payload.get("unban"))

            if "remark" in payload:
                self.config["remark"] = str(payload.get("remark") or "").strip()[:120]

            if "v4_granularity" in payload:
                g4 = str(payload.get("v4_granularity") or "host")
                self.config["v4_granularity"] = "24" if g4 == "24" else "host"

            if "v6_granularity" in payload:
                g6 = str(payload.get("v6_granularity") or "64")
                self.config["v6_granularity"] = g6 if g6 in ("host", "64", "56") else "64"

            if "knock_transport" in payload:
                self.config["knock_transport"] = str(payload.get("knock_transport") or "auto").strip()

            if "channels" in payload and isinstance(payload["channels"], list):
                cleaned = []
                seen_ids = set()
                for idx, ch in enumerate(payload["channels"][:12]):
                    if not isinstance(ch, dict):
                        continue
                    cid = re.sub(r"[^a-zA-Z0-9_-]", "", str(ch.get("id") or f"ch_{idx}")) or f"ch_{idx}"
                    if cid in seen_ids:
                        continue
                    seen_ids.add(cid)
                    kind = str(ch.get("kind") or "custom")
                    if kind not in ("direct", "system", "custom"):
                        kind = "custom"
                    purl = ""
                    if kind == "system":
                        purl = "system"
                    elif kind == "custom":
                        purl = str(ch.get("proxy_url") or "").strip()
                        if purl and "://" not in purl:
                            purl = "http://" + purl
                    cleaned.append(
                        {
                            "id": cid,
                            "name": str(ch.get("name") or cid).strip()[:40],
                            "kind": kind,
                            "proxy_url": purl,
                            "enabled": bool(ch.get("enabled", True)),
                            "auto_include": bool(ch.get("auto_include", True)),
                        }
                    )
                if cleaned:
                    self.config["channels"] = cleaned

            schedule_changed = False
            if "schedule_enabled" in payload:
                new_en = bool(payload.get("schedule_enabled"))
                if new_en != self.config.get("schedule_enabled"):
                    schedule_changed = True
                self.config["schedule_enabled"] = new_en

            if "interval_hours" in payload:
                try:
                    hrs = float(payload.get("interval_hours"))
                except Exception:
                    hrs = 6.0
                hrs = max(0.05, min(720.0, hrs))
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
                raw_extra = payload.get("extra_cidrs")
                tokens = []
                if isinstance(raw_extra, str):
                    tokens = re.split(r"[\s,;]+", raw_extra.strip())
                elif isinstance(raw_extra, list):
                    tokens = [str(x).strip() for x in raw_extra]
                norm_extra = []
                for tok in tokens:
                    res = normalize_ip_or_cidr(tok)
                    if res and res[0] not in norm_extra:
                        norm_extra.append(res[0])
                self.config["extra_cidrs"] = norm_extra[:20]

            if schedule_changed or (self.config.get("schedule_enabled") and self.next_run_ts <= 0):
                self._reset_schedule_timer_locked()

            self._save_config_locked()
        return self.get_public_state()

    def scan_channels(self, only_auto_channels: bool = False) -> dict:
        with self.lock:
            channels = [dict(c) for c in self.config.get("channels", [])]

        jobs = []
        for ch in channels:
            if not ch.get("enabled", True):
                continue
            if only_auto_channels and not ch.get("auto_include", False):
                continue
            kind = ch.get("kind")
            if kind == "direct":
                for plabel, url, fam, parser in DIRECT_V4_PROBES:
                    jobs.append((ch["id"], ch["name"], "direct", "", plabel, url, fam, parser))
                for plabel, url, fam, parser in DIRECT_V6_PROBES:
                    jobs.append((ch["id"], ch["name"], "direct", "", plabel, url, fam, parser))
            elif kind == "system":
                sys_proxy = _resolve_system_proxy("https")
                if not sys_proxy:
                    jobs.append((ch["id"], ch["name"], "system_missing", "", "系统代理未检测到", "", "any", None))
                    continue
                for plabel, url, fam, parser in PROXY_PROBES:
                    jobs.append((ch["id"], ch["name"], "system", "system", plabel, url, fam, parser))
            else:
                purl = (ch.get("proxy_url") or "").strip()
                if not purl:
                    continue
                for plabel, url, fam, parser in PROXY_PROBES:
                    jobs.append((ch["id"], ch["name"], "custom", purl, plabel, url, fam, parser))

        def run_one(job):
            cid, cname, kind, purl, plabel, url, fam, parser = job
            if not url or parser is None:
                return {
                    "channel_id": cid,
                    "channel_name": cname,
                    "probe_label": plabel,
                    "ok": False,
                    "ip": "",
                    "family": "",
                    "geo": "",
                    "error": "当前系统未设置环境变量代理",
                }
            try:
                status, text = raw_http_request(url, proxy_url=purl, family=fam, timeout=5.0)
                if status != 200:
                    return {
                        "channel_id": cid,
                        "channel_name": cname,
                        "probe_label": plabel,
                        "ok": False,
                        "ip": "",
                        "family": "",
                        "geo": "",
                        "error": f"HTTP {status}",
                    }
                raw_ip, geo = parser(text)
                norm = normalize_ip_or_cidr(raw_ip)
                if not norm:
                    return {
                        "channel_id": cid,
                        "channel_name": cname,
                        "probe_label": plabel,
                        "ok": False,
                        "ip": "",
                        "family": "",
                        "geo": "",
                        "error": "无有效公网 IP",
                    }
                return {
                    "channel_id": cid,
                    "channel_name": cname,
                    "probe_label": plabel,
                    "ok": True,
                    "ip": norm[0],
                    "family": norm[1],
                    "geo": geo,
                    "error": "",
                }
            except Exception as exc:
                return {
                    "channel_id": cid,
                    "channel_name": cname,
                    "probe_label": plabel,
                    "ok": False,
                    "ip": "",
                    "family": "",
                    "geo": "",
                    "error": str(exc)[:60],
                }

        probe_results = []
        if jobs:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(jobs))) as ex:
                probe_results = list(ex.map(run_one, jobs))

        merged = {}
        for pr in probe_results:
            if not pr["ok"]:
                continue
            ip = pr["ip"]
            entry = merged.get(ip)
            if not entry:
                entry = {
                    "ip": ip,
                    "family": pr["family"],
                    "channel_ids": [],
                    "channel_names": [],
                    "geo": "",
                    "suggested_cidrs": suggested_cidrs_for_ip(ip),
                }
                merged[ip] = entry
            if pr["channel_id"] not in entry["channel_ids"]:
                entry["channel_ids"].append(pr["channel_id"])
            tag = f"{pr['channel_name']} ({pr['family'].upper()})"
            if tag not in entry["channel_names"]:
                entry["channel_names"].append(tag)
            if pr["geo"] and len(pr["geo"]) > len(entry["geo"]):
                entry["geo"] = pr["geo"]

        items = sorted(
            merged.values(),
            key=lambda x: (0 if "direct" in x["channel_ids"] else 1, 0 if x["family"] == "v6" else 1, x["ip"]),
        )
        result = {
            "scanned_at": datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S"),
            "items": items,
            "probes": probe_results,
        }
        if not only_auto_channels:
            with self.lock:
                self.last_scan = result
        return result

    def _resolve_knock_transports_locked(self) -> list:
        tr = self.config.get("knock_transport") or "auto"
        if tr == "direct":
            return [""]
        if tr == "system":
            return ["system"]
        if tr == "auto":
            sys_p = _resolve_system_proxy("https")
            return ["", "system"] if sys_p else [""]
        for ch in self.config.get("channels", []):
            if ch.get("id") == tr:
                return [ch.get("proxy_url") or ""]
        return [""]

    def submit_knock(self, items: list, trigger: str = "manual", overrides: dict = None) -> dict:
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
            raise ValueError("请先填写 OmniPulse 敲门链接并保存配置")
        if not secret:
            raise ValueError("请先填写 2FA 密钥（TOTP Secret）并保存配置")

        clean_items = []
        cidrs = []
        seen = set()
        for it in items:
            if isinstance(it, str):
                raw_c, rem = it, remark
            elif isinstance(it, dict):
                raw_c = str(it.get("cidr") or "").strip()
                rem = str(it.get("remark") or remark or "").strip()
            else:
                continue
            norm = normalize_ip_or_cidr(raw_c)
            if not norm or norm[0] in seen:
                continue
            seen.add(norm[0])
            cidrs.append(norm[0])
            clean_items.append({"cidr": norm[0], "remark": rem or "本地敲门助手自动加白"})

        if not clean_items:
            raise ValueError("没有可提交的有效 IP 或网段")

        # Avoid hitting the 65s one-time TOTP replay guard if called twice within the same 30s window
        code, remaining, counter = compute_totp(secret)
        with self.lock:
            if counter == self._last_totp_counter:
                wait_s = min(remaining + 1, 31)
                if trigger == "schedule":
                    pass
                else:
                    raise ValueError(f"当前 30 秒内的 2FA 验证码刚刚已使用过，请等待 {wait_s} 秒后再提交")

        if counter == self._last_totp_counter and trigger == "schedule":
            time.sleep(min(remaining + 1, 31))
            code, _, counter = compute_totp(secret)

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
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

        last_err = ""
        resp_data = None
        for purl in transports:
            try:
                status, text = raw_http_request(
                    url,
                    method="POST",
                    headers=headers,
                    body=payload_bytes,
                    proxy_url=purl,
                    timeout=12.0,
                )
                if status == 200:
                    try:
                        resp_data = json.loads(text)
                    except Exception:
                        resp_data = {"ok": True, "raw": text.strip()}
                    break
                last_err = f"HTTP {status}（请检查敲门开关是否开启、暗号路径和 2FA 密钥是否正确，或本机时间是否准确）"
            except Exception as exc:
                last_err = f"请求失败 ({purl or '直连'}): {exc}"

        dur_ms = int((time.time() - t0) * 1000)
        now_str = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")
        if resp_data and resp_data.get("ok"):
            added = resp_data.get("added_count", 0)
            preserved = resp_data.get("preserved_count", 0)
            unbanned = resp_data.get("unbanned_cidrs") or []
            detail = f"成功处理 {added + preserved} 项（新增/更新 {added}，保留永久 {preserved}）"
            if unbanned:
                detail += f"，同步解封黑名单 {len(unbanned)} 项：{', '.join(unbanned)}"
            with self.lock:
                self._last_totp_counter = counter
                self.config["last_submitted_cidrs"] = sorted(cidrs)
                self.config["last_run_at"] = now_str
                self.config["last_run_ok"] = True
                self.config["last_run_summary"] = detail
                self._save_config_locked()
                self._append_log_locked(trigger, True, cidrs, detail, dur_ms)
            return {"ok": True, "detail": detail, "cidrs": cidrs, "response": resp_data, "duration_ms": dur_ms}

        err_msg = last_err or "面板返回失败（可能 2FA 码错误、敲门未开启或被限流）"
        with self.lock:
            self.config["last_run_at"] = now_str
            self.config["last_run_ok"] = False
            self.config["last_run_summary"] = err_msg
            self._save_config_locked()
            self._append_log_locked(trigger, False, cidrs, err_msg, dur_ms)
        return {"ok": False, "error": err_msg, "cidrs": cidrs, "duration_ms": dur_ms}

    def run_scheduled_rule_once(self, trigger: str = "schedule") -> dict:
        t0 = time.time()
        scan = self.scan_channels(only_auto_channels=True)
        with self.lock:
            inc_v4 = bool(self.config.get("auto_include_v4", True))
            inc_v6 = bool(self.config.get("auto_include_v6", True))
            g4 = self.config.get("v4_granularity", "host")
            g6 = self.config.get("v6_granularity", "64")
            extra = list(self.config.get("extra_cidrs") or [])
            only_on_change = bool(self.config.get("only_on_change", False))
            last_cidrs = list(self.config.get("last_submitted_cidrs") or [])
            default_remark = self.config.get("remark") or ""

        items = []
        seen = set()
        for it in scan.get("items", []):
            if it["family"] == "v4" and not inc_v4:
                continue
            if it["family"] == "v6" and not inc_v6:
                continue
            target = apply_granularity(it["ip"], g4, g6)
            if target in seen:
                continue
            seen.add(target)
            ch_label = "+".join(it.get("channel_names") or [])
            geo = f" · {it['geo']}" if it.get("geo") else ""
            rem = default_remark or f"本地助手定时: {ch_label}{geo}"
            items.append({"cidr": target, "remark": rem[:120]})

        for ex in extra:
            if ex not in seen:
                seen.add(ex)
                items.append({"cidr": ex, "remark": default_remark or "本地助手固定附加"})

        if not items:
            dur_ms = int((time.time() - t0) * 1000)
            msg = "未从定时规则勾选的通道中扫到任何有效 IP"
            with self.lock:
                self._append_log_locked(trigger, False, [], msg, dur_ms)
            return {"ok": False, "error": msg}

        target_list = sorted(x["cidr"] for x in items)
        if only_on_change and trigger == "schedule" and target_list == sorted(last_cidrs):
            dur_ms = int((time.time() - t0) * 1000)
            msg = f"检测到 {len(target_list)} 项 IP 与上次提交一致，已按省流规则跳过本次敲门"
            with self.lock:
                self._append_log_locked(trigger, True, target_list, msg, dur_ms)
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
                        self.run_scheduled_rule_once(trigger="schedule")
                    except Exception as exc:
                        with self.lock:
                            self._append_log_locked("schedule", False, [], f"定时执行异常：{exc}", 0)

        t = threading.Thread(target=loop, name="knock-scheduler", daemon=True)
        t.start()

    def stop(self) -> None:
        self._stop_event.set()


# ==============================================================================
# 6. Localhost-Only Secure Web Server & UI
# ==============================================================================

def build_http_handler(app: KnockHelperApp):
    allowed_hosts = {
        f"127.0.0.1:{app.bind_port}",
        f"localhost:{app.bind_port}",
        "127.0.0.1",
        "localhost",
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            # Silence default stdout HTTP noise; errors still visible if needed
            return

        def _check_local_guard(self, require_token: bool) -> bool:
            host_hdr = (self.headers.get("Host") or "").strip().lower()
            if host_hdr not in allowed_hosts:
                self.send_error(403, "Forbidden Host")
                return False
            origin = (self.headers.get("Origin") or "").strip().lower()
            if origin:
                op = urllib.parse.urlparse(origin)
                if op.netloc not in allowed_hosts:
                    self.send_error(403, "Forbidden Origin")
                    return False
            if require_token:
                tok = (self.headers.get("X-Local-Token") or "").strip()
                if not hmac.compare_digest(tok, app.csrf_token):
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
                raise ValueError("request body too large")
            raw = self.rfile.read(length)
            return json.loads(raw.decode("utf-8"))

        def do_GET(self):
            path = urllib.parse.urlparse(self.path).path
            if path == "/" or path == "/index.html":
                if not self._check_local_guard(require_token=False):
                    return
                boot = json.dumps(
                    {
                        "csrf": app.csrf_token,
                        "github_url": GITHUB_HELPER_URL,
                        "listen": f"http://{app.bind_host}:{app.bind_port}",
                    },
                    ensure_ascii=False,
                ).replace("</", r"<\/")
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
                if not self._check_local_guard(require_token=True):
                    return
                self._send_json(200, app.get_public_state())
                return

            self.send_error(404, "Not Found")

        def do_POST(self):
            path = urllib.parse.urlparse(self.path).path
            if not self._check_local_guard(require_token=True):
                return
            try:
                body = self._read_json()
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": f"JSON 解析失败: {exc}"})
                return

            try:
                if path == "/api/config":
                    st = app.update_config(body)
                    self._send_json(200, {"ok": True, "state": st})
                elif path == "/api/scan":
                    res = app.scan_channels(only_auto_channels=False)
                    self._send_json(200, {"ok": True, "scan": res, "state": app.get_public_state()})
                elif path == "/api/apply":
                    items = body.get("items") or []
                    overrides = {
                        k: body[k]
                        for k in ("mode", "ttl_hours", "unban", "remark")
                        if k in body
                    }
                    res = app.submit_knock(items, trigger="manual", overrides=overrides)
                    res["state"] = app.get_public_state()
                    self._send_json(200, res)
                elif path == "/api/run-now":
                    res = app.run_scheduled_rule_once(trigger="manual-rule")
                    res["state"] = app.get_public_state()
                    self._send_json(200, res)
                elif path == "/api/logs/clear":
                    app.clear_logs()
                    self._send_json(200, {"ok": True, "state": app.get_public_state()})
                else:
                    self.send_error(404, "Not Found")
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
<title>OmniPulse 本地 2FA 自动敲门助手</title>
<style>
:root {
  --bg: #0b0f17;
  --surface: #121826;
  --surface-2: #182132;
  --border: rgba(148,163,184,0.16);
  --border-strong: rgba(148,163,184,0.28);
  --text: #e8edf5;
  --muted: #94a3b8;
  --accent: #e2a85c;
  --accent-bg: rgba(226,168,92,0.14);
  --ok: #10b981;
  --ok-bg: rgba(16,185,129,0.14);
  --danger: #f43f5e;
  --danger-bg: rgba(244,63,94,0.14);
  --info: #38bdf8;
  --info-bg: rgba(56,189,248,0.14);
  --warn: #f59e0b;
  --warn-bg: rgba(245,158,11,0.14);
  --radius: 12px;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: radial-gradient(circle at 10% 0%, rgba(226,168,92,0.09), transparent 36%), var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
  line-height: 1.5;
  padding-bottom: 92px;
}
.wrap { max-width: 1020px; margin: 0 auto; padding: 18px 14px 32px; overflow-x: hidden; }
.topbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 14px; }
.brand { display: flex; align-items: center; gap: 12px; min-width: 0; max-width: 100%; }
.brand > div:last-child { min-width: 0; flex: 1; }
.logo { width: 42px; height: 42px; border-radius: 10px; background: linear-gradient(135deg, #e2a85c, #b77729); color: #111; font-weight: 800; display: flex; align-items: center; justify-content: center; flex-shrink: 0; }
.brand h1 { margin: 0; font-size: 17px; line-height: 1.3; word-break: break-word; }
.brand .sub { font-size: 12px; color: var(--muted); display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-top: 4px; max-width: 100%; }
.btn-row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.btn { appearance: none; border: 1px solid var(--border-strong); background: var(--surface-2); color: var(--text); border-radius: 8px; padding: 7px 12px; font-size: 13px; font-weight: 500; cursor: pointer; display: inline-flex; align-items: center; gap: 6px; text-decoration: none; }
.btn:hover:not(:disabled) { border-color: var(--accent); background: #1e293d; }
.btn:disabled { opacity: 0.45; cursor: not-allowed; }
.btn.primary { background: var(--accent); border-color: var(--accent); color: #111317; font-weight: 700; }
.btn.accent { background: var(--accent-bg); border-color: rgba(226,168,92,0.45); color: #f6cf92; }
.btn.ok { background: var(--ok-bg); border-color: rgba(16,185,129,0.45); color: #6ee7b7; }
.btn.danger { background: var(--danger-bg); border-color: rgba(244,63,94,0.45); color: #fda4af; }
.btn.sm { padding: 5px 10px; font-size: 12px; }
.badge { display: inline-flex; align-items: center; gap: 4px; padding: 2px 8px; border-radius: 999px; font-size: 11.5px; font-weight: 600; background: rgba(148,163,184,0.14); color: var(--muted); max-width: 100%; white-space: normal; word-break: break-word; }
.badge.ok { background: var(--ok-bg); color: #6ee7b7; }
.badge.danger { background: var(--danger-bg); color: #fda4af; }
.badge.warn { background: var(--warn-bg); color: #fcd34d; }
.badge.info { background: var(--info-bg); color: #7dd3fc; }
.badge.accent { background: var(--accent-bg); color: #f6cf92; }
.mono { font-family: var(--mono); }
.panel { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); margin-bottom: 14px; overflow: hidden; }
.panel-head { padding: 11px 14px; border-bottom: 1px solid var(--border); display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; background: rgba(255,255,255,0.015); }
.panel-title { font-size: 14px; font-weight: 700; display: flex; align-items: center; gap: 8px; }
.panel-body { padding: 14px; }
.grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; }
.grid-3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; }
.field label { display: block; font-size: 12px; color: var(--muted); margin-bottom: 5px; }
.input, select, textarea { width: 100%; background: var(--bg); border: 1px solid var(--border-strong); color: var(--text); border-radius: 8px; padding: 8px 10px; font-size: 13px; outline: none; }
.input:focus, select:focus, textarea:focus { border-color: var(--accent); }
.totp-box { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 10px 12px; border-radius: 9px; background: var(--bg); border: 1px solid var(--border-strong); }
.totp-code { font-family: var(--mono); font-size: 22px; font-weight: 800; letter-spacing: 0.16em; color: var(--accent); }
.url-card { padding: 10px 12px; border-radius: 9px; background: var(--bg); border: 1px solid var(--border-strong); margin-top: 12px; }
.url-line { font-family: var(--mono); font-size: 12.5px; color: #7dd3fc; word-break: break-all; margin: 4px 0 8px; }
.check-line { display: inline-flex; align-items: center; gap: 8px; font-size: 13px; cursor: pointer; user-select: none; }
.check-line input { width: 16px; height: 16px; accent-color: var(--accent); cursor: pointer; }
.ch-row { display: grid; grid-template-columns: auto 1fr 1.3fr auto auto; gap: 8px; align-items: center; padding: 8px 10px; border-radius: 8px; background: var(--surface-2); border: 1px solid var(--border); margin-bottom: 8px; }
.ip-card { border: 1px solid var(--border); border-left: 3px solid var(--accent); border-radius: 10px; background: var(--surface-2); padding: 11px 13px; display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between; gap: 10px; margin-bottom: 9px; }
.ip-card.selected { border-color: rgba(226,168,92,0.6); background: rgba(226,168,92,0.07); }
.ip-left { display: flex; align-items: flex-start; gap: 10px; flex: 1 1 300px; min-width: 0; }
.ip-cb { width: 18px; height: 18px; margin-top: 3px; accent-color: var(--accent); cursor: pointer; }
.ip-addr { font-family: var(--mono); font-size: 15px; font-weight: 700; word-break: break-all; }
.pills { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-top: 7px; }
.pill { border: 1px solid var(--border-strong); background: var(--bg); color: var(--muted); border-radius: 6px; padding: 3px 8px; font-size: 11.5px; font-family: var(--mono); cursor: pointer; }
.pill.active { border-color: var(--accent); color: #f6cf92; background: var(--accent-bg); font-weight: 600; }
.log-item { padding: 8px 10px; border-bottom: 1px solid var(--border); font-size: 12.5px; display: flex; flex-wrap: wrap; justify-content: space-between; gap: 6px; }
.log-item:last-child { border-bottom: none; }
.muted { color: var(--muted); font-size: 12px; }
.sticky { position: fixed; left: 0; right: 0; bottom: 0; background: rgba(11,15,23,0.94); backdrop-filter: blur(10px); border-top: 1px solid var(--border-strong); padding: 10px 14px; z-index: 40; }
.sticky-in { max-width: 1020px; margin: 0 auto; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; }
.toast-wrap { position: fixed; top: 14px; right: 14px; z-index: 99; display: flex; flex-direction: column; gap: 8px; max-width: 360px; }
.toast { padding: 10px 13px; border-radius: 9px; font-size: 13px; border: 1px solid var(--border-strong); background: #162033; color: var(--text); box-shadow: 0 8px 24px rgba(0,0,0,0.45); }
.toast.ok { border-color: rgba(16,185,129,0.55); background: #0f2922; color: #a7f3d0; }
.toast.err { border-color: rgba(244,63,94,0.55); background: #2c121a; color: #fecdd3; }
.toast.warn { border-color: rgba(245,158,11,0.55); background: #2b210e; color: #fde68a; }
@media (max-width: 700px) {
  .ch-row { grid-template-columns: 1fr; }
}
</style>
</head>
<body>
<div id="toastWrap" class="toast-wrap"></div>
<div class="wrap">
  <div class="topbar">
    <div class="brand">
      <div class="logo">OP</div>
      <div>
        <h1>🔐 OmniPulse 本地 2FA 自动敲门助手</h1>
        <div class="sub">
          <span id="schedBadge" class="badge">⚪ 定时未开启</span>
          <span id="secBackendBadge" class="badge info">🔒 加密存储</span>
          <span class="badge">仅限本机 127.0.0.1</span>
        </div>
      </div>
    </div>
    <div class="btn-row">
      <button type="button" id="btnScanNow" class="btn accent">🔍 立即扫描全部出口</button>
      <button type="button" id="btnRunRuleNow" class="btn ok">⚡ 按定时规则立即执行</button>
    </div>
  </div>

  <!-- 1. 连接与密钥配置 -->
  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">🔑 连接、2FA 密钥与完整链接预览</div>
      <div class="btn-row">
        <button type="button" id="btnSaveAll" class="btn sm primary">💾 保存全部配置</button>
      </div>
    </div>
    <div class="panel-body">
      <div class="grid-2">
        <div class="field">
          <label for="cfgUrl">OmniPulse 敲门地址前缀（可直接粘贴面板完整链接）</label>
          <input id="cfgUrl" class="input mono" placeholder="https://panel.example.com/api/my-knock/">
        </div>
        <div class="field">
          <label for="cfgSecret">2FA 密钥（Base32 或 otpauth://，保存后加密落盘且永不回显明文）</label>
          <div style="display:flex;gap:6px">
            <input id="cfgSecret" type="password" class="input mono" placeholder="留空表示保持已保存密钥不变">
            <button type="button" id="btnClearSecret" class="btn sm danger" title="清空已保存密钥">清空</button>
          </div>
          <div id="secretStatusLine" class="muted" style="margin-top:4px">未配置密钥</div>
        </div>
      </div>

      <div class="grid-2" style="margin-top:12px">
        <div class="totp-box">
          <div>
            <div class="muted">当前实时 6 位 2FA 验证码（用于与手机认证器核对密钥）</div>
            <div id="totpCode" class="totp-code">------</div>
          </div>
          <span id="totpRem" class="badge accent">--s</span>
        </div>
        <div class="grid-3" style="align-items:end">
          <div class="field">
            <label for="cfgMode">白名单类型</label>
            <select id="cfgMode">
              <option value="knock">🔐 动态敲门</option>
              <option value="static">🛡️ 永久静态</option>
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
              <option value="0">永久有效</option>
            </select>
          </div>
          <div class="field">
            <label for="cfgTransport">敲门请求出口</label>
            <select id="cfgTransport">
              <option value="auto">智能（直连失败自动回退代理）</option>
              <option value="direct">强制本机直连</option>
              <option value="system">强制系统代理</option>
            </select>
          </div>
        </div>
      </div>

      <div class="grid-3" style="margin-top:12px">
        <div class="field">
          <label for="cfgV6Gran">IPv6 默认放行粒度</label>
          <select id="cfgV6Gran">
            <option value="64">/64 前缀（推荐家宽）</option>
            <option value="56">/56 前缀（宽范围家宽）</option>
            <option value="host">单 IP (/128)</option>
          </select>
        </div>
        <div class="field">
          <label for="cfgV4Gran">IPv4 默认放行粒度</label>
          <select id="cfgV4Gran">
            <option value="host">单 IP (/32，推荐)</option>
            <option value="24">/24 网段</option>
          </select>
        </div>
        <div class="field">
          <label for="cfgRemark">自定义备注（可选）</label>
          <input id="cfgRemark" class="input" placeholder="留空自动标注通道与地区">
        </div>
      </div>

      <div style="margin-top:10px">
        <label class="check-line">
          <input type="checkbox" id="cfgUnban" checked>
          <span>🔓 加白同时自动移出 OmniPulse 全局黑名单（秒级全网解封）</span>
        </label>
      </div>

      <div class="url-card">
        <div class="muted">🔗 完整敲门链接预览（包含完整路径与当前参数）</div>
        <div id="fullUrlPreview" class="url-line">请先填写上方敲门地址并保存</div>
        <div class="btn-row">
          <button type="button" id="btnCopyTemplateUrl" class="btn sm">📋 复制模板完整链接</button>
          <button type="button" id="btnCopyLiveUrl" class="btn sm accent">⚡ 复制此刻实时有效链接</button>
          <a id="btnOpenWorkbench" class="btn sm ok" href="#" target="_blank" rel="noopener noreferrer" style="display:none">🌐 打开网页扫描工作台</a>
        </div>
      </div>
    </div>
  </div>

  <!-- 2. 多通道探测 & 手动勾选 -->
  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📡 探测通道与出口扫描 <span id="scanCountBadge" class="badge accent">0 个 IP</span></div>
      <div class="btn-row">
        <button type="button" id="btnAddChannel" class="btn sm">＋ 新增自定义代理通道</button>
        <button type="button" id="btnSelectAll" class="btn sm accent">全选</button>
        <button type="button" id="btnSelectClear" class="btn sm">清空勾选</button>
      </div>
    </div>
    <div class="panel-body">
      <div class="muted" style="margin-bottom:8px">
        勾选「扫描」控制手动扫描范围；勾选「定时」控制后台定时自动提交哪些通道的 IP。自定义通道支持 <code class="mono">http://127.0.0.1:端口</code> 或 <code class="mono">socks5://127.0.0.1:端口</code>（纯匿名只读探测，不碰任何系统配置）。
      </div>
      <div id="channelList"></div>
      <div style="margin-top:12px;border-top:1px solid var(--border);padding-top:12px">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
          <strong style="font-size:13.5px">扫描到的不重复公网出口 IP</strong>
          <span id="scanTimeLabel" class="muted">尚未扫描</span>
        </div>
        <div id="scanResults"><div class="muted" style="text-align:center;padding:18px">点击右上角「🔍 立即扫描全部出口」即可扫出本机真实 IPv4/IPv6 与各代理/住宅出口</div></div>
      </div>
    </div>
  </div>

  <!-- 3. 定时自动执行规则 -->
  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">⏰ 定时自动执行规则</div>
      <label class="check-line">
        <input type="checkbox" id="cfgSchedOn">
        <strong>开启后台定时自动运行</strong>
      </label>
    </div>
    <div class="panel-body">
      <div class="grid-3" style="align-items:end">
        <div class="field">
          <label for="cfgInterval">执行间隔（小时，支持小数如 0.5 = 30 分钟）</label>
          <input id="cfgInterval" type="number" step="0.5" min="0.1" max="720" class="input mono" value="6">
        </div>
        <div class="field">
          <label>快捷周期</label>
          <div class="btn-row">
            <button type="button" class="btn sm" data-set-hrs="1">1h</button>
            <button type="button" class="btn sm" data-set-hrs="3">3h</button>
            <button type="button" class="btn sm" data-set-hrs="6">6h</button>
            <button type="button" class="btn sm" data-set-hrs="12">12h</button>
            <button type="button" class="btn sm" data-set-hrs="24">24h</button>
          </div>
        </div>
        <div class="field">
          <label>定时提交协议栈</label>
          <div class="btn-row" style="padding:6px 0">
            <label class="check-line"><input type="checkbox" id="cfgAutoV4" checked><span>IPv4</span></label>
            <label class="check-line"><input type="checkbox" id="cfgAutoV6" checked><span>IPv6</span></label>
          </div>
        </div>
      </div>
      <div style="margin-top:10px">
        <label class="check-line">
          <input type="checkbox" id="cfgOnlyChange">
          <span>仅当扫出的 IP 列表与上次成功提交不同时才发请求（关闭则每次定时强制续期刷新）</span>
        </label>
      </div>
      <div class="field" style="margin-top:10px">
        <label for="cfgExtra">额外固定附加 IP/网段（可选，逗号或换行分隔，定时执行时会一并提交）</label>
        <textarea id="cfgExtra" rows="2" class="mono" placeholder="例：2001:db8:abcd:100::/56, 203.0.113.10"></textarea>
      </div>
    </div>
  </div>

  <!-- 4. 执行记录 -->
  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📜 最近执行日志（已自动脱敏，不记录密钥与 2FA 码）</div>
      <button type="button" id="btnClearLogs" class="btn sm">清空日志</button>
    </div>
    <div class="panel-body" style="padding:4px 14px">
      <div id="logList"><div class="muted" style="text-align:center;padding:16px">暂无执行记录</div></div>
    </div>
  </div>
</div>

<div class="sticky">
  <div class="sticky-in">
    <div style="font-size:13px">
      已勾选 <strong id="selCnt" style="color:var(--accent)">0</strong> 项
      <span id="selPreview" class="muted" style="margin-left:6px">手动勾选上方扫描结果后点击提交，或直接点单卡按钮</span>
    </div>
    <div class="btn-row">
      <button type="button" id="btnSaveAllBottom" class="btn">💾 保存配置</button>
      <button type="button" id="btnApplySelected" class="btn primary" disabled>✅ 提交勾选 IP 到 OmniPulse</button>
    </div>
  </div>
</div>

<script>
(() => {
  const BOOT = __HELPER_BOOT_JSON__;
  let appState = null;
  let channelsDraft = [];
  const selectedMap = new Map(); // ip -> { checked, cidr, item }

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
      .replace(/"/g,'&quot;').replace(/'/g,'&#39;');
  }
  function toast(msg, kind = 'info') {
    const box = document.getElementById('toastWrap');
    const el = document.createElement('div');
    el.className = 'toast ' + kind;
    el.textContent = msg;
    box.appendChild(el);
    setTimeout(() => { el.style.opacity = '0'; setTimeout(() => el.remove(), 220); }, 3600);
  }
  async function api(path, method = 'GET', body = null) {
    const opts = {
      method,
      cache: 'no-store',
      headers: { 'X-Local-Token': BOOT.csrf },
    };
    if (body !== null) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(path, opts);
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || ('HTTP ' + resp.status));
    return data;
  }
  function fmtSec(sec) {
    const s = Math.max(0, Math.floor(sec));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const r = s % 60;
    return [h, m, r].map(n => String(n).padStart(2, '0')).join(':');
  }
  function defaultCidrForItem(it) {
    const cfg = (appState && appState.config) || {};
    const sug = it.suggested_cidrs || [it.ip];
    if (it.family === 'v6') {
      if (cfg.v6_granularity === '56' && sug[2]) return sug[2];
      if (cfg.v6_granularity === '64' && sug[1]) return sug[1];
      return sug[0];
    }
    if (cfg.v4_granularity === '24' && sug[1]) return sug[1];
    return sug[0];
  }

  function renderChannels() {
    const host = document.getElementById('channelList');
    const sysInfo = (appState && appState.system_proxy_detected) ? ('已检测: ' + appState.system_proxy_detected) : '未检测到系统环境变量代理';
    host.innerHTML = channelsDraft.map((ch, idx) => {
      const isBuiltin = ch.kind === 'direct' || ch.kind === 'system';
      const proxyField = ch.kind === 'direct'
        ? '<span class="muted">强制绕过代理直连网卡</span>'
        : (ch.kind === 'system'
            ? '<span class="muted mono">' + esc(sysInfo) + '</span>'
            : '<input class="input mono ch-proxy" data-idx="' + idx + '" value="' + esc(ch.proxy_url || '') + '" placeholder="http://127.0.0.1:7890 或 socks5://127.0.0.1:1080">');
      return '<div class="ch-row">' +
        '<div style="display:flex;gap:10px;align-items:center">' +
          '<label class="check-line" title="手动扫描时启用"><input type="checkbox" class="ch-en" data-idx="' + idx + '" ' + (ch.enabled ? 'checked' : '') + '><span class="muted">扫描</span></label>' +
          '<label class="check-line" title="定时自动执行时包含"><input type="checkbox" class="ch-auto" data-idx="' + idx + '" ' + (ch.auto_include ? 'checked' : '') + '><span class="muted">定时</span></label>' +
        '</div>' +
        '<input class="input ch-name" data-idx="' + idx + '" value="' + esc(ch.name) + '" ' + (isBuiltin ? 'readonly style="opacity:.85"' : '') + '>' +
        proxyField +
        '<span class="badge">' + (ch.kind === 'direct' ? '直连' : (ch.kind === 'system' ? '系统代理' : '自定义')) + '</span>' +
        (isBuiltin ? '<span></span>' : '<button type="button" class="btn sm danger ch-del" data-idx="' + idx + '">删</button>') +
      '</div>';
    }).join('');

    host.querySelectorAll('.ch-en').forEach(el => el.onchange = () => { channelsDraft[Number(el.dataset.idx)].enabled = el.checked; });
    host.querySelectorAll('.ch-auto').forEach(el => el.onchange = () => { channelsDraft[Number(el.dataset.idx)].auto_include = el.checked; });
    host.querySelectorAll('.ch-name').forEach(el => el.oninput = () => { channelsDraft[Number(el.dataset.idx)].name = el.value; });
    host.querySelectorAll('.ch-proxy').forEach(el => el.oninput = () => { channelsDraft[Number(el.dataset.idx)].proxy_url = el.value; });
    host.querySelectorAll('.ch-del').forEach(el => el.onclick = () => { channelsDraft.splice(Number(el.dataset.idx), 1); renderChannels(); renderTransportOptions(); });
  }

  function renderTransportOptions() {
    const sel = document.getElementById('cfgTransport');
    const cur = (appState && appState.config && appState.config.knock_transport) || sel.value || 'auto';
    let opts = '<option value="auto">智能（直连失败自动回退代理）</option>' +
      '<option value="direct">强制本机直连</option>' +
      '<option value="system">强制系统代理</option>';
    channelsDraft.filter(c => c.kind === 'custom').forEach(c => {
      opts += '<option value="' + esc(c.id) + '">走自定义代理：' + esc(c.name) + '</option>';
    });
    sel.innerHTML = opts;
    sel.value = cur;
  }

  function renderScanResults() {
    const scan = (appState && appState.last_scan) || { items: [] };
    const items = Array.isArray(scan.items) ? scan.items : [];
    document.getElementById('scanCountBadge').textContent = items.length + ' 个 IP';
    document.getElementById('scanTimeLabel').textContent = scan.scanned_at ? ('上次扫描：' + scan.scanned_at) : '尚未扫描';

    const host = document.getElementById('scanResults');
    if (!items.length) {
      host.innerHTML = '<div class="muted" style="text-align:center;padding:18px">点击右上角「🔍 立即扫描全部出口」即可扫出本机真实 IPv4/IPv6 与各代理/住宅出口</div>';
      updateSticky();
      return;
    }

    // Sync map
    const currentSet = new Set(items.map(x => x.ip));
    for (const k of Array.from(selectedMap.keys())) {
      if (!currentSet.has(k)) selectedMap.delete(k);
    }
    items.forEach(it => {
      if (!selectedMap.has(it.ip)) {
        selectedMap.set(it.ip, { checked: false, cidr: defaultCidrForItem(it), item: it });
      } else {
        selectedMap.get(it.ip).item = it;
      }
    });

    host.innerHTML = items.map(it => {
      const st = selectedMap.get(it.ip);
      const pills = (it.suggested_cidrs || [it.ip]).map(c => {
        const label = c.includes('/') ? ('/' + c.split('/')[1] + ' 段') : (it.family === 'v6' ? '单 IP (/128)' : '单 IP (/32)');
        return '<button type="button" class="pill ' + (st.cidr === c ? 'active' : '') + '" data-pick="' + esc(it.ip) + '" data-cidr="' + esc(c) + '">' + esc(label) + '</button>';
      }).join('');
      const chBadges = (it.channel_names || []).map(n => '<span class="badge ' + (n.includes('直连') ? 'ok' : 'info') + '">' + esc(n) + '</span>').join(' ');
      return '<div class="ip-card ' + (st.checked ? 'selected' : '') + '">' +
        '<div class="ip-left">' +
          '<input type="checkbox" class="ip-cb" data-cb="' + esc(it.ip) + '" ' + (st.checked ? 'checked' : '') + '>' +
          '<div style="min-width:0;flex:1">' +
            '<div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center">' +
              '<span class="ip-addr">' + esc(it.ip) + '</span>' +
              '<span class="badge">' + (it.family === 'v6' ? 'IPv6' : 'IPv4') + '</span>' +
              chBadges +
              (it.geo ? '<span class="badge">📍 ' + esc(it.geo) + '</span>' : '') +
            '</div>' +
            '<div class="pills"><span class="muted">放行范围：</span>' + pills + (st.cidr.includes('/') ? '<span class="muted mono" style="color:var(--accent)">→ ' + esc(st.cidr) + '</span>' : '') + '</div>' +
          '</div>' +
        '</div>' +
        '<button type="button" class="btn sm primary" data-send-one="' + esc(it.ip) + '">＋ 立即加白</button>' +
      '</div>';
    }).join('');

    host.querySelectorAll('[data-cb]').forEach(cb => cb.onchange = () => {
      selectedMap.get(cb.dataset.cb).checked = cb.checked;
      renderScanResults();
    });
    host.querySelectorAll('[data-pick]').forEach(btn => btn.onclick = () => {
      selectedMap.get(btn.dataset.pick).cidr = btn.dataset.cidr;
      renderScanResults();
    });
    host.querySelectorAll('[data-send-one]').forEach(btn => btn.onclick = async () => {
      const st = selectedMap.get(btn.dataset.sendOne);
      btn.disabled = true;
      try {
        const rem = (document.getElementById('cfgRemark').value.trim()) || ('本地助手: ' + (st.item.channel_names || []).join('+'));
        const res = await api('/api/apply', 'POST', { items: [{ cidr: st.cidr, remark: rem }] });
        applyState(res.state, false);
        toast(res.ok ? ('✅ ' + res.detail) : ('❌ ' + res.error), res.ok ? 'ok' : 'err');
      } catch (e) { toast(e.message, 'err'); }
      finally { btn.disabled = false; }
    });
    updateSticky();
  }

  function updateSticky() {
    const sel = Array.from(selectedMap.values()).filter(x => x.checked);
    document.getElementById('selCnt').textContent = String(sel.length);
    document.getElementById('btnApplySelected').disabled = sel.length === 0;
    document.getElementById('selPreview').textContent = sel.length ? ('目标：' + sel.map(x => x.cidr).join(', ')) : '手动勾选上方扫描结果后点击提交，或直接点单卡按钮';
  }

  function renderLogs() {
    const logs = (appState && appState.logs) || [];
    const host = document.getElementById('logList');
    if (!logs.length) {
      host.innerHTML = '<div class="muted" style="text-align:center;padding:16px">暂无执行记录</div>';
      return;
    }
    host.innerHTML = logs.map(l =>
      '<div class="log-item">' +
        '<div><span class="badge ' + (l.ok ? 'ok' : 'danger') + '">' + (l.ok ? '成功' : '失败') + '</span> ' +
        '<span class="badge">' + esc(l.trigger) + '</span> ' +
        '<span class="mono" style="font-size:12px">' + esc((l.cidrs || []).join(', ') || '-') + '</span>' +
        '<div class="muted" style="margin-top:2px">' + esc(l.detail) + '</div></div>' +
        '<div class="muted mono">' + esc(l.ts) + ' (' + (l.duration_ms || 0) + 'ms)</div>' +
      '</div>'
    ).join('');
  }

  function applyState(st, overwriteInputs = true) {
    if (!st) return;
    appState = st;
    const c = st.config || {};
    document.getElementById('secBackendBadge').textContent = '🔒 ' + (st.storage_backend || '本地加密');
    document.getElementById('totpCode').textContent = st.totp_preview || '------';
    document.getElementById('totpRem').textContent = st.totp_preview ? (st.totp_remaining + 's') : '--s';
    document.getElementById('secretStatusLine').innerHTML = c.has_secret
      ? '<span style="color:#6ee7b7">🔒 已加密保存（尾号 ' + esc(c.secret_masked) + '），密钥文件位于 ' + esc(st.data_dir) + '</span>'
      : '<span style="color:#fcd34d">⚠️ 尚未配置 2FA 密钥</span>';

    const sb = document.getElementById('schedBadge');
    if (c.schedule_enabled) {
      sb.className = 'badge ok';
      sb.textContent = '🟢 定时运行中 · 距下次 ' + fmtSec(st.next_run_in_sec || 0);
    } else {
      sb.className = 'badge';
      sb.textContent = '⚪ 定时未开启';
    }

    document.getElementById('fullUrlPreview').textContent = st.live_url || st.template_url || '请先填写上方敲门地址并保存';
    const wbLink = document.getElementById('btnOpenWorkbench');
    if (st.workbench_live_url) {
      wbLink.href = st.workbench_live_url;
      wbLink.style.display = '';
    } else {
      wbLink.style.display = 'none';
    }

    if (overwriteInputs) {
      document.getElementById('cfgUrl').value = c.knock_base_url ? (c.knock_base_url + '/') : '';
      document.getElementById('cfgMode').value = c.mode || 'knock';
      document.getElementById('cfgTTL').value = String(c.ttl_hours != null ? c.ttl_hours : -1);
      document.getElementById('cfgV4Gran').value = c.v4_granularity || 'host';
      document.getElementById('cfgV6Gran').value = c.v6_granularity || '64';
      document.getElementById('cfgRemark').value = c.remark || '';
      document.getElementById('cfgUnban').checked = c.unban !== false;
      document.getElementById('cfgSchedOn').checked = !!c.schedule_enabled;
      document.getElementById('cfgInterval').value = String(c.interval_hours || 6);
      document.getElementById('cfgOnlyChange').checked = !!c.only_on_change;
      document.getElementById('cfgAutoV4').checked = c.auto_include_v4 !== false;
      document.getElementById('cfgAutoV6').checked = c.auto_include_v6 !== false;
      document.getElementById('cfgExtra').value = (c.extra_cidrs || []).join('\n');
      channelsDraft = JSON.parse(JSON.stringify(c.channels || []));
      renderChannels();
      renderTransportOptions();
    }
    renderScanResults();
    renderLogs();
  }

  async function saveConfig(clearSecret = false, silent = false) {
    const payload = {
      knock_base_url: document.getElementById('cfgUrl').value.trim(),
      mode: document.getElementById('cfgMode').value,
      ttl_hours: Number(document.getElementById('cfgTTL').value),
      v4_granularity: document.getElementById('cfgV4Gran').value,
      v6_granularity: document.getElementById('cfgV6Gran').value,
      remark: document.getElementById('cfgRemark').value.trim(),
      unban: document.getElementById('cfgUnban').checked,
      knock_transport: document.getElementById('cfgTransport').value,
      channels: channelsDraft,
      schedule_enabled: document.getElementById('cfgSchedOn').checked,
      interval_hours: Number(document.getElementById('cfgInterval').value || 6),
      only_on_change: document.getElementById('cfgOnlyChange').checked,
      auto_include_v4: document.getElementById('cfgAutoV4').checked,
      auto_include_v6: document.getElementById('cfgAutoV6').checked,
      extra_cidrs: document.getElementById('cfgExtra').value,
    };
    const secInput = document.getElementById('cfgSecret').value.trim();
    if (clearSecret) payload.clear_secret = true;
    else if (secInput) payload.totp_secret = secInput;

    const res = await api('/api/config', 'POST', payload);
    document.getElementById('cfgSecret').value = '';
    applyState(res.state, true);
    if (!silent) {
      toast(clearSecret ? '已清空本地加密密钥' : '✅ 配置与加密密钥已安全保存', 'ok');
    }
  }

  // Event bindings
  document.getElementById('btnSaveAll').onclick = () => saveConfig(false).catch(e => toast(e.message, 'err'));
  document.getElementById('btnSaveAllBottom').onclick = () => saveConfig(false).catch(e => toast(e.message, 'err'));
  document.getElementById('btnClearSecret').onclick = () => saveConfig(true).catch(e => toast(e.message, 'err'));

  document.getElementById('btnAddChannel').onclick = () => {
    channelsDraft.push({
      id: 'proxy_' + Math.random().toString(36).slice(2, 7),
      name: '自定义代理 / 住宅节点',
      kind: 'custom',
      proxy_url: 'http://127.0.0.1:7890',
      enabled: true,
      auto_include: false,
    });
    renderChannels();
    renderTransportOptions();
  };

  document.getElementById('btnScanNow').onclick = async () => {
    const btn = document.getElementById('btnScanNow');
    btn.disabled = true;
    btn.textContent = '⏳ 正在并发扫描全部通道…';
    try {
      await saveConfig(false, true);
      const res = await api('/api/scan', 'POST', {});
      applyState(res.state, false);
      toast('📡 扫描完成，共发现 ' + (res.scan.items || []).length + ' 个不重复公网出口 IP', 'ok');
    } catch (e) { toast(e.message, 'err'); }
    finally { btn.disabled = false; btn.textContent = '🔍 立即扫描全部出口'; }
  };

  document.getElementById('btnRunRuleNow').onclick = async () => {
    const btn = document.getElementById('btnRunRuleNow');
    btn.disabled = true;
    btn.textContent = '⏳ 正在按规则扫描并加白…';
    try {
      await saveConfig(false, true);
      const res = await api('/api/run-now', 'POST', {});
      applyState(res.state, false);
      toast(res.ok ? ('✅ ' + res.detail) : ('❌ ' + res.error), res.ok ? 'ok' : 'err');
    } catch (e) { toast(e.message, 'err'); }
    finally { btn.disabled = false; btn.textContent = '⚡ 按定时规则立即执行'; }
  };

  document.getElementById('btnApplySelected').onclick = async () => {
    const sel = Array.from(selectedMap.values()).filter(x => x.checked);
    if (!sel.length) return;
    const btn = document.getElementById('btnApplySelected');
    btn.disabled = true;
    try {
      const defaultRem = document.getElementById('cfgRemark').value.trim();
      const items = sel.map(s => ({ cidr: s.cidr, remark: defaultRem || ('本地助手: ' + (s.item.channel_names || []).join('+')) }));
      const res = await api('/api/apply', 'POST', { items });
      applyState(res.state, false);
      if (res.ok) {
        sel.forEach(s => { s.checked = false; });
        renderScanResults();
        toast('✅ ' + res.detail, 'ok');
      } else {
        toast('❌ ' + res.error, 'err');
      }
    } catch (e) { toast(e.message, 'err'); }
    finally { updateSticky(); }
  };

  document.getElementById('btnSelectAll').onclick = () => {
    selectedMap.forEach(v => { v.checked = true; });
    renderScanResults();
  };
  document.getElementById('btnSelectClear').onclick = () => {
    selectedMap.forEach(v => { v.checked = false; });
    renderScanResults();
  };
  document.querySelectorAll('[data-set-hrs]').forEach(btn => btn.onclick = () => {
    document.getElementById('cfgInterval').value = btn.dataset.setHrs;
  });
  document.getElementById('btnCopyTemplateUrl').onclick = async () => {
    const u = appState && appState.template_url;
    if (!u) return toast('请先配置敲门地址并保存', 'warn');
    try { await navigator.clipboard.writeText(u); toast('已复制模板完整链接', 'ok'); } catch { toast(u, 'info'); }
  };
  document.getElementById('btnCopyLiveUrl').onclick = async () => {
    const u = appState && appState.live_url;
    if (!u) return toast('请先配置敲门地址与 2FA 密钥并保存', 'warn');
    try { await navigator.clipboard.writeText(u); toast('已复制当前实时有效链接（30 秒内有效）', 'ok'); } catch { toast(u, 'info'); }
  };
  document.getElementById('btnClearLogs').onclick = async () => {
    try { const r = await api('/api/logs/clear', 'POST', {}); applyState(r.state, false); toast('已清空日志', 'ok'); }
    catch (e) { toast(e.message, 'err'); }
  };

  async function refreshTick() {
    try {
      const st = await api('/api/state');
      applyState(st, false);
    } catch {}
  }

  api('/api/state').then(st => applyState(st, true)).catch(e => toast(e.message, 'err'));
  setInterval(refreshTick, 2000);
})();
</script>
</body>
</html>
"""


def main():
    parser = argparse.ArgumentParser(description="OmniPulse Local 2FA Knock Helper (Win / Linux / Termux)")
    parser.add_argument("--host", default=DEFAULT_HOST, help="仅建议监听 127.0.0.1（默认）")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"本地 Web 端口（默认 {DEFAULT_PORT}）")
    parser.add_argument("--data-dir", default=os.path.join("~", ".omnipulse-knock"), help="加密配置与日志保存目录")
    parser.add_argument("--no-browser", action="store_true", help="启动时不自动打开浏览器（适合 Linux/Termux 后台运行）")
    parser.add_argument("--run-once", action="store_true", help="无界面模式：按已保存的定时规则立即执行一次并退出")
    args = parser.parse_args()

    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("安全警告：为保护本地 2FA 密钥，强制仅允许监听本机回环地址 (127.0.0.1)。", file=sys.stderr)
        sys.exit(2)

    app = KnockHelperApp(data_dir=args.data_dir, bind_host=args.host, bind_port=args.port)

    if args.run_once:
        res = app.run_scheduled_rule_once(trigger="cli-run-once")
        print(json.dumps(res, ensure_ascii=False, indent=2))
        sys.exit(0 if res.get("ok") else 1)

    app.start_scheduler()
    handler_cls = build_http_handler(app)
    httpd = ThreadingHTTPServer((args.host, args.port), handler_cls)
    url = f"http://{args.host}:{args.port}"
    print(f"============================================================")
    print(f" OmniPulse 本地 2FA 自动敲门助手 v{APP_VERSION}")
    print(f" 访问地址 : {url}")
    print(f" 密钥存储 : {app.secret_box.storage_backend_label()}")
    print(f" 数据目录 : {app.data_dir}")
    print(f" 按 Ctrl+C 退出")
    print(f"============================================================")

    if not args.no_browser and sys.platform in ("win32", "darwin"):
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n正在退出...")
    finally:
        app.stop()
        httpd.server_close()


if __name__ == "__main__":
    main()
