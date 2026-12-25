"""Unit & integration security/regression tests for internal/drive/assets/server.py."""

from __future__ import annotations

import base64
import http.client
import importlib.util
import io
import json
import os
import stat
import tarfile
import threading
import urllib.parse
import zipfile
from pathlib import Path

import pytest

SERVER_PATH = Path(__file__).resolve().parents[1] / "internal" / "drive" / "assets" / "server.py"


def load_drive_server_module():
    spec = importlib.util.spec_from_file_location("omnipulse_drive_server", SERVER_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture()
def drive_env(tmp_path):
    """Spin up an isolated ThreadedHTTPServer instance on an ephemeral loopback port."""
    mod = load_drive_server_module()
    root_dir = tmp_path / "root"
    root_dir.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    secret_file = outside_dir / "secret.txt"
    secret_file.write_text("TOP_SECRET_OUTSIDE", encoding="utf-8")

    mod.ROOT_DIR = os.path.realpath(str(root_dir))
    mod.STATE_FILE = str(tmp_path / "filemanager_state.json")
    mod.AUTH_FILE = str(tmp_path / "filemanager_auth.json")
    mod.AUTH_CRED = "admin:TestPass123!"
    mod.TRUSTED_PROXIES = set()
    mod.SESSIONS.clear()
    mod._login_attempts.clear()
    mod.UPLOAD_TASKS.clear()
    mod.REMOTE_TASKS.clear()

    srv = mod.ThreadedHTTPServer(("127.0.0.1", 0), mod.FileManagerHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    try:
        yield {
            "mod": mod,
            "srv": srv,
            "port": port,
            "root": root_dir,
            "outside": outside_dir,
            "secret": secret_file,
        }
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=3)


def http_req(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    json_body: dict | None = None,
):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    hdrs = dict(headers or {})
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    if body is not None:
        hdrs.setdefault("Content-Length", str(len(body)))
    else:
        hdrs.setdefault("Content-Length", "0")
    try:
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, dict(resp.getheaders()), data
    finally:
        conn.close()


def basic_headers(user: str = "admin", pwd: str = "TestPass123!") -> dict[str, str]:
    tok = base64.b64encode(f"{user}:{pwd}".encode()).decode()
    return {"Authorization": f"Basic {tok}"}


def login_session_cookie(port: int) -> str:
    st, hdrs, _ = http_req(
        port,
        "POST",
        "/api/auth/login",
        json_body={"username": "admin", "password": "TestPass123!"},
    )
    assert st == 200
    sc = hdrs.get("Set-Cookie") or hdrs.get("set-cookie") or ""
    assert "fm_session=" in sc
    return sc.split(";", 1)[0]


# ---- 1. Pure path/archive/SSRF unit tests ----


def test_safe_join_blocks_traversal_and_symlink_escape(drive_env):
    mod = drive_env["mod"]
    root = drive_env["root"]
    secret = drive_env["secret"]

    assert mod.safe_join(str(root), "/../outside/secret.txt") is None
    assert mod.safe_join(str(root), "a/../../outside/secret.txt") is None
    assert mod.safe_join(str(root), "..\\outside\\secret.txt") is None

    link = root / "escape_link"
    link.symlink_to(secret)
    assert mod.safe_join(str(root), "/escape_link") is None

    ok_file = root / "hello.txt"
    ok_file.write_text("hi", encoding="utf-8")
    assert mod.safe_join(str(root), "/hello.txt") == os.path.realpath(str(ok_file))


def test_extract_zip_blocks_zip_slip_symlinks_and_bomb_limit(drive_env, monkeypatch):
    mod = drive_env["mod"]
    root = drive_env["root"]
    dest = root / "out"
    dest.mkdir()

    # 1. Zip-Slip path traversal must fail
    zslip = root / "slip.zip"
    with zipfile.ZipFile(zslip, "w") as zf:
        zf.writestr("../../pwn.txt", "evil")
    with pytest.raises(ValueError):
        mod.extract_zip_archive(str(zslip), str(dest))
    assert not (root.parent / "pwn.txt").exists()

    # 2. ZIP symlink member must be skipped safely
    zsym = root / "sym.zip"
    with zipfile.ZipFile(zsym, "w") as zf:
        zi = zipfile.ZipInfo("evil_link")
        zi.create_system = 3
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, str(drive_env["secret"]))
        zf.writestr("normal.txt", "ok-data")
    cnt = mod.extract_zip_archive(str(zsym), str(dest))
    assert cnt == 1
    assert not (dest / "evil_link").exists()
    assert not (dest / "evil_link").is_symlink()
    assert (dest / "normal.txt").read_text() == "ok-data"

    # 3. Decompression size bomb limit must trigger ValueError
    monkeypatch.setattr(mod, "MAX_EXTRACT_SIZE", 128)
    zbomb = root / "bomb.zip"
    with zipfile.ZipFile(zbomb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.txt", "A" * 4096)
    with pytest.raises(ValueError, match="上限"):
        mod.extract_zip_archive(str(zbomb), str(dest))


def test_extract_tar_skips_symlinks_and_blocks_traversal(drive_env):
    mod = drive_env["mod"]
    root = drive_env["root"]
    dest = root / "tar_out"
    dest.mkdir()

    tar_path = root / "evil.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        sym = tarfile.TarInfo("sym_link")
        sym.type = tarfile.SYMTYPE
        sym.linkname = str(drive_env["secret"])
        tf.addfile(sym)

        reg = tarfile.TarInfo("safe.txt")
        payload = b"hello-tar"
        reg.size = len(payload)
        tf.addfile(reg, io.BytesIO(payload))

    count = mod.extract_archive(str(tar_path), str(dest))
    assert count == 1
    assert not (dest / "sym_link").exists()
    assert (dest / "safe.txt").read_bytes() == b"hello-tar"


def test_validate_remote_url_blocks_private_and_metadata(drive_env):
    mod = drive_env["mod"]
    for bad in [
        "http://127.0.0.1:8080/a",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/secret",
        "file:///etc/passwd",
        "http://user:pass@example.com/a",
    ]:
        ok, _ = mod.validate_remote_url(bad)
        assert not ok, f"Expected SSRF URL {bad} to be rejected"


# ---- 2. HTTP Auth, CSRF & Rate-Limit tests ----


def test_auth_required_and_csrf_protection_including_auth_mutations(drive_env):
    port = drive_env["port"]

    # Unauthenticated API call rejected
    st, _, _ = http_req(port, "GET", "/api/list?path=/")
    assert st == 401

    # Login succeeds and issues session cookie
    cookie = login_session_cookie(port)
    st, _, body = http_req(port, "GET", "/api/list?path=/", headers={"Cookie": cookie})
    assert st == 200
    assert "items" in json.loads(body)

    # Cross-origin POST to /api/mkdir rejected by CSRF check
    st, _, _ = http_req(
        port,
        "POST",
        "/api/mkdir",
        headers={"Cookie": cookie, "Origin": "https://evil.example.org"},
        json_body={"path": "/", "name": "evil"},
    )
    assert st == 403

    # Cross-origin POST to /api/auth/logout & /api/auth/change-account also rejected by CSRF check
    st, _, _ = http_req(
        port,
        "POST",
        "/api/auth/logout",
        headers={"Cookie": cookie, "Origin": "https://evil.example.org"},
    )
    assert st == 403

    st, _, _ = http_req(
        port,
        "POST",
        "/api/auth/change-account",
        headers={"Cookie": cookie, "Origin": "https://evil.example.org"},
        json_body={"oldPassword": "TestPass123!", "newPassword": "NewPassword99!"},
    )
    assert st == 403

    # Same-origin (case-insensitive Host match) succeeds
    st, _, _ = http_req(
        port,
        "POST",
        "/api/mkdir",
        headers={"Cookie": cookie, "Host": f"127.0.0.1:{port}", "Origin": f"http://127.0.0.1:{port}"},
        json_body={"path": "/", "name": "okdir"},
    )
    assert st == 200


def test_login_and_basic_auth_rate_limiting_ignores_spoofed_xff(drive_env):
    port = drive_env["port"]
    for i in range(5):
        st, _, _ = http_req(
            port,
            "POST",
            "/api/auth/login",
            headers={"X-Forwarded-For": f"198.51.100.{i + 1}"},
            json_body={"username": "admin", "password": "wrong"},
        )
        assert st == 401

    # 6th attempt even with a new spoofed X-Forwarded-For must be rate-limited (429)
    st, _, _ = http_req(
        port,
        "POST",
        "/api/auth/login",
        headers={"X-Forwarded-For": "203.0.113.99"},
        json_body={"username": "admin", "password": "TestPass123!"},
    )
    assert st == 429


# ---- 3. Stored XSS sandboxed CSP tests ----


def test_inline_html_svg_and_archive_entry_have_sandbox_csp(drive_env):
    port = drive_env["port"]
    root = drive_env["root"]
    hdrs = basic_headers()

    (root / "xss.html").write_text("<script>alert(1)</script>", encoding="utf-8")
    (root / "xss.svg").write_text("<svg onload='alert(1)'/>", encoding="utf-8")
    (root / "note.txt").write_text("plain text", encoding="utf-8")

    zpath = root / "bundle.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("inner.html", "<script>alert(2)</script>")

    st, h_html, _ = http_req(port, "GET", "/api/download?path=/xss.html&inline=1", headers=hdrs)
    assert st == 200
    assert "sandbox" in (h_html.get("Content-Security-Policy") or "")

    st, h_svg, _ = http_req(port, "GET", "/api/download?path=/xss.svg&preview=1", headers=hdrs)
    assert st == 200
    assert "sandbox" in (h_svg.get("Content-Security-Policy") or "")

    st, h_txt, _ = http_req(port, "GET", "/api/download?path=/note.txt&preview=1", headers=hdrs)
    assert st == 200
    assert "sandbox" not in (h_txt.get("Content-Security-Policy") or "")

    st, h_arc, _ = http_req(
        port,
        "GET",
        "/api/archive-entry?path=/bundle.zip&entry=inner.html&inline=1",
        headers=hdrs,
    )
    assert st == 200
    assert "sandbox" in (h_arc.get("Content-Security-Policy") or "")


# ---- 4. Copy / Move / Rename / Trash / Pinned / SpeedFile security tests ----


def test_copy_move_block_root_trash_self_descendant_and_symlink_exfil(drive_env):
    port = drive_env["port"]
    root = drive_env["root"]
    hdrs = basic_headers()

    src_dir = root / "folderA"
    sub_dir = src_dir / "nested"
    sub_dir.mkdir(parents=True)
    (src_dir / "ok.txt").write_text("safe-content", encoding="utf-8")
    # Symlink inside folderA pointing outside ROOT_DIR
    (src_dir / "leak.txt").symlink_to(drive_env["secret"])

    dst_dir = root / "destDir"
    dst_dir.mkdir()

    # Copy folderA into its own subdirectory must fail (207 with error)
    st, _, body = http_req(
        port,
        "POST",
        "/api/copy",
        headers=hdrs,
        json_body={"sources": ["/folderA"], "dest": "/folderA/nested"},
    )
    assert st == 207
    assert json.loads(body)["success"] is False

    # Move root "/" into destDir must fail
    st, _, body = http_req(
        port,
        "POST",
        "/api/move",
        headers=hdrs,
        json_body={"sources": ["/"], "dest": "/destDir"},
    )
    assert st == 207
    assert json.loads(body)["success"] is False

    # Copy folderA into destDir succeeds for normal files, but skips symlinks (zero secret exfiltration!)
    st, _, _ = http_req(
        port,
        "POST",
        "/api/copy",
        headers=hdrs,
        json_body={"sources": ["/folderA"], "dest": "/destDir"},
    )
    assert st == 200
    assert (dst_dir / "folderA" / "ok.txt").read_text() == "safe-content"
    assert not (dst_dir / "folderA" / "leak.txt").exists()

    # Rename rejects ".", "..", ".trash", dotfiles
    for bad_name in [".", "..", ".trash", ".hidden", "a/b"]:
        st, _, _ = http_req(
            port,
            "POST",
            "/api/rename",
            headers=hdrs,
            json_body={"path": "/folderA/ok.txt", "newName": bad_name},
        )
        assert st == 400, f"rename to {bad_name!r} should be rejected with 400"


def test_trash_restore_blocks_root_escape_and_non_list_inputs(drive_env):
    port = drive_env["port"]
    mod = drive_env["mod"]
    root = drive_env["root"]
    hdrs = basic_headers()

    # Non-list paths must return 400 (not iterate characters of string "/")
    st, _, _ = http_req(port, "POST", "/api/delete", headers=hdrs, json_body={"paths": "/"})
    assert st == 400

    # Non-integer size in create-speed-file must return 400 (not 500)
    st, _, _ = http_req(
        port,
        "POST",
        "/api/create-speed-file",
        headers=hdrs,
        json_body={"path": "/", "name": "spd", "size": "not-a-number"},
    )
    assert st == 400

    # Corrupted trash metadata attempting to restore over "/" (root) must NOT escape to parent dir
    trash_dir = root / ".trash"
    trash_dir.mkdir(exist_ok=True)
    trashed = trash_dir / "ftr_1_evil.txt"
    trashed.write_text("payload", encoding="utf-8")
    state = mod.load_state()
    state["fileTrash"]["ftr_1"] = {
        "id": "ftr_1",
        "name": "escaped.txt",
        "originalPath": "/",
        "trashName": "ftr_1_evil.txt",
        "size": 7,
        "isDir": False,
        "deletedAt": 1.0,
    }
    mod.save_state(state)

    st, _, body = http_req(
        port,
        "POST",
        "/api/file-trash-restore",
        headers=hdrs,
        json_body={"ids": ["ftr_1"]},
    )
    assert st == 207
    assert json.loads(body)["success"] is False
    assert not (root.parent / "escaped (1).txt").exists()


def test_pinned_survives_corrupted_traversal_entry(drive_env):
    port = drive_env["port"]
    mod = drive_env["mod"]
    root = drive_env["root"]
    hdrs = basic_headers()

    (root / "good").mkdir()
    state = mod.load_state()
    state["pinned"] = ["../../outside", "/good"]
    mod.save_state(state)

    st, _, body = http_req(port, "GET", "/api/pinned", headers=hdrs)
    assert st == 200
    assert json.loads(body)["pinned"] == ["/good"]


# ---- 5. Chunked Resumable Upload & WebDAV Security Tests ----


def test_chunked_resumable_upload_end_to_end(drive_env):
    port = drive_env["port"]
    root = drive_env["root"]
    hdrs = basic_headers()
    payload = b"0123456789abcdef" * 16

    st, _, body = http_req(
        port,
        "POST",
        "/api/upload-init",
        headers=hdrs,
        json_body={"path": "/", "name": "chunked.bin", "size": len(payload)},
    )
    assert st == 200
    tid = json.loads(body)["taskId"]

    half = len(payload) // 2
    st, _, b1 = http_req(
        port,
        "POST",
        f"/api/upload-chunk?taskId={urllib.parse.quote(tid)}&offset=0",
        headers=hdrs,
        body=payload[:half],
    )
    assert st == 200
    assert json.loads(b1)["offset"] == half

    st, _, b2 = http_req(
        port,
        "POST",
        f"/api/upload-chunk?taskId={urllib.parse.quote(tid)}&offset={half}",
        headers=hdrs,
        body=payload[half:],
    )
    assert st == 200
    assert json.loads(b2)["offset"] == len(payload)

    st, _, _ = http_req(
        port,
        "POST",
        "/api/upload-complete",
        headers=hdrs,
        json_body={"taskId": tid},
    )
    assert st == 200
    assert (root / "chunked.bin").read_bytes() == payload
    assert not (root / "chunked.bin.part").exists()


def test_webdav_blocks_root_overwrite_self_move_and_non_dav_destination(drive_env):
    port = drive_env["port"]
    hdrs = basic_headers()

    # Create file via WebDAV PUT
    st, _, _ = http_req(port, "PUT", "/dav/alpha.txt", headers=hdrs, body=b"hello-dav")
    assert st == 201

    # PUT directly to /dav/ root must be rejected (405)
    st, _, _ = http_req(port, "PUT", "/dav/", headers=hdrs, body=b"nope")
    assert st == 405

    # Self-MOVE (/dav/alpha.txt -> /dav/alpha.txt) must be rejected (403) and NOT delete the file!
    st, _, _ = http_req(
        port,
        "MOVE",
        "/dav/alpha.txt",
        headers={**hdrs, "Destination": f"http://127.0.0.1:{port}/dav/alpha.txt", "Overwrite": "T"},
    )
    assert st == 403
    st, _, data = http_req(port, "GET", "/dav/alpha.txt", headers=hdrs)
    assert st == 200 and data == b"hello-dav"

    # MOVE onto /dav/ root must NOT wipe WebDAV root
    st, _, _ = http_req(
        port,
        "MOVE",
        "/dav/alpha.txt",
        headers={**hdrs, "Destination": f"http://127.0.0.1:{port}/dav/", "Overwrite": "T"},
    )
    assert st == 403

    # MOVE with non-/dav/ Destination (/dav2/evil.txt) must be rejected (403)
    st, _, _ = http_req(
        port,
        "MOVE",
        "/dav/alpha.txt",
        headers={**hdrs, "Destination": f"http://127.0.0.1:{port}/dav2/evil.txt"},
    )
    assert st == 403

    # Legitimate COPY & PROPFIND still work cleanly
    st, _, _ = http_req(
        port,
        "COPY",
        "/dav/alpha.txt",
        headers={**hdrs, "Destination": f"http://127.0.0.1:{port}/dav/beta.txt"},
    )
    assert st == 201
    st, _, body = http_req(port, "PROPFIND", "/dav/", headers={**hdrs, "Depth": "1"})
    assert st == 207
    assert b"beta.txt" in body
