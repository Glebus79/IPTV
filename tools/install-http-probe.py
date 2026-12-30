#!/usr/bin/env python3
"""Install a bounded read-only IPTV probe in an existing keenetic-mcp registry.
Run on the router using its Entware Python. Does not change network settings.
"""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import socket

BASE = Path("/opt/keenetic-mcp")
INIT = "/opt/etc/init.d/S99keenetic-mcp"
MARKER = "# IPTV_HTTP_PROBE_V1"
MODULE = r'''import ipaddress
import json
import os
import socket
import subprocess
import tempfile
from urllib.parse import urlsplit

# Exact public destinations; edit this list locally to approve new sources.
ALLOWED_HOSTS = {
    "api.ipify.org", "ipinfo.io", "raw.githubusercontent.com",
    "www.1tv.ru", "edge1.1internet.tv", "tnt-online.ru", "rutube.ru",
    "bl.rutube.ru", "federal.tv", "live.smotrim.ru", "live-gtrk.smotrim.ru",
    "stream.smotrim.ru", "cdn.ntv.ru", "tvc-hls.cdnvideo.ru",
    "tvspas.mediacdn.ru", "tvchannelstream1.tvzvezda.ru",
    "hls.mirtv.cdnvideo.ru", "flussonic.mkpnet.ru", "185.23.80.23",
    "zabava-htlive.cdn.ngenix.net", "zabava-block-htvod.cdn.ngenix.net",
    "epgx.net", "abc.doas.top", "iptvx.one",
    "streaming.televizor-24-tochka.ru", "streaming.televizor24.cc",
    "streaming.thestream.cyou", "online-video.rbc.ru",
    "tv.mediacdn.ru", "live-vgtrksmotrim.cdnvideo.ru",
    "matchtv.ru", "www.5-tv.ru", "otr-online.ru", "ctc.ru",
    "domashniy.ru", "tv3.ru", "friday.ru", "muz-tv.ru", "ren.tv",
}
CURL = "/opt/bin/curl"

def validate_url(url):
    if not isinstance(url, str) or len(url) > 4096 or "\\" in url or any(ord(c) < 33 or ord(c) == 127 for c in url):
        raise ValueError("Invalid URL")
    p = urlsplit(url)
    if p.scheme not in ("http", "https") or p.username is not None or p.password is not None or p.fragment:
        raise ValueError("HTTP(S) URLs only, without credentials or fragments")
    host = (p.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise ValueError("Destination not on local IPTV allowlist")
    port = p.port or (443 if p.scheme == "https" else 80)
    if port != (443 if p.scheme == "https" else 80) and not (host == "185.23.80.23" and p.scheme == "http" and port == 8080):
        raise ValueError("Port not allowed")
    if p.netloc.lower() not in (host, "%s:%d" % (host, port)):
        raise ValueError("Invalid authority")
    addresses = sorted({r[4][0] for r in socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)})
    if not addresses:
        raise ValueError("No IPv4 address")
    for addr in addresses:
        ip = ipaddress.ip_address(addr)
        if not ip.is_global or ip.is_multicast or ip.is_reserved:
            raise ValueError("Non-public destination refused")
    return host, port, addresses[0]

def tool_http_probe(args):
    url = args.get("url", "")
    mode = args.get("mode", "playlist")
    if mode not in ("playlist", "segment", "status"):
        raise ValueError("mode must be playlist, segment or status")
    host, port, ip = validate_url(url)
    limit = {"playlist": 262144, "segment": 12582912, "status": 262144}[mode]
    # One GET per invocation. No automatic redirects, custom headers, proxy,
    # shell, credentials, file URLs or disabled TLS verification.
    with tempfile.TemporaryDirectory(prefix="iptv-probe-", dir="/tmp") as tmp:
        body = os.path.join(tmp, "body")
        cmd = [
            CURL, "-q", "--silent", "--show-error", "--globoff",
            "--noproxy", "*", "--proto", "=http,https",
            "--ipv4", "--resolve", "%s:%d:%s" % (host, port, ip),
            "--connect-timeout", "4", "--max-time", "12",
            "--max-filesize", str(limit),
            "--output", body, "--write-out", "%{json}", "--url", url,
        ]
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=15)
        except subprocess.TimeoutExpired:
            return json.dumps({"ok": False, "error": "Probe timeout"})
        try:
            m = json.loads(r.stdout.decode("utf-8", "replace"))
        except (ValueError, UnicodeError):
            m = {}
        out = {"curl_exit": r.returncode}
        for key in ("http_code", "content_type", "size_download", "time_total",
                    "time_starttransfer", "speed_download", "ssl_verify_result",
                    "remote_ip"):
            out[key] = m.get(key)
        out["ok"] = r.returncode == 0 and out.get("http_code") in (200, 206)
        if m.get("redirect_url"):
            # Report only the target. A further probe checks the allowlist and DNS again.
            out["redirect_url"] = m["redirect_url"]
        if os.path.isfile(body):
            with open(body, "rb") as fp:
                data = fp.read(262144 if mode == "playlist" else 4096)
            if mode == "playlist":
                content = data.decode("utf-8-sig", "replace")
                out["is_m3u"] = content.startswith("#EXTM3U")
                if out["ok"] and out["is_m3u"]:
                    out["playlist"] = content
                elif out["ok"]:
                    out["ok"] = False
            elif mode == "segment":
                ts = len(data) >= 377 and data[0] == data[188] == data[376] == 0x47
                mp4 = len(data) >= 8 and data[4:8] in (b"ftyp", b"styp", b"moof", b"sidx")
                out["media_format"] = "MPEG-TS" if ts else "fMP4" if mp4 else "unconfirmed"
                out["ok"] = out["ok"] and (ts or mp4)
            elif mode == "status" and host == "ipinfo.io" and urlsplit(url).path == "/json" and out["ok"]:
                try:
                    geo = json.loads(data.decode("utf-8"))
                    out["egress_country"] = geo.get("country")
                    out["egress_city"] = geo.get("city")
                except (ValueError, TypeError, AttributeError):
                    pass
        return json.dumps(out, ensure_ascii=False)
'''

REGISTRATION = r'''
# IPTV_HTTP_PROBE_V1
from iptv_http_probe import tool_http_probe
TOOLS["http_probe"] = {
    **meta("Probe IPTV HTTP source", read_only=True, destructive=False,
           idempotent=True, open_world=True),
    "description": (
        "Read-only HTTP GET from this router to an approved public IPTV host. "
        "Returns HTTP status, transfer timing, TLS result, HLS playlist text "
        "or full media segment transfer statistics and format signature. "
        "No automatic redirects; no shell, private destinations or proxy. "
        "Does not verify the channel's identity or continuous playback."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "url": {"type": "string", "description": "Approved public HTTP(S) URL"},
            "mode": {"type": "string", "enum": ["playlist", "segment", "status"],
                     "description": "Default playlist; segment downloads a full segment"},
        },
        "required": ["url"],
        "additionalProperties": False,
    },
    "fn": tool_http_probe,
}
'''

def atomic_write(path, content, mode=0o644):
    fd, name = tempfile.mkstemp(prefix=".iptv-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        os.chmod(name, mode)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)

def check_registry(base):
    subprocess.run([sys.executable, "-B", "-c",
        "import registry; assert 'http_probe' in registry.TOOLS; "
        "assert 'get_system_info' in registry.TOOLS; print('Registry import OK')"],
        cwd=str(base), check=True, timeout=15)

def check_listener():
    for _ in range(20):
        try:
            with socket.create_connection(("127.0.0.1", 9584), timeout=0.5):
                return
        except OSError:
            time.sleep(0.5)
    raise RuntimeError("MCP port 9584 did not open")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--restart", action="store_true", help="Restart only the MCP service")
    ap.add_argument("--rollback", action="store_true", help="Restore original registry")
    a = ap.parse_args()
    registry = BASE / "registry.py"
    module = BASE / "iptv_http_probe.py"
    backup = BASE / "registry.py.before-iptv-probe"
    if not registry.is_file() or not Path(INIT).is_file():
        raise SystemExit("Expected MCP installation not found; no changes made")
    if a.rollback:
        if not backup.is_file():
            raise SystemExit("Backup not found")
        atomic_write(registry, backup.read_text(encoding="utf-8"), registry.stat().st_mode & 0o777)
        if a.restart:
            subprocess.run([INIT, "restart"], check=True, timeout=20)
            check_listener()
        print("Registry restored")
        return
    old = registry.read_text(encoding="utf-8")
    if MARKER in old:
        check_registry(BASE)
        print("Probe already installed")
        return
    if backup.exists() or module.exists():
        raise SystemExit("Existing backup/module found; refusing to overwrite")
    if "TOOLS =" not in old or "def call_tool(" not in old or "from toolmeta import meta" not in old:
        raise SystemExit("Unknown registry layout; no changes made")
    patched = old.rstrip() + "\n" + REGISTRATION
    compile(MODULE, str(module), "exec")
    compile(patched, str(registry), "exec")
    if not os.access("/opt/bin/curl", os.X_OK):
        raise SystemExit("Entware curl not found; no changes made")
    shutil.copy2(registry, backup)
    mode = registry.stat().st_mode & 0o777
    started = False
    try:
        atomic_write(module, MODULE)
        atomic_write(registry, patched, mode)
        check_registry(BASE)
        if a.restart:
            started = True
            subprocess.run([INIT, "restart"], check=True, timeout=20)
            check_listener()
    except BaseException:
        atomic_write(registry, backup.read_text(encoding="utf-8"), mode)
        if module.exists():
            module.unlink()
        if started:
            subprocess.run([INIT, "restart"], timeout=20)
        raise
    print("http_probe installed. Existing tools preserved.")
    if not a.restart:
        print("Restart only keenetic-mcp to activate.")
    print("Refresh MCP tools / open a new chat before calling http_probe.")

if __name__ == "__main__":
    main()
