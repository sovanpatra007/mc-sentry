#!/usr/bin/env python3
"""
mc_sentry_web.py — Web front-end for the Minecraft server inspector.

Run:
    python mc_sentry_web.py            # http://127.0.0.1:5000
    python mc_sentry_web.py --host 0.0.0.0 --port 8080
"""

import argparse
import io
import json
import os
import re
import socket
import struct
import tempfile
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from typing import Optional

from flask import Flask, jsonify, request, send_from_directory

# ──────────────────────────────────────────────────────────────
# CVE DATABASE (same as CLI tool)
# ──────────────────────────────────────────────────────────────
CVE_DB = [
    ("triton", "CVE-2023-30859", "HIGH",
     "Bungee-mode CustomPayload packet executes arbitrary Spigot console commands.",
     "3.8.4"),
    ("inventorygui", "CVE-2025-62782", "MEDIUM",
     "GuiStorageElement item duplication with experimental Bundle feature.",
     "1.6.4-SNAPSHOT"),
    ("inventorygui", "CVE-2025-62784", "MEDIUM",
     "Item duplication in GUIs using GuiStorageElement.",
     "1.6.5"),
    ("fastasyncworldedit", "CVE-2023-35925", "MEDIUM",
     "Infinity keyword region selection executes arbitrary operations / DoS.",
     "patched"),
    ("fawe", "CVE-2023-35925", "MEDIUM",
     "FastAsyncWorldEdit Infinity keyword DoS.",
     "patched"),
    ("pocketmine", "CVE-2024-58380", "HIGH",
     "Bandwidth amplification / DoS via crafted packets.",
     "patched"),
    ("pocketmine", "CVE-2025-71417", "HIGH",
     "Denial of service via packet parsing.",
     "patched"),
    ("pocketmine", "CVE-2025-71418", "MEDIUM",
     "Denial of service via packet parsing.",
     "patched"),
    ("adminmode", "AdminMode-1.2.1", "HIGH",
     "Chest-rename GUI exploit allows a player to OP themselves.",
     "1.2.1+"),
    ("roughlyenoughitems", "CVE-2024-42698", "MEDIUM",
     "Slot index validation failure enables in-game item duplication.",
     "patched"),
    ("rei", "CVE-2024-42698", "MEDIUM",
     "Roughly Enough Items item duplication.",
     "patched"),
    ("log4j", "CVE-2021-44228", "CRITICAL",
     "Log4Shell — JNDI lookup RCE via chat/username/plugin log messages.",
     "2.17.0"),
    ("log4shell", "CVE-2021-44228", "CRITICAL",
     "Log4Shell RCE.",
     "2.17.0"),
]

# ──────────────────────────────────────────────────────────────
# PROTOCOL HELPERS
# ──────────────────────────────────────────────────────────────
def pack_varint(value: int) -> bytes:
    out = b""
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out += bytes([b | 0x80])
        else:
            out += bytes([b])
            return out


def read_varint(buf: io.BytesIO) -> int:
    num = 0
    shift = 0
    while True:
        byte = buf.read(1)
        if not byte:
            return 0
        b = byte[0]
        num |= (b & 0x7F) << shift
        if not (b & 0x80):
            return num
        shift += 7


def pack_string(s: str) -> bytes:
    raw = s.encode("utf-8")
    return pack_varint(len(raw)) + raw


def pack_handshake(host: str, port: int, next_state: int) -> bytes:
    payload = (
        pack_varint(0x00)
        + pack_varint(765)
        + pack_string(host)
        + struct.pack(">H", port)
        + pack_varint(next_state)
    )
    return pack_varint(len(payload)) + payload


def pack_ping() -> bytes:
    payload = pack_varint(0x00) + struct.pack(">q", 0)
    return pack_varint(len(payload)) + payload


def read_packet(sock: socket.socket) -> Optional[bytes]:
    header = b""
    while True:
        b = sock.recv(1)
        if not b:
            return None
        header += b
        if not (b[0] & 0x80):
            break
    length = 0
    shift = 0
    for byte in header:
        length |= (byte & 0x7F) << shift
        shift += 7
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            return None
        data += chunk
    return data


# ──────────────────────────────────────────────────────────────
# CORE SCANNERS
# ──────────────────────────────────────────────────────────────
@dataclass
class ServerStatus:
    reachable: bool = False
    version_name: str = ""
    protocol: int = 0
    motd: str = ""
    players_online: int = 0
    players_max: int = 0
    favicon: str = ""


def fetch_status(host: str, port: int, timeout: float = 4.0) -> ServerStatus:
    st = ServerStatus()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(pack_handshake(host, port, 1))
            sock.sendall(pack_ping())
            raw = read_packet(sock)
            if raw is None:
                return st
            buf = io.BytesIO(raw)
            if read_varint(buf) != 0x00:
                return st
            json_len = read_varint(buf)
            data = json.loads(buf.read(json_len).decode("utf-8", errors="replace"))
            st.reachable = True
            ver = data.get("version", {})
            st.version_name = ver.get("name", "")
            st.protocol = ver.get("protocol", 0)
            desc = data.get("description", "")
            st.motd = desc.get("text", "") if isinstance(desc, dict) else str(desc)
            players = data.get("players", {})
            st.players_online = players.get("online", 0)
            st.players_max = players.get("max", 0)
            st.favicon = data.get("favicon", "")
    except (socket.error, OSError, json.JSONDecodeError):
        pass
    return st


def enumerate_plugins(host: str, port: int, timeout: float = 5.0) -> list[str]:
    plugins = set()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(pack_handshake(host, port, 2))
            payload = pack_varint(0x00) + pack_string("MCSentry") + b"\x00" * 16
            sock.sendall(pack_varint(len(payload)) + payload)
            sock.settimeout(2.0)
            try:
                while True:
                    pkt = read_packet(sock)
                    if pkt is None:
                        break
                    text = pkt.decode("utf-8", errors="ignore")
                    for m in re.finditer(r'([a-z0-9_]+):[a-z0-9_/]+', text):
                        ns = m.group(1)
                        if ns not in ("minecraft", "bukkit", "spigot", "paper"):
                            plugins.add(ns)
            except socket.timeout:
                pass
    except (socket.error, OSError):
        pass
    return sorted(plugins)


def guess_plugins_from_motd(motd: str) -> list[str]:
    found = []
    low = motd.lower()
    for name in ("luckperms", "essentials", "worldedit", "dynmap",
                 "coreprotect", "citizens", "vault", "fawe"):
        if name in low:
            found.append(name)
    return found


def match_cves(plugins: list[str]) -> list[dict]:
    findings = []
    for plugin in plugins:
        low = plugin.lower()
        for sub, cve, sev, desc, fixed in CVE_DB:
            if sub in low:
                findings.append({
                    "plugin": plugin, "cve": cve, "severity": sev,
                    "description": desc, "fixed_in": fixed,
                    "detected_via": "plugin-name-match",
                })
    return findings


def check_server_version_cves(version_name: str) -> list[dict]:
    findings = []
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", version_name)
    if not m:
        return findings
    major, minor = int(m.group(1)), int(m.group(2))
    patch = int(m.group(3)) if m.group(3) else 0
    if major == 1 and (7 <= minor <= 18):
        if minor == 18 and patch > 1:
            return findings
        findings.append({
            "plugin": "Minecraft Server", "cve": "CVE-2021-44228",
            "severity": "CRITICAL",
            "description": "Log4Shell — server version in vulnerable range (1.7–1.18.1).",
            "fixed_in": "1.18.1+ with Log4j ≥2.17.0",
            "detected_via": "version-range",
        })
    return findings


def probe_port(host: str, port: int, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (socket.error, OSError):
        return False


def scan_aux_ports(host: str, base_port: int) -> dict[str, bool]:
    candidates = {
        "rcon": 25575,
        "dynmap": 8123,
        "query_tcp": base_port,
    }
    results = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {ex.submit(probe_port, host, p): name
                for name, p in candidates.items()}
        for fut in as_completed(futs):
            name = futs[fut]
            try:
                results[name] = fut.result()
            except Exception:
                results[name] = False
    return results


def scan_jar_bytes(data: bytes, label: str) -> list[dict]:
    findings = []
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            names = zf.namelist()
            if "plugin.yml" in names:
                meta = zf.read("plugin.yml").decode("utf-8", errors="replace")
                findings.append({
                    "category": "metadata",
                    "detail": "plugin.yml present",
                    "evidence": meta[:400].replace("\n", " | "),
                })
            dangerous = {
                "setOp": "Calls setOp() — can grant operator status.",
                "forceOp": "Contains forceop-like identifier.",
                "Runtime.getRuntime": "Uses Runtime.exec — can run OS commands.",
                "ProcessBuilder": "Uses ProcessBuilder — can spawn processes.",
                "URLClassLoader": "Dynamic class loading — can fetch remote code.",
                "defineClass": "Custom class definition — potential hidden payload.",
                "JNDI": "JNDI lookup — Log4Shell-style risk.",
                "InitialContext": "JNDI context — remote lookup risk.",
                "Base64.getDecoder": "Base64 decoding — obfuscated payload possible.",
                "AES": "Crypto usage — encrypted payload possible.",
            }
            for n in names:
                if not n.endswith(".class"):
                    continue
                text = zf.read(n).decode("latin-1", errors="ignore")
                for needle, desc in dangerous.items():
                    if needle in text:
                        findings.append({
                            "category": "bytecode",
                            "detail": desc,
                            "evidence": f"class={n} match={needle}",
                        })
    except (zipfile.BadZipFile, OSError, KeyError) as e:
        findings.append({"category": "error", "detail": str(e), "evidence": ""})
    return findings


# ──────────────────────────────────────────────────────────────
# FLASK APP
# ──────────────────────────────────────────────────────────────
app = Flask(__name__)


@app.route("/")
def index():
    return send_from_directory(os.path.dirname(os.path.abspath(__file__)),
                               "mc_sentry_ui.html")


@app.route("/api/scan", methods=["POST"])
def api_scan():
    body = request.get_json(force=True, silent=True) or {}
    host = (body.get("host") or "").strip()
    if not host:
        return jsonify({"error": "host required"}), 400
    try:
        port = int(body.get("port") or 25565)
    except ValueError:
        return jsonify({"error": "port must be integer"}), 400
    scan_ports = bool(body.get("scan_ports"))

    status = fetch_status(host, port)
    plugins = []
    if status.reachable:
        plugins = enumerate_plugins(host, port)
        plugins += guess_plugins_from_motd(status.motd)
        seen = set()
        plugins = [p for p in plugins if not (p in seen or seen.add(p))]

    findings = match_cves(plugins)
    findings += check_server_version_cves(status.version_name)

    aux = scan_aux_ports(host, port) if scan_ports else {}

    return jsonify({
        "host": host,
        "port": port,
        "status": asdict(status),
        "plugins": plugins,
        "findings": findings,
        "aux_ports": aux,
    })


@app.route("/api/scanjar", methods=["POST"])
def api_scanjar():
    if "file" not in request.files:
        return jsonify({"error": "no file uploaded"}), 400
    f = request.files["file"]
    if not f.filename.lower().endswith(".jar"):
        return jsonify({"error": "file must end with .jar"}), 400
    data = f.read()
    if len(data) > 50 * 1024 * 1024:
        return jsonify({"error": "jar too large (>50MB)"}), 400
    findings = scan_jar_bytes(data, f.filename)
    return jsonify({"filename": f.filename, "findings": findings})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--debug", action="store_true")
    args = ap.parse_args()
    print(f"[+] MC-Sentry web UI: http://{args.host}:{args.port}")
    app.run(host=args.host, port=args.port, debug=args.debug, threaded=True)
