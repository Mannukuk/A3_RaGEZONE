#!/usr/bin/env python3
import os
import signal
import sqlite3
import socket
import struct
import sys
import threading
import time
import urllib.request
from common import base_parser, setup_logging, serve_forever, connect_db

HOST = "0.0.0.0"
DEFAULT_DB = "data/db/zone.db"
DEFAULT_DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")

LOGIN_HEADER = struct.Struct("<IIBB")
LOGIN_HEADER_SIZE = 10
ZONE_CAPACITY = 1000
ZONE_HEARTBEAT_INTERVAL = 10.0
LOGIN_TIMEOUT = 5.0

# Main game protocol (zoneserver binary findings, structures.md)
MAIN_HEADER = LOGIN_HEADER
MAIN_HEADER_SIZE = LOGIN_HEADER_SIZE
MAIN_OUT_CTL = 0x03
MAIN_CMD_LOGIN = 0xE2
MAIN_CMD_PROTO = 0xFF
PROTO_LOGIN_RESPONSE = 0x1105
PROTO_ERROR = 0x0FFF
PROTO_CREATE_CHAR = 0xA001
PROTO_DELETE_CHAR = 0xA002
PROTO_CHAR_LOGIN = 0x1106


def pack_login_packet(command, payload=b""):
    header = LOGIN_HEADER.pack(LOGIN_HEADER_SIZE + len(payload), 0, 0x01, command)
    return header + payload


def fixed_field(value, size):
    raw = value.encode("utf-8", errors="replace")
    raw = raw.split(b"\x00", 1)[0]
    return raw[:size - 1].ljust(size, b"\x00")


def recv_exact(conn, size):
    buf = bytearray()
    while len(buf) < size:
        chunk = conn.recv(size - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf.extend(chunk)
    return bytes(buf)


def detect_local_ip():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(2.0)
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def detect_external_ip(logger):
    logger.info("Attempting to detect external IP address...")
    ip = ""
    try:
        with urllib.request.urlopen("http://myexternalip.com/raw", timeout=5) as resp:
            ip = resp.read(64).decode("utf-8", errors="replace").strip()
    except (OSError, ValueError):
        ip = ""
    if ip and ip != "127.0.0.1":
        logger.info("Detected external IP: %s", ip)
        logger.info("Using external IP: %s", ip)
        return ip
    local_ip = detect_local_ip()
    if local_ip and local_ip != "127.0.0.1":
        logger.info("Using local IP: %s", local_ip)
        return local_ip
    logger.warning("Failed to detect external IP, using default: 127.0.0.1")
    return "127.0.0.1"


class ZoneLoginClient:
    """Connects to loginserver and sends 0x20 register, 0x22 heartbeat, 0x25 unregister."""

    def __init__(self, host, port, name, listen_port, ip, capacity, logger):
        self.host = host
        self.port = port
        self.name = name
        self.listen_port = listen_port
        self.ip = ip
        self.capacity = capacity
        self.logger = logger
        self.lock = threading.RLock()
        self.sock = None
        self.zone_id = 0
        self.online = 0
        self.stop_event = threading.Event()

    def close_socket(self):
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = None
        self.zone_id = 0

    def connect(self):
        try:
            self.sock = socket.create_connection(
                (self.host, self.port), timeout=LOGIN_TIMEOUT
            )
        except socket.gaierror as e:
            self.logger.error("Login server resolve failed: %s", e)
            return False
        except OSError as e:
            self.logger.error("Login server connect failed: %s", e)
            return False
        self.sock.settimeout(None)
        self.logger.info("Connected to login server %s:%d", self.host, self.port)
        return True

    def register(self):
        with self.lock:
            if self.stop_event.is_set():
                return False
            self.close_socket()
            if not self.connect():
                return False
            body = (fixed_field(self.name, 32) + fixed_field(self.ip, 16) +
                    struct.pack("<II", self.listen_port & 0xFFFF, self.capacity))
            try:
                self.sock.sendall(pack_login_packet(0x20, body))
                header = recv_exact(self.sock, LOGIN_HEADER_SIZE)
                total, _zero, _proto, command = LOGIN_HEADER.unpack(header)
                if total < LOGIN_HEADER_SIZE:
                    raise ValueError("Invalid registration response length")
                payload = recv_exact(self.sock, total - LOGIN_HEADER_SIZE)
                if command != 0x21 or len(payload) != 4:
                    raise ValueError("Invalid registration response format")
            except (OSError, ValueError) as e:
                self.logger.error("Failed to register with login server: %s", e)
                self.close_socket()
                return False
            if payload[0] == 0:
                self.logger.error("Registration rejected by login server")
                self.close_socket()
                return False
            self.zone_id = payload[1]
            self.logger.info("Successfully registered with login server, zone_id=%d",
                             self.zone_id)
            return True

    def send_heartbeat(self):
        with self.lock:
            if self.stop_event.is_set():
                return False
            if self.sock is None:
                self.logger.warning("Login server not connected, attempting to reconnect...")
                if not self.register():
                    self.logger.error("Failed to reconnect to login server")
                    return False
            body = struct.pack("<B3xI", self.zone_id & 0xFF, self.online)
            try:
                self.sock.sendall(pack_login_packet(0x22, body))
            except OSError as e:
                self.logger.error("Failed to send login server heartbeat: %s", e)
                self.close_socket()
                return False
            self.logger.info("Sent heartbeat to login server: zone_id=%d, online=%d",
                             self.zone_id, self.online)
            return True

    def unregister(self):
        with self.lock:
            if self.sock is not None and self.zone_id:
                try:
                    self.sock.sendall(pack_login_packet(0x25, struct.pack("<I", self.zone_id)))
                    self.logger.info("Sent unregister to login server: zone_id=%d",
                                     self.zone_id)
                except OSError as e:
                    self.logger.error("Failed to send unregister to login server: %s", e)
            self.close_socket()

    def run(self):
        self.register()
        while not self.stop_event.wait(ZONE_HEARTBEAT_INTERVAL):
            self.send_heartbeat()

    def shutdown(self):
        self.stop_event.set()
        self.unregister()


# zoneserver SQL schema (from extracted strings)
SCHEMA_SQL = """-- zoneserver tables (from extracted strings)
CREATE TABLE IF NOT EXISTS characters (
    uid INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    name TEXT UNIQUE NOT NULL,
    slot INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    last_save INTEGER NOT NULL,
    info BLOB NOT NULL,
    equipment BLOB NOT NULL,
    inventory BLOB NOT NULL,
    pets BLOB NOT NULL,
    active_pet BLOB NOT NULL,
    settings BLOB NOT NULL,
    clan_id INTEGER,
    UNIQUE (username, slot)
);
CREATE TABLE IF NOT EXISTS bank (
    username TEXT PRIMARY KEY,
    items BLOB NOT NULL,
    cash INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS clans (
    uid INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL DEFAULT '',
    nation INTEGER NOT NULL DEFAULT 0,
    master_uid INTEGER NOT NULL,
    members BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (master_uid) REFERENCES characters (uid)
);
CREATE TABLE IF NOT EXISTS clans_new (
    uid INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL DEFAULT '',
    nation INTEGER NOT NULL DEFAULT 0,
    master_uid INTEGER NOT NULL,
    members BLOB NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS alliances (
    alliance_uid INTEGER PRIMARY KEY AUTOINCREMENT,
    clan_ids BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS database_version (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    version INTEGER NOT NULL,
    created_at TEXT NOT NULL
)
"""

# (label, directory relative to data dir, file extension)
DATA_CATEGORIES = [
    ("maps", "map", ".map"),
    ("map node data", "map", ".n_ndt"),
    ("map text (MC.ull)", "map", ".ull"),
    ("item definitions (IC.ull)", "item", ".ull"),
    ("item info (__i.info)", "item", "__i.info"),
    ("monster info (__m.info)", "mon", "__m.info"),
    ("NPC definitions (NPC.ull)", "npc", ".ull"),
    ("quest data (QS.ull)", "quest", ".ull"),
    ("skill data (ST0-ST3.ull)", "skill", ".ull"),
    ("skill info (PSINFO.ull)", "skill", ".ull"),
    ("text data (GT/IOT/ZMT.ull)", "text", ".ull"),
]


def validate_data_files(logger, data_dir, lang):
    """Check all documented data files exist and are non-empty; raise on errors."""
    errors = []
    loaded = 0
    total = 0

    for label, rel_dir, ext in DATA_CATEGORIES:
        root_dir = os.path.join(data_dir, rel_dir)
        lang_dir = os.path.join(root_dir, lang)

        paths = []
        if os.path.isdir(root_dir):
            paths += [os.path.join(root_dir, f) for f in os.listdir(root_dir) if f.endswith(ext)]
        if os.path.isdir(lang_dir):
            paths += [os.path.join(lang_dir, f) for f in os.listdir(lang_dir) if f.endswith(ext)]

        if not paths:
            checked = [d for d in (root_dir, lang_dir) if os.path.isdir(d)]
            errors.append(f"{label}: no files with extension '{ext}' found in {', '.join(checked)}")
            continue

        for path in paths:
            total += 1
            try:
                size = os.path.getsize(path)
            except OSError as e:
                errors.append(f"{label}: cannot read data file {path}: {e}")
                continue
            if size == 0:
                errors.append(f"{label}: empty data file {path}")
                continue
            loaded += 1

    if errors:
        for e in errors:
            logger.error(e)
        raise RuntimeError(f"Data file validation failed: {len(errors)} error(s)")

    logger.info("Data files: %d/%d loaded (lang=%s, data_dir=%s)", loaded, total, lang, data_dir)


def init_db(conn):
    conn.executescript(SCHEMA_SQL)
    conn.commit()


def _cstr(raw):
    return raw.split(b"\x00", 1)[0]


def _recv_eof(conn, size):
    """Read exactly size bytes; return None on EOF."""
    buf = bytearray()
    while len(buf) < size:
        chunk = conn.recv(size - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def _encrypt_proto_payload(plaintext):
    """Encrypt a proto payload as in FUN_1400a0c80."""
    buf = bytearray(plaintext)
    proto = struct.unpack_from("<I", buf, 0)[0]
    enc = (((proto << 16) | 0x0201) * 0xA7F0753B) & 0xFFFFFFFF
    struct.pack_into("<I", buf, 0, enc)
    limit = len(buf) - 4
    if limit > 3:
        pos = 0
        while True:
            key = 0x04C478BD
            for i in range(4):
                idx = 4 + pos + i
                buf[idx] = (buf[idx] ^ ((key >> 8) & 0xFF)) & 0xFF
                key = ((buf[idx] + key) * 0x241AE7 + 0x15DCB2) & 0xFFFFFFFF
            old = pos
            pos += 4
            if old + 8 > limit:
                break
    return bytes(buf)


def _decrypt_proto_payload(payload):
    """Decrypt a cmd 0xFF payload as in DispatchPacket."""
    buf = bytearray(payload)
    enc = struct.unpack_from("<I", buf, 0)[0]
    proto = ((enc * 0xAAF29BF3) & 0xFFFFFFFF) >> 16
    limit = len(buf) - 4
    if limit > 3:
        pos = 0
        while True:
            key = 0x04C478BD
            for i in range(4):
                idx = 4 + pos + i
                c = buf[idx]
                buf[idx] = c ^ ((key >> 8) & 0xFF)
                key = ((key + c) * 0x241AE7 + 0x15DCB2) & 0xFFFFFFFF
            old = pos
            pos += 4
            if old + 8 > limit:
                break
    struct.pack_into("<I", buf, 0, proto)
    return proto, bytes(buf)


def _wrap_proto_payload(plaintext):
    body = _encrypt_proto_payload(plaintext)
    header = MAIN_HEADER.pack(MAIN_HEADER_SIZE + len(body), 0, MAIN_OUT_CTL, MAIN_CMD_PROTO)
    return header + body


def _build_error_packet(status, message):
    payload = bytearray(0x46)
    struct.pack_into("<I", payload, 0, PROTO_ERROR)
    payload[7] = status & 0xFF
    payload[8] = (status >> 8) & 0xFF
    raw = message.encode("utf-8", errors="replace")[:0x3D]
    payload[9:9 + len(raw)] = raw
    return _wrap_proto_payload(bytes(payload))


def _build_char_list_payload(rows):
    payload = bytearray(0x3B5)
    struct.pack_into("<I", payload, 0, PROTO_LOGIN_RESPONSE)
    by_slot = {}
    for row in rows:
        slot = int(row["slot"])
        if 0 <= slot < 5:
            by_slot[slot] = row
    for slot in range(5):
        base = 9 + slot * 0xBC
        row = by_slot.get(slot)
        if row is None:
            payload[base + 0x16] = 0xFF
            continue
        raw = str(row["name"]).encode("utf-8", errors="replace")[:0x15]
        payload[base:base + len(raw)] = raw
        payload[base + 0x15] = 1
    return bytes(payload)


def _build_create_response_payload(name, career, nation):
    payload = bytearray(0xBF)
    struct.pack_into("<I", payload, 0, PROTO_CREATE_CHAR)
    payload[4] = nation & 0xFF
    raw = name.encode("utf-8", errors="replace")[:0x15]
    payload[0xA9:0xA9 + len(raw)] = raw
    payload[0xBE] = career & 0xFF
    return bytes(payload)


def _build_delete_response_payload(name):
    payload = bytearray(0x19)
    struct.pack_into("<I", payload, 0, PROTO_DELETE_CHAR)
    raw = name.encode("utf-8", errors="replace")[:0x15]
    payload[4:4 + len(raw)] = raw
    return bytes(payload)


def _build_char_login_payload(name, player_id, map_code):
    payload = bytearray(0x22)
    struct.pack_into("<I", payload, 0, PROTO_CHAR_LOGIN)
    raw = name.encode("utf-8", errors="replace")[:0x15]
    payload[5:5 + len(raw)] = raw
    struct.pack_into("<I", payload, 24, player_id & 0xFFFFFFFF)
    struct.pack_into("<H", payload, 32, map_code & 0xFFFF)
    return bytes(payload)


def _account_validate(args, account, password, logger):
    """Send A1 GetAccount to accountserver and check ok and password."""
    host, port = args.account_host, args.account_port
    try:
        sock = socket.create_connection((host, port), timeout=LOGIN_TIMEOUT)
    except OSError as e:
        logger.error("Failed to connect to account server %s:%d: %s", host, port, e)
        return False, "Cannot connect to account server", 0
    try:
        sock.settimeout(LOGIN_TIMEOUT)
        body = bytes([1]) + struct.pack("<I", 0) + fixed_field(account, 32)
        sock.sendall(MAIN_HEADER.pack(MAIN_HEADER_SIZE + len(body), 0, 0x01, 0xA1) + body)
        header = _recv_eof(sock, MAIN_HEADER_SIZE)
        if header is None:
            raise ConnectionError("connection closed")
        total, _zero, _proto, _cmd = MAIN_HEADER.unpack(header)
        if total < MAIN_HEADER_SIZE:
            return False, "Invalid response from account server", 0
        payload = _recv_eof(sock, total - MAIN_HEADER_SIZE)
        if payload is None:
            raise ConnectionError("connection closed")
        if len(payload) != 0x15D:
            return False, "Invalid response size from account server", 0
    except (OSError, ConnectionError) as e:
        logger.error("Failed to read account response: %s", e)
        return False, "Communication error with account server", 0
    finally:
        sock.close()

    if payload[0] == 0:
        return False, "Account not found", 0
    stored = _cstr(payload[0x25:0x65])
    if stored != password.encode("utf-8", errors="replace")[:0x40]:
        return False, "Incorrect password", 0
    goonz = struct.unpack_from("<I", payload, 0xED)[0]
    return True, "", goonz


def _char_list(db_conn, db_lock, account):
    with db_lock:
        return db_conn.execute(
            "SELECT name, slot, created_at, last_save FROM characters "
            "WHERE username = ? ORDER BY slot",
            (account,),
        ).fetchall()


def _char_create(db_conn, db_lock, account, name):
    """Create a character; return (success, error, slot)."""
    if not (1 <= len(name) <= 20):
        return False, "Invalid character name", 0
    if name.upper() == "GM":
        return False, "Character name 'GM' is reserved", 0
    with db_lock:
        exists = db_conn.execute(
            "SELECT 1 FROM characters WHERE name = ?", (name,)
        ).fetchone()
        if exists is not None:
            return False, "Character name already exists", 0
        count = db_conn.execute(
            "SELECT COUNT(*) FROM characters WHERE username = ?", (account,)
        ).fetchone()[0]
        if count >= 5:
            return False, "Cannot create more characters", 0
        slot = None
        for candidate in range(5):
            used = db_conn.execute(
                "SELECT 1 FROM characters WHERE username = ? AND slot = ?",
                (account, candidate),
            ).fetchone()
            if used is None:
                slot = candidate
                break
        if slot is None:
            return False, "No available character slots", 0
        now = int(time.time())
        empty = b"\x00\x00\x00\x00"
        try:
            db_conn.execute(
                "INSERT INTO characters (username, name, slot, created_at, last_save, "
                "info, equipment, inventory, pets, active_pet, settings, clan_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (account, name, slot, now, now, empty, empty, empty, empty, empty, empty, 0),
            )
            db_conn.commit()
        except sqlite3.Error:
            db_conn.rollback()
            return False, "Failed to save character to database", 0
    return True, "", slot


def _char_delete(db_conn, db_lock, account, name):
    """Delete a character; return (success, error)."""
    if not (1 <= len(name) <= 20):
        return False, "Invalid character name"
    with db_lock:
        row = db_conn.execute(
            "SELECT username FROM characters WHERE name = ?", (name,)
        ).fetchone()
        if row is None:
            return False, "Character not found"
        if row["username"] != account:
            return False, "Character does not belong to this account"
        try:
            db_conn.execute(
                "DELETE FROM characters WHERE username = ? AND name = ?",
                (account, name),
            )
            db_conn.commit()
        except sqlite3.Error:
            db_conn.rollback()
            return False, "Failed to delete character from database"
    return True, ""


def _char_find(db_conn, db_lock, account, name):
    with db_lock:
        return db_conn.execute(
            "SELECT uid, name, slot FROM characters WHERE username = ? AND name = ?",
            (account, name),
        ).fetchone()


class MainSession:
    def __init__(self, conn, addr, args, logger, db_conn, db_lock):
        self.conn = conn
        self.addr = addr
        self.args = args
        self.logger = logger
        self.db_conn = db_conn
        self.db_lock = db_lock
        self.account = ""


def _handle_main_login(session, body):
    body = body[:0x36].ljust(0x36, b"\x00")
    account = _cstr(body[4:0x19]).decode("utf-8", errors="replace")
    password = _cstr(body[0x19:0x36]).decode("utf-8", errors="replace")
    session.logger.info("LoginRequest: account=%s password=%s", account, password)
    session.logger.info("Processing login request for user: %s", account)

    ok, error, goonz = _account_validate(session.args, account, password, session.logger)
    if not ok:
        session.logger.error("Account validation failed for user: %s - %s", account, error)
        session.logger.error("Login failed for user: %s - %s", account, error)
        session.conn.sendall(_build_error_packet(1, error))
        return

    session.logger.info("Account validation successful for user: %s, goonz: %d", account, goonz)
    session.logger.info("Account validation successful for user: %s", account)
    rows = _char_list(session.db_conn, session.db_lock, account)
    session.logger.info("Found %d characters for account: %s", len(rows), account)
    for row in rows:
        session.logger.info("Character: %s (Slot: %d)", row["name"], row["slot"])
    session.account = account
    session.logger.info("Login successful for user: %s", account)
    session.conn.sendall(_wrap_proto_payload(_build_char_list_payload(rows)))


def _handle_create_char(session, plaintext):
    if len(plaintext) < 0x1E:
        session.logger.error("CreateCharacter packet too short")
        return
    career = plaintext[4]
    nation = plaintext[7]
    name = _cstr(plaintext[8:]).decode("utf-8", errors="replace")
    session.logger.info("CreateCharacter: name=%s nation=%d class=%d", name, nation, career)
    account = session.account
    session.logger.info(
        "Processing character creation: %s for account: %s (Career: %d, Nation: %d)",
        name, account, career, nation,
    )
    if not account:
        session.conn.sendall(_build_error_packet(0x1104, "Not logged in"))
        return
    ok, error, slot = _char_create(session.db_conn, session.db_lock, account, name)
    if not ok:
        session.logger.error("Character creation failed: %s", error)
        session.conn.sendall(_build_error_packet(0x1104, error))
        return
    session.logger.info("Character created successfully: %s (Slot: %d)", name, slot)
    session.logger.info(
        "Character created successfully: %s (Slot: %d, Career: %d, Nation: %d)",
        name, slot, career, nation,
    )
    session.conn.sendall(
        _wrap_proto_payload(_build_create_response_payload(name, career, nation))
    )


def _handle_delete_char(session, plaintext):
    if len(plaintext) < 0x36:
        session.logger.error("DeleteCharacter packet too short")
        return
    name = _cstr(plaintext[9:]).decode("utf-8", errors="replace")
    session.logger.info("DeleteCharacter: name=%s", name)
    account = session.account
    session.logger.info("Processing character deletion: %s for account: %s", name, account)
    if not account:
        session.conn.sendall(_build_error_packet(1, "Not logged in"))
        return
    ok, error = _char_delete(session.db_conn, session.db_lock, account, name)
    if not ok:
        session.logger.error("Character deletion failed for %s: %s", name, error)
        session.conn.sendall(_build_error_packet(1, error))
        return
    session.logger.info("Character deleted successfully: %s", name)
    session.conn.sendall(_wrap_proto_payload(_build_delete_response_payload(name)))


def _handle_char_login(session, plaintext):
    if len(plaintext) < 0x36:
        session.logger.error("CharacterLogin packet too short")
        return
    name = _cstr(plaintext[9:]).decode("utf-8", errors="replace")
    session.logger.info("Processing character login: %s", name)
    account = session.account
    if not account:
        session.conn.sendall(_build_error_packet(1, "Not logged in"))
        return
    if not (1 <= len(name) <= 20):
        session.conn.sendall(_build_error_packet(1, "Invalid character name"))
        return
    row = _char_find(session.db_conn, session.db_lock, account, name)
    if row is None:
        session.conn.sendall(_build_error_packet(1, "Character not found"))
        return
    player_id = int(row["uid"])
    map_code = 0
    session.logger.info(
        "Character login successful: %s (PlayerID: %d, Map: %d)",
        name, player_id, map_code,
    )
    session.conn.sendall(
        _wrap_proto_payload(_build_char_login_payload(name, player_id, map_code))
    )


def _handle_main_encrypted(session, body):
    if len(body) < 4:
        return
    proto, plaintext = _decrypt_proto_payload(body)
    session.logger.info("EncryptedPacket: proto=%04X", proto)
    if proto == PROTO_CREATE_CHAR:
        _handle_create_char(session, plaintext)
    elif proto == PROTO_DELETE_CHAR:
        _handle_delete_char(session, plaintext)
    elif proto == PROTO_CHAR_LOGIN:
        _handle_char_login(session, plaintext)
    else:
        session.logger.error("Unknown proto: %04X", proto)


def handle_gateway_loop(conn, addr, logger, db_conn, db_lock, args):
    session = MainSession(conn, addr, args, logger, db_conn, db_lock)
    try:
        while True:
            header = _recv_eof(conn, MAIN_HEADER_SIZE)
            if header is None:
                break
            total, _zero, ctl, cmd = MAIN_HEADER.unpack(header)
            logger.info("PacketDispatcher: length=%d ctl=%d cmd=%d", total, ctl, cmd)
            if total < MAIN_HEADER_SIZE:
                logger.error("Invalid packet length %d from %s:%d", total, addr[0], addr[1])
                break
            body = _recv_eof(conn, total - MAIN_HEADER_SIZE)
            if body is None:
                break
            if cmd == MAIN_CMD_LOGIN:
                _handle_main_login(session, body)
            elif cmd == MAIN_CMD_PROTO:
                _handle_main_encrypted(session, body)
            else:
                logger.error("Unknown cmd: %02X", cmd)
    except (ConnectionResetError, OSError) as e:
        logger.error("Session error from %s:%d: %s", addr[0], addr[1], e)
    finally:
        try:
            conn.close()
        except OSError:
            pass



def main(argv=None):
    p = base_parser("zoneserver")
    p.add_argument("-p", "--port", type=int, default=5000,
                   help="Listen port (default: 5000)")
    p.add_argument("-n", "--name", default="zone",
                   help="Zone name (default: zone)")
    p.add_argument("--login-host", default="127.0.0.1",
                   help="Login server host (default: 127.0.0.1)")
    p.add_argument("--login-port", type=int, default=3551,
                   help="Login server port (default: 3551)")
    p.add_argument("-d", "--db", default=DEFAULT_DB,
                   help="Database file path (default: data/db/zone.db)")
    p.add_argument("--account-host", default="127.0.0.1",
                   help="Account server host (default: 127.0.0.1)")
    p.add_argument("--account-port", type=int, default=3552,
                   help="Account server port (default: 3552)")
    p.add_argument("--lang", default="en",
                   help="Language code for data files (default: en)")
    p.add_argument("--external-ip", action="store_true",
                   help="Use external IP for registration (default: false)")
    args = p.parse_args(argv)

    logger = setup_logging(args.log_level)
    db_dir = os.path.dirname(args.db)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    db_conn = connect_db(args.db)
    init_db(db_conn)
    db_lock = threading.Lock()

    logger.info("=== Zoneserver Starting ===")
    logger.info("Configuration: port=%d, log-level=%s, db=%s", args.port, args.log_level, args.db)
    logger.info("-d, --db: %s", args.db)
    logger.info("--login-host: %s, --login-port: %d", args.login_host, args.login_port)
    logger.info("--account-host: %s, --account-port: %d", args.account_host, args.account_port)
    logger.info("--lang: %s", args.lang)
    logger.info("-n, --name: %s", args.name)
    logger.info("--external-ip: %s", args.external_ip)

    validate_data_files(logger, DEFAULT_DATA_DIR, args.lang)

    if args.external_ip:
        zone_ip = detect_external_ip(logger)
    else:
        zone_ip = "127.0.0.1"

    login_client = ZoneLoginClient(
        args.login_host, args.login_port, args.name, args.port,
        zone_ip, ZONE_CAPACITY, logger,
    )

    def on_listen():
        threading.Thread(target=login_client.run, daemon=True).start()

    def handle_sigterm(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, handle_sigterm)
    try:
        serve_forever(HOST, args.port,
                      lambda c, a: handle_gateway_loop(c, a, logger, db_conn, db_lock, args),
                      logger, "zoneserver", on_listen=on_listen)
    finally:
        login_client.shutdown()
        db_conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())