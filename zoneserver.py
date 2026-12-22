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


DB_TABLES = (
    "characters", "bank", "clans", "clans_new", "alliances",
    "database_version",
)


def check_data_health(logger, db_conn, map_data, data_dir):
    """Log data health checks and a short summary before players connect."""
    map_dir = os.path.join(data_dir, "map")
    map_codes = sorted(map_data)
    missing_names = [code for code in map_codes if not map_data[code].name]
    unknown_spawns = [
        code for code in map_codes if map_data[code].spawn_source == "unknown"
    ]
    missing_spawn_files = [
        code for code in map_codes
        if not os.path.isfile(os.path.join(map_dir, "%d.n_ndt" % code))
    ]
    spawn_files = len(map_codes) - len(missing_spawn_files)
    try:
        rows = db_conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
        tables = {row[0] for row in rows}
    except sqlite3.Error as e:
        logger.error("Data health: cannot read database tables: %s", e)
        tables = set()
    missing_tables = [name for name in DB_TABLES if name not in tables]
    logger.info(
        "Data health summary: maps=%d, missing names=%d, unknown spawn sources=%d, "
        "spawn files=%d, db tables=%d/%d",
        len(map_codes), len(missing_names), len(unknown_spawns),
        spawn_files, len(DB_TABLES) - len(missing_tables), len(DB_TABLES),
    )
    if missing_names:
        logger.warning(
            "Data health: %d map(s) have no name: %s",
            len(missing_names), missing_names,
        )
    if unknown_spawns:
        logger.warning(
            "Data health: %d map(s) have unknown spawn source: %s",
            len(unknown_spawns), unknown_spawns,
        )
    if missing_spawn_files:
        logger.info(
            "Data health: %d map(s) have no .n_ndt spawn file: %s",
            len(missing_spawn_files), missing_spawn_files,
        )
    if missing_tables:
        logger.error(
            "Data health: missing database table(s): %s", missing_tables,
        )
    return {
        "maps": len(map_codes),
        "missing_names": missing_names,
        "unknown_spawns": unknown_spawns,
        "spawn_files": spawn_files,
        "missing_tables": missing_tables,
    }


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
    for pos in range(0, (limit // 4) * 4, 4):
        key = 0x04C478BD
        for i in range(4):
            idx = 4 + pos + i
            c = buf[idx] ^ ((key >> 8) & 0xFF)
            buf[idx] = c
            key = ((key + c) * 0x241AE7 + 0x15DCB2) & 0xFFFFFFFF
    return bytes(buf)


def _decrypt_proto_payload(payload):
    """Decrypt a cmd 0xFF payload as in DispatchPacket."""
    buf = bytearray(payload)
    enc = struct.unpack_from("<I", buf, 0)[0]
    proto = ((enc * 0xAAF29BF3) & 0xFFFFFFFF) >> 16
    limit = len(buf) - 4
    for pos in range(0, (limit // 4) * 4, 4):
        key = 0x04C478BD
        for i in range(4):
            idx = 4 + pos + i
            c = buf[idx]
            buf[idx] = c ^ ((key >> 8) & 0xFF)
            key = ((key + c) * 0x241AE7 + 0x15DCB2) & 0xFFFFFFFF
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


CHAR_INFO_SIZE = 0x64
CHAR_INFO_OFF_NATION = 0x00
CHAR_INFO_OFF_CAREER = 0x01
CHAR_INFO_OFF_LEVEL = 0x02
CHAR_INFO_OFF_MAP = 0x28
CHAR_INFO_OFF_X = 0x29
CHAR_INFO_OFF_Y = 0x2A

# Item slot blobs from the original characters table: 10 equipment slots and
# 60 inventory slots, each a 12-byte record (<code|flags, attr, sn>).
CHAR_EQUIPMENT_SLOTS = 10
CHAR_INVENTORY_SLOTS = 60
ITEM_RECORD_SIZE = 12
CHAR_EQUIPMENT_SIZE = CHAR_EQUIPMENT_SLOTS * ITEM_RECORD_SIZE
CHAR_INVENTORY_SIZE = CHAR_INVENTORY_SLOTS * ITEM_RECORD_SIZE
ITEM_RECORD_VALID_MASK = 0x3FFF
WORLD_ITEM_ENTRY_SIZE = 20
WORLD_INVENTORY_OFFSET = 0x10A
WORLD_EQUIPMENT_OFFSET = 0x5BB


def _char_info_pack(base_blob, nation=None, career=None, level=None,
                    map_code=None, x=None, y=None, exp=None):
    """Update the real 100-byte character info blob used by the game."""
    raw = bytes(base_blob) if base_blob else b""
    data = bytearray(raw[:CHAR_INFO_SIZE])
    if len(data) < CHAR_INFO_SIZE:
        data.extend(b"\x00" * (CHAR_INFO_SIZE - len(data)))
    if nation is not None:
        data[CHAR_INFO_OFF_NATION] = nation & 0xFF
    if career is not None:
        data[CHAR_INFO_OFF_CAREER] = career & 0xFF
    if level is not None:
        struct.pack_into("<H", data, CHAR_INFO_OFF_LEVEL, level & 0xFFFF)
    if exp is not None:
        struct.pack_into("<I", data, 4, exp & 0xFFFFFFFF)
    if map_code is not None:
        data[CHAR_INFO_OFF_MAP] = map_code & 0xFF
    if x is not None:
        data[CHAR_INFO_OFF_X] = x & 0xFF
    if y is not None:
        data[CHAR_INFO_OFF_Y] = y & 0xFF
    return bytes(data)


def _char_info_unpack(blob, default_map=0, default_x=0, default_y=0):
    """Read level, map and position from a character info blob."""
    raw = bytes(blob) if blob else b""
    data = bytearray(raw[:CHAR_INFO_SIZE])
    if len(data) < CHAR_INFO_SIZE:
        data.extend(b"\x00" * (CHAR_INFO_SIZE - len(data)))
    nation = data[CHAR_INFO_OFF_NATION] if len(raw) >= 2 else 0
    career = data[CHAR_INFO_OFF_CAREER] if len(raw) >= 2 else 0
    level = struct.unpack_from("<H", data, CHAR_INFO_OFF_LEVEL)[0] if len(raw) >= 4 else 1
    if level == 0:
        level = 1
    exp = struct.unpack_from("<I", data, 4)[0] if len(raw) >= 8 else 0
    if len(raw) >= CHAR_INFO_OFF_Y + 1:
        map_code = data[CHAR_INFO_OFF_MAP]
        x = data[CHAR_INFO_OFF_X]
        y = data[CHAR_INFO_OFF_Y]
    else:
        map_code = default_map
        x = default_x
        y = default_y
    return {
        "nation": nation,
        "career": career,
        "level": level,
        "exp": exp,
        "map_code": map_code,
        "x": x,
        "y": y,
        "raw": bytes(data),
    }


def _normalize_item_blob(blob, size):
    """Pad or trim an item slot blob to the original fixed size."""
    raw = bytes(blob) if blob else b""
    return bytearray(raw[:size].ljust(size, b"\x00"))


def _item_slots(blob, slot_count):
    """Return (slot, 12-byte record) pairs for valid items in a slot blob."""
    data = _normalize_item_blob(blob, slot_count * ITEM_RECORD_SIZE)
    slots = []
    for slot in range(slot_count):
        off = slot * ITEM_RECORD_SIZE
        record = bytes(data[off:off + ITEM_RECORD_SIZE])
        if struct.unpack_from("<I", record, 0)[0] & ITEM_RECORD_VALID_MASK:
            slots.append((slot, record))
    return slots


def _write_world_item_entries(payload, offset, slots, next_id):
    """Write 20-byte entries: runtime item ID, 12-byte record, slot index."""
    for index, (slot, record) in enumerate(slots):
        base = offset + index * WORLD_ITEM_ENTRY_SIZE
        if base + WORLD_ITEM_ENTRY_SIZE > len(payload):
            break
        struct.pack_into("<I", payload, base, next_id & 0xFFFFFFFF)
        payload[base + 4:base + 4 + ITEM_RECORD_SIZE] = record
        struct.pack_into("<I", payload, base + 16, slot & 0xFFFFFFFF)
        next_id += 1
    return next_id


def _char_save(db_conn, db_lock, account, name, info_blob,
               equipment_blob, inventory_blob):
    """Persist a character's info, equipment and inventory blobs."""
    if not account or not name:
        return False
    now = int(time.time())
    equipment = bytes(_normalize_item_blob(equipment_blob, CHAR_EQUIPMENT_SIZE))
    inventory = bytes(_normalize_item_blob(inventory_blob, CHAR_INVENTORY_SIZE))
    with db_lock:
        try:
            cursor = db_conn.execute(
                "UPDATE characters SET last_save = ?, info = ?, "
                "equipment = ?, inventory = ? "
                "WHERE username = ? AND name = ?",
                (now, bytes(info_blob), equipment, inventory, account, name),
            )
            db_conn.commit()
        except sqlite3.Error:
            db_conn.rollback()
            return False
    return cursor.rowcount > 0


def _save_session_character(session):
    """Save current world state for the logged-in character."""
    if not session.account or not session.char_name:
        return False
    level = session.level
    map_code = session.map_code
    x = session.char_x
    y = session.char_y
    equipment = session.equipment
    inventory = session.inventory
    if session.world is not None:
        level = session.world.level
        map_code = session.world.map_code
        x = session.world.x
        y = session.world.y
        equipment = session.world.equipment
        inventory = session.world.inventory
    info = _char_info_pack(
        session.char_info, level=level, map_code=map_code, x=x, y=y,
    )
    equipment = _normalize_item_blob(equipment, CHAR_EQUIPMENT_SIZE)
    inventory = _normalize_item_blob(inventory, CHAR_INVENTORY_SIZE)
    if not _char_save(
        session.db_conn, session.db_lock,
        session.account, session.char_name, info,
        bytes(equipment), bytes(inventory),
    ):
        session.logger.error("Failed to save character: %s", session.char_name)
        return False
    session.char_info = bytearray(info)
    session.equipment = bytearray(equipment)
    session.inventory = bytearray(inventory)
    session.level = level
    session.map_code = map_code & 0xFF
    session.char_x = x & 0xFF
    session.char_y = y & 0xFF
    session.logger.info(
        "Character saved: %s (level=%d, map=%d, pos=%d,%d)",
        session.char_name, level, map_code & 0xFF,
        x & 0xFF, y & 0xFF,
    )
    return True


def _char_list(db_conn, db_lock, account):
    with db_lock:
        return db_conn.execute(
            "SELECT name, slot, created_at, last_save FROM characters "
            "WHERE username = ? ORDER BY slot",
            (account,),
        ).fetchall()


def _char_create(db_conn, db_lock, account, name, career=0, nation=0):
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
        equipment = bytes(CHAR_EQUIPMENT_SIZE)
        inventory = bytes(CHAR_INVENTORY_SIZE)
        map0 = MAP_DATA[0]
        spawn_x, spawn_y = map0.spawn_x, map0.spawn_y
        info = _char_info_pack(
            b"", nation=nation, career=career, level=1,
            map_code=0, x=spawn_x, y=spawn_y,
        )
        try:
            db_conn.execute(
                "INSERT INTO characters (username, name, slot, created_at, last_save, "
                "info, equipment, inventory, pets, active_pet, settings, clan_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (account, name, slot, now, now, info,
                 equipment, inventory, empty, empty, empty, 0),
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
            "SELECT uid, name, slot, info, equipment, inventory FROM characters "
            "WHERE username = ? AND name = ?",
            (account, name),
        ).fetchone()


MAP_HEADER_SIZE = 23
MAP_NAME_SIZE = 20
MAP_PORTAL_STRUCT = struct.Struct("<HBB2x")
MAP_PORTAL_SIZE = MAP_PORTAL_STRUCT.size
MC_ENTRY_SIZE = 56
# Key table for FUN_1402729e0 (256-byte string embedded in zoneserver).
MC_ULL_KEY = (
    b"      #### For our everlasting love. From 24 Dec, 1994. ####        "
    b"Ooops. Who are you? You are not supposed to read this message. "
    b"Please close this, Enjoy our game A3, and always be happy~!         "
    b"- The Extra-Terrestrial -"
) + b" " * 32


class MapData:
    def __init__(self, map_code, name, spawn_x, spawn_y, spawn_z, spawns=None,
                 spawn_source="unknown"):
        self.map_code = map_code
        self.name = name
        self.spawn_x = spawn_x
        self.spawn_y = spawn_y
        self.spawn_z = spawn_z
        self.spawn_source = spawn_source
        # (monster_id, x, y, field4, field6) from the map's .n_ndt file.
        self.spawns = spawns if spawns is not None else []


def _decode_map_name(raw, lang="en"):
    if not raw:
        return ""
    if lang == "cn":
        encodings = ("cp936", "cp949", "utf-8")
    else:
        encodings = ("utf-8", "cp949", "cp936")
    for encoding in encodings:
        try:
            return raw.decode(encoding).strip()
        except UnicodeDecodeError:
            continue
    return raw.decode(encodings[-1], errors="replace").strip()


def _load_mc_names(map_dir, lang="en"):
    """Decrypt MC.ull and return {map_code: localized area name}."""
    path = os.path.join(map_dir, lang, "MC.ull")
    if not os.path.isfile(path):
        path = os.path.join(map_dir, "en", "MC.ull")
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError:
        return {}
    if len(raw) < 4:
        return {}
    size = len(raw)
    buf = bytearray(raw)
    for pos in range(size - 1, 0, -1):
        buf[pos] = (
            raw[pos]
            ^ MC_ULL_KEY[raw[pos - 1]]
            ^ (size & 0xFF)
            ^ ((size - pos) & 0xFF)
        )
    count = struct.unpack_from("<I", buf, 0)[0]
    max_count = (len(buf) - 4) // MC_ENTRY_SIZE
    result = {}
    for index in range(min(count, max_count)):
        off = 4 + index * MC_ENTRY_SIZE
        code = struct.unpack_from("<I", buf, off)[0]
        raw_name = bytes(buf[off + 0x18:off + 0x38]).split(b"\x00", 1)[0]
        name = _decode_map_name(raw_name, lang)
        if name:
            result[code] = name
    return result


def _read_map_header(path, lang="en"):
    """Read a .map header and return (area_name, portal_records)."""
    try:
        with open(path, "rb") as f:
            header = f.read(MAP_HEADER_SIZE)
            if len(header) < MAP_HEADER_SIZE:
                return "", []
            data = f.read(header[22] * MAP_PORTAL_SIZE)
    except OSError:
        return "", []
    raw_name = header[2:2 + MAP_NAME_SIZE].split(b"\x00", 1)[0]
    full_size = len(data) - len(data) % MAP_PORTAL_SIZE
    portals = [
        MAP_PORTAL_STRUCT.unpack_from(data, off)
        for off in range(0, full_size, MAP_PORTAL_SIZE)
    ]
    return _decode_map_name(raw_name, lang), portals


def _load_map_spawns(map_dir, code):
    path = os.path.join(map_dir, "%d.n_ndt" % code)
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return []
    spawns = []
    for off in range(0, len(data) - (len(data) % 8), 8):
        spawns.append(struct.unpack_from("<HBBHH", data, off))
    return spawns


def _load_map_data(lang="en"):
    map_dir = os.path.join(os.path.dirname(__file__), "data", "map")
    mc_names = _load_mc_names(map_dir, lang)
    try:
        map_files = sorted(
            (int(name[:-4]), name)
            for name in os.listdir(map_dir)
            if name.endswith(".map") and name[:-4].isdigit()
        )
    except OSError:
        map_files = []
    maps = []
    arrivals = {}
    for code, filename in map_files:
        name, portals = _read_map_header(
            os.path.join(map_dir, filename), lang,
        )
        maps.append((code, name or mc_names.get(code, "")))
        for dest, x, y in portals:
            arrivals.setdefault(dest, (x, y))
    result = {}
    for code, name in maps:
        spawns = _load_map_spawns(map_dir, code)
        if spawns:
            spawn_x, spawn_y = spawns[0][1], spawns[0][2]
            spawn_source = "n_ndt"
        elif code in arrivals:
            spawn_x, spawn_y = arrivals[code]
            spawn_source = "arrival"
        else:
            spawn_x = spawn_y = None
            spawn_source = "unknown"
        result[code] = MapData(
            code, name, spawn_x, spawn_y, 0, spawns, spawn_source,
        )
    return result


MAP_DATA = _load_map_data("en")


class WorldState:
    def __init__(self, player_id, name, map_code, level=1, x=None, y=None, z=0,
                 career=0, nation=0, exp=0, info=None,
                 equipment=None, inventory=None):
        self.player_id = player_id
        self.name = name
        self.map_code = map_code
        self.level = level
        self.career = career & 0xFF
        self.nation = nation & 0xFF
        self.exp = exp & 0xFFFFFFFF
        map_data = MAP_DATA.get(map_code, MAP_DATA[0])
        self.area_name = map_data.name
        if x is None:
            x = map_data.spawn_x or 0
        if y is None:
            y = map_data.spawn_y or 0
        self.x = x
        self.y = y
        self.z = z
        # Keep the old spawn_* names for callers that still read them.
        self.spawn_x = x
        self.spawn_y = y
        self.spawn_z = z
        if info:
            self.info = bytes(info)[:CHAR_INFO_SIZE].ljust(CHAR_INFO_SIZE, b"\x00")
        else:
            self.info = _char_info_pack(
                b"", nation=self.nation, career=self.career,
                level=self.level, exp=self.exp, map_code=self.map_code,
                x=self.x, y=self.y,
            )
        self.equipment = _normalize_item_blob(equipment, CHAR_EQUIPMENT_SIZE)
        self.inventory = _normalize_item_blob(inventory, CHAR_INVENTORY_SIZE)


class MainSession:
    def __init__(self, conn, addr, args, logger, db_conn, db_lock):
        self.conn = conn
        self.addr = addr
        self.args = args
        self.logger = logger
        self.db_conn = db_conn
        self.db_lock = db_lock
        self.account = ""
        self.player_id = 0
        self.char_name = ""
        self.map_code = 0
        self.level = 1
        self.nation = 0
        self.career = 0
        self.exp = 0
        self.char_x = 0
        self.char_y = 0
        self.char_z = 0
        self.char_info = bytearray(CHAR_INFO_SIZE)
        self.char_loaded = False
        self.world = None
        self.equipment = bytearray(CHAR_EQUIPMENT_SIZE)
        self.inventory = bytearray(CHAR_INVENTORY_SIZE)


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
    ok, error, slot = _char_create(
        session.db_conn, session.db_lock, account, name,
        career=career, nation=nation,
    )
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
    if session.char_name == name:
        session.player_id = 0
        session.char_name = ""
        session.map_code = 0
        session.level = 1
        session.char_x = 0
        session.char_y = 0
        session.char_z = 0
        session.char_info = bytearray(CHAR_INFO_SIZE)
        session.char_loaded = False
        session.world = None
        session.equipment = bytearray(CHAR_EQUIPMENT_SIZE)
        session.inventory = bytearray(CHAR_INVENTORY_SIZE)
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
    map0 = MAP_DATA[0]
    default_x, default_y = map0.spawn_x, map0.spawn_y
    state = _char_info_unpack(
        row["info"], default_map=0, default_x=default_x, default_y=default_y,
    )
    map_code = state["map_code"]
    session.player_id = player_id
    session.char_name = name
    session.map_code = map_code
    session.level = state["level"]
    session.nation = state["nation"]
    session.career = state["career"]
    session.exp = state["exp"]
    session.char_x = state["x"]
    session.char_y = state["y"]
    session.char_z = 0
    session.char_info = bytearray(state["raw"])
    session.equipment = _normalize_item_blob(
        row["equipment"], CHAR_EQUIPMENT_SIZE,
    )
    session.inventory = _normalize_item_blob(
        row["inventory"], CHAR_INVENTORY_SIZE,
    )
    session.char_loaded = True
    session.logger.info(
        "Character login successful: %s (PlayerID: %d, Map: %d)",
        name, player_id, map_code,
    )
    session.logger.info(
        "Character state loaded: %s (level=%d, map=%d, pos=%d,%d)",
        name, session.level, map_code, session.char_x, session.char_y,
    )
    session.conn.sendall(
        _wrap_proto_payload(_build_char_login_payload(name, player_id, map_code))
    )


def _build_world_login_payload(world):
    """Build the original 0x1107 world login response (0x683 bytes)."""
    payload = bytearray(0x683)
    struct.pack_into("<I", payload, 0x000, 0x1107)
    struct.pack_into("<H", payload, 0x004, 1)
    info = bytes(world.info)
    if len(info) < CHAR_INFO_SIZE:
        info = info.ljust(CHAR_INFO_SIZE, b"\x00")
    # Header fields copied from real persisted character info.
    struct.pack_into("<H", payload, 0x006, struct.unpack_from("<H", info, 0x08)[0])
    struct.pack_into("<H", payload, 0x01A, struct.unpack_from("<H", info, 0x18)[0])
    struct.pack_into("<H", payload, 0x01C, struct.unpack_from("<H", info, 0x1A)[0])
    name = world.name.encode("utf-8", errors="replace")[:0x15]
    payload[0x04E:0x04E + len(name)] = name
    payload[0x063] = world.career & 0xFF
    struct.pack_into("<H", payload, 0x064, world.level & 0xFFFF)
    struct.pack_into("<I", payload, 0x066, world.exp & 0xFFFFFFFF)
    struct.pack_into("<I", payload, 0x06A, world.map_code & 0xFF)
    position = (int(world.x) & 0xFF) | ((int(world.y) & 0xFF) << 8)
    struct.pack_into("<I", payload, 0x06E, position)
    info_fields = (
        (0x072, 0x2C), (0x076, 0x30), (0x07A, 0x34),
        (0x07E, 0x38), (0x082, 0x3C), (0x086, 0x40),
        (0x08A, 0x60), (0x092, 0x24),
        (0x096, 0x1C), (0x09A, 0x20), (0x09E, 0x14),
    )
    for out_offset, info_offset in info_fields:
        value = struct.unpack_from("<I", info, info_offset)[0]
        struct.pack_into("<I", payload, out_offset, value)
    struct.pack_into("<I", payload, 0x08E, info[0])
    next_id = 1
    next_id = _write_world_item_entries(
        payload, WORLD_EQUIPMENT_OFFSET,
        _item_slots(world.equipment, CHAR_EQUIPMENT_SLOTS), next_id,
    )
    _write_world_item_entries(
        payload, WORLD_INVENTORY_OFFSET,
        _item_slots(world.inventory, CHAR_INVENTORY_SLOTS), next_id,
    )
    return bytes(payload)


def _handle_world_login(session, plaintext):
    if len(plaintext) < 0x1E:
        session.logger.error("WorldLogin packet too short")
        return
    value = struct.unpack_from("<I", plaintext, 0x04)[0]
    packet_map = struct.unpack_from("<H", plaintext, 0x1A)[0]
    if packet_map == 0:
        map_code = session.map_code
    else:
        map_code = packet_map
    map_data = MAP_DATA.get(map_code, MAP_DATA[0])
    if session.char_loaded and map_code == session.map_code:
        x = session.char_x
        y = session.char_y
        z = session.char_z
    else:
        x = map_data.spawn_x or 0
        y = map_data.spawn_y or 0
        z = map_data.spawn_z
    session.world = WorldState(
        session.player_id or value, session.char_name, map_code,
        level=session.level, x=x, y=y, z=z,
        career=session.career, nation=session.nation, exp=session.exp,
        info=session.char_info,
        equipment=session.equipment, inventory=session.inventory,
    )
    session.map_code = map_code
    session.char_x = x
    session.char_y = y
    session.char_z = z
    session.logger.info("WorldLogin: player=%s (id=%u) map=%s (%u) spawn=(%d,%d,%d)",
                        session.world.name, session.world.player_id,
                        session.world.area_name, session.world.map_code,
                        session.world.spawn_x, session.world.spawn_y,
                        session.world.spawn_z)
    if session.account and session.char_name:
        _save_session_character(session)
    session.logger.info(
        "ObjectStore login response sent for player: %s (Level: %u, Career: %u)",
        session.world.name, session.world.level, session.world.career,
    )
    session.conn.sendall(_wrap_proto_payload(_build_world_login_payload(session.world)))
    payload = bytearray(0x62)
    struct.pack_into("<I", payload, 0, 0x1800)
    area = session.world.area_name.encode("utf-8", errors="replace")[:63]
    payload[10:10 + len(area)] = area
    player = session.world.name.encode("utf-8", errors="replace")[:12]
    payload[85:85 + len(player)] = player
    session.conn.sendall(_wrap_proto_payload(bytes(payload)))


def _handle_player_option(session, plaintext):
    if len(plaintext) < 0x0F:
        session.logger.error("PlayerOption packet too short")
        return
    option = plaintext[7]
    session.logger.info("PlayerOption: option=0x%02X", option)
    payload = bytearray(9)
    struct.pack_into("<I", payload, 0, 0x1900)
    struct.pack_into("<H", payload, 4, 0)
    payload[6] = 0
    payload[7] = option & 0xFF
    payload[8] = 0
    session.conn.sendall(_wrap_proto_payload(bytes(payload)))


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
    elif proto == 0x1107:
        _handle_world_login(session, plaintext)
    elif proto == 0x1900:
        _handle_player_option(session, plaintext)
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
        if session.account and session.char_name:
            _save_session_character(session)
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
    global MAP_DATA
    MAP_DATA = _load_map_data(args.lang)
    check_data_health(logger, db_conn, MAP_DATA, DEFAULT_DATA_DIR)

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