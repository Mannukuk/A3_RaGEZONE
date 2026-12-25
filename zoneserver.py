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
PROTO_WORLD_LOGIN = 0x1107
PROTO_LOGOUT = 0x1108
PROTO_MAP_CHANGE = 0x1110
PROTO_PLAYER_WARP = 0x1111
PROTO_MOVE_REQUEST = 0x1200
PROTO_MOVE = 0x1202
PROTO_NPC_SPAWN = 0x1300
PROTO_NPC_CLICK = 0x1308
PROTO_SKILL_TRAY = 0x1461
PROTO_CHAT_FILTERS = 0x1803
PROTO_FRIEND_LIST = 0x2331
PROTO_FRIEND_STATUS = 0x2332

SETTINGS_MAGIC = b"A3ST"
SETTINGS_CHAT_FILTERS_SIZE = 6
SETTINGS_SKILL_TRAY_SIZE = 12
SETTINGS_BLOB_SIZE = 4 + SETTINGS_CHAT_FILTERS_SIZE + 1 + SETTINGS_SKILL_TRAY_SIZE


def _unpack_settings(blob):
    """Return (chat_filters_or_None, tray_page, skill_tray) from settings BLOB."""
    raw = bytes(blob) if blob else b""
    if len(raw) == SETTINGS_BLOB_SIZE and raw[:4] == SETTINGS_MAGIC:
        chat_filters = raw[4:4 + SETTINGS_CHAT_FILTERS_SIZE]
        tray_page = raw[4 + SETTINGS_CHAT_FILTERS_SIZE]
        skill_tray = raw[5 + SETTINGS_CHAT_FILTERS_SIZE:SETTINGS_BLOB_SIZE]
        return chat_filters, tray_page, skill_tray
    return None, 0, bytes(SETTINGS_SKILL_TRAY_SIZE)


def _pack_settings(chat_filters, tray_page, skill_tray):
    cf = bytes(chat_filters or b"")[:SETTINGS_CHAT_FILTERS_SIZE].ljust(
        SETTINGS_CHAT_FILTERS_SIZE, b"\x00",
    )
    st = bytes(skill_tray or b"")[:SETTINGS_SKILL_TRAY_SIZE].ljust(
        SETTINGS_SKILL_TRAY_SIZE, b"\x00",
    )
    return SETTINGS_MAGIC + cf + bytes([tray_page & 0xFF]) + st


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
    missing_cells = [code for code in map_codes if not map_data[code].cells]
    if missing_cells:
        logger.error(
            "Data health: %d map(s) have no cell data, players cannot walk there: %s",
            len(missing_cells), missing_cells,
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


CHAR_LIST_EQUIP_OFFSET = 0x1C
CHAR_LIST_EQUIP_ENTRY_SIZE = 16
CHAR_CREATE_EQUIP_OFFSET = 0x08


def _write_char_list_equipment(payload, offset, equipment_blob):
    """Write up to 10 x 16-byte preview entries (<id, code, attr, slot>)."""
    for index, (slot, record) in enumerate(
        _item_slots(equipment_blob, CHAR_EQUIPMENT_SLOTS)
    ):
        base = offset + index * CHAR_LIST_EQUIP_ENTRY_SIZE
        code, attr, _sn = struct.unpack("<III", record)
        struct.pack_into(
            "<IIII", payload, base,
            index + 1, code & ITEM_RECORD_VALID_MASK, attr, slot,
        )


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
        state = _char_info_unpack(row["info"])
        payload[base + 0x16] = state["career"]
        payload[base + 0x17] = state["nation"]
        struct.pack_into("<I", payload, base + 0x18, state["level"])
        _write_char_list_equipment(
            payload, base + CHAR_LIST_EQUIP_OFFSET, row["equipment"],
        )
    return bytes(payload)


def _build_create_response_payload(name, career, nation, equipment=None):
    payload = bytearray(0xBF)
    struct.pack_into("<I", payload, 0, PROTO_CREATE_CHAR)
    payload[4] = nation & 0xFF
    if equipment is not None:
        _write_char_list_equipment(payload, CHAR_CREATE_EQUIP_OFFSET, equipment)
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
    struct.pack_into("<I", payload, 26, player_id & 0xFFFFFFFF)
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
CHAR_INFO_OFF_STATS = 0x0A
CHAR_INFO_OFF_HP = 0x18
CHAR_INFO_OFF_MAP = 0x28
CHAR_INFO_OFF_X = 0x29
CHAR_INFO_OFF_Y = 0x2A
CHAR_INFO_OFF_SKILLS = 0x2C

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

# New character values from FUN_1400825a0.
# Base stats are stored as five u16: strength, magic, dexterity, vitality, mana.
CHAR_STATS_STRUCT = struct.Struct("<5H")
CAREER_MAGE = 2
CAREER_BASE_STATS = {
    0: (34, 0, 20, 34, 24),  # warrior
    1: (34, 0, 24, 29, 24),  # knight
    CAREER_MAGE: (0, 30, 16, 24, 44),
    3: (34, 0, 20, 29, 29),  # archer
}
# Starter equipment per career: {slot: (table_id << 10) | index} (0=offhand, 1=1H, 2=2H, 3=helm, 4=armor, 5=pants, 6=gloves, 7=boots).
CAREER_STARTER_EQUIP = {
    0: {  # warrior: Long Sword + Fenrir set
        2: 0x0400, 3: 0x0CD2, 4: 0x0CC8, 5: 0x0CCD, 6: 0x0CDC, 7: 0x0CD7,
    },
    1: {  # knight: Round Shield + Lukihoo + Err set
        0: 0x0CFA, 1: 0x0418, 3: 0x0CEB, 4: 0x0CE1, 5: 0x0CE6, 6: 0x0CF5, 7: 0x0CF0,
    },
    CAREER_MAGE: {  # mage: Rhen Staff + Pora set
        2: 0x0812, 3: 0x0D09, 4: 0x0CFF, 5: 0x0D04, 6: 0x0D13, 7: 0x0D0E,
    },
    3: {  # archer: Quiver (Small) + Deklle + Vleghina set
        0: 0x046E, 1: 0x0456, 3: 0x0E5D, 4: 0x0E49, 5: 0x0E53, 6: 0x0E71, 7: 0x0E67,
    },
}


def _starter_equipment(career):
    """Build the 120-byte starting equipment blob for a new character."""
    buf = bytearray(CHAR_EQUIPMENT_SIZE)
    items = CAREER_STARTER_EQUIP.get(career, {})
    for sn, (slot, code) in enumerate(sorted(items.items()), start=1):
        if 0 <= slot < CHAR_EQUIPMENT_SLOTS:
            off = slot * ITEM_RECORD_SIZE
            struct.pack_into("<III", buf, off, code & ITEM_RECORD_VALID_MASK, 0, sn)
    return bytes(buf)


DEFAULT_BASE_STATS = (15, 10, 12, 13, 10)
NEW_CHAR_HP = 100
NEW_CHAR_MP = 10
# nation: (map, x, y)
NATION_SPAWNS = {0: (1, 114, 135), 1: (7, 90, 80)}


def _nation_spawn(nation):
    return NATION_SPAWNS.get(nation, NATION_SPAWNS[0])


def _new_char_info(base_blob, nation, career, level):
    """Fill in the starting stats, HP/MP and position of a character."""
    map_code, x, y = _nation_spawn(nation)
    data = bytearray(_char_info_pack(
        base_blob, nation=nation, career=career, level=level,
        map_code=map_code, x=x, y=y,
    ))
    CHAR_STATS_STRUCT.pack_into(
        data, CHAR_INFO_OFF_STATS,
        *CAREER_BASE_STATS.get(career, DEFAULT_BASE_STATS),
    )
    struct.pack_into("<HH", data, CHAR_INFO_OFF_HP, NEW_CHAR_HP, NEW_CHAR_MP)
    if career == CAREER_MAGE:
        data[CHAR_INFO_OFF_SKILLS + 3] |= 0x80
    return bytes(data)


def _repair_char_info(blob, logger, name):
    """Make a stored info blob safe to enter the world with.

    Older versions of this server created characters without stats or HP and
    on a monster spawn, so those get the values of a new character.
    """
    state = _char_info_unpack(blob)
    if not any(CHAR_STATS_STRUCT.unpack_from(state["raw"], CHAR_INFO_OFF_STATS)):
        logger.warning("Character %s has no stats, applying the starting values", name)
        return _new_char_info(
            state["raw"], state["nation"], state["career"], state["level"],
        )
    map_data = MAP_DATA.get(state["map_code"])
    if map_data is None or not map_data.is_walkable(state["x"], state["y"]):
        map_code, x, y = _nation_spawn(state["nation"])
        logger.warning(
            "Character %s has an invalid position (map=%d, pos=%d,%d), "
            "moving to map=%d, pos=%d,%d",
            name, state["map_code"], state["x"], state["y"], map_code, x, y,
        )
        return _char_info_pack(state["raw"], map_code=map_code, x=x, y=y)
    return state["raw"]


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


def _char_info_unpack(blob):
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
        map_code = x = y = 0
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
               equipment_blob, inventory_blob, settings_blob=None):
    """Persist a character's info, equipment, inventory, and optional settings blobs."""
    if not account or not name:
        return False
    now = int(time.time())
    equipment = bytes(_normalize_item_blob(equipment_blob, CHAR_EQUIPMENT_SIZE))
    inventory = bytes(_normalize_item_blob(inventory_blob, CHAR_INVENTORY_SIZE))
    with db_lock:
        try:
            if settings_blob is not None:
                cursor = db_conn.execute(
                    "UPDATE characters SET last_save = ?, info = ?, "
                    "equipment = ?, inventory = ?, settings = ? "
                    "WHERE username = ? AND name = ?",
                    (now, bytes(info_blob), equipment, inventory,
                     bytes(settings_blob), account, name),
                )
            else:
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
    settings_blob = bytes(session.settings) if session.settings else None
    if not _char_save(
        session.db_conn, session.db_lock,
        session.account, session.char_name, info,
        bytes(equipment), bytes(inventory), settings_blob=settings_blob,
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
            "SELECT name, slot, created_at, last_save, info, equipment FROM characters "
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
        equipment = _starter_equipment(career)
        inventory = bytes(CHAR_INVENTORY_SIZE)
        info = _new_char_info(b"", nation, career, 1)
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
            "SELECT uid, name, slot, info, equipment, inventory, settings FROM characters "
            "WHERE username = ? AND name = ?",
            (account, name),
        ).fetchone()


MAP_HEADER_SIZE = 23
MAP_NAME_SIZE = 20
MAP_PORTAL_STRUCT = struct.Struct("<HBB2x")
MAP_PORTAL_SIZE = MAP_PORTAL_STRUCT.size
# After the portals: one u32 of flags per cell, 256 columns by 256 rows.
MAP_WIDTH = 256
MAP_CELLS_SIZE = MAP_WIDTH * MAP_WIDTH * 4
CELL_WALKABLE = 0x01
CELL_PORTAL_SHIFT = 11
CELL_PORTAL_NONE = 0x0F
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
                 spawn_source="unknown", portals=(), cells=b""):
        self.map_code = map_code
        self.name = name
        self.spawn_x = spawn_x
        self.spawn_y = spawn_y
        self.spawn_z = spawn_z
        self.spawn_source = spawn_source
        # (monster_id, x, y, field4, field6) from the map's .n_ndt file.
        self.spawns = spawns if spawns is not None else []
        # (destination map, x, y), referenced by index from the cell flags.
        self.portals = portals
        self.cells = cells

    def _cell_flags(self, x, y):
        if not self.cells:
            return CELL_PORTAL_NONE << CELL_PORTAL_SHIFT
        return struct.unpack_from("<I", self.cells, (y * MAP_WIDTH + x) * 4)[0]

    def is_walkable(self, x, y):
        return bool(self._cell_flags(x, y) & CELL_WALKABLE)

    def portal_at(self, x, y):
        """Return (destination map, x, y) of the portal on a cell, or None."""
        index = (self._cell_flags(x, y) >> CELL_PORTAL_SHIFT) & 0x0F
        if index == CELL_PORTAL_NONE or index >= len(self.portals):
            return None
        return self.portals[index]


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


def _read_map_file(path, lang="en"):
    """Read a .map file and return (area_name, portal_records, cells)."""
    try:
        with open(path, "rb") as f:
            header = f.read(MAP_HEADER_SIZE)
            if len(header) < MAP_HEADER_SIZE:
                return "", [], b""
            data = f.read(header[22] * MAP_PORTAL_SIZE)
            cells = f.read(MAP_CELLS_SIZE)
    except OSError:
        return "", [], b""
    if len(cells) < MAP_CELLS_SIZE:
        cells = b""
    raw_name = header[2:2 + MAP_NAME_SIZE].split(b"\x00", 1)[0]
    full_size = len(data) - len(data) % MAP_PORTAL_SIZE
    portals = [
        MAP_PORTAL_STRUCT.unpack_from(data, off)
        for off in range(0, full_size, MAP_PORTAL_SIZE)
    ]
    return _decode_map_name(raw_name, lang), portals, cells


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
        name, portals, cells = _read_map_file(
            os.path.join(map_dir, filename), lang,
        )
        maps.append((code, name or mc_names.get(code, ""), portals, cells))
        for dest, x, y in portals:
            arrivals.setdefault(dest, (x, y))
    result = {}
    for code, name, portals, cells in maps:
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
            portals, cells,
        )
    return result


MAP_DATA = _load_map_data("en")

NPC_ENTRY_SIZE = 44
NPC_ENTITY_ID_BASE = 0x10000000


def _load_npc_data():
    """Decrypt data/npc/NPC.ull and return {npc_id: raw_name_bytes}."""
    path = os.path.join(os.path.dirname(__file__), "data", "npc", "NPC.ull")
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
        buf[pos] = raw[pos] ^ MC_ULL_KEY[raw[pos - 1]] ^ (size & 0xFF) ^ ((size - pos) & 0xFF)
    count = struct.unpack_from("<I", buf, 0)[0]
    max_count = (len(buf) - 4) // NPC_ENTRY_SIZE
    result = {}
    for index in range(min(count, max_count)):
        off = 4 + index * NPC_ENTRY_SIZE
        npc_id = struct.unpack_from("<I", buf, off)[0]
        raw_name = bytes(buf[off + 4:off + 40]).split(b"\x00", 1)[0]
        result[npc_id] = raw_name[:0x1E]
    return result


# Maps .n_ndt direction byte (1=N..8=NW clockwise) to 0x1300 dir value (dx + dy * 256).
NPC_DIR_MAP = {
    1: -256, 2: -255, 3: 1, 4: 257, 5: 256, 6: 255, 7: -1, 8: -257,
}


def _build_npc_spawn_payload(entity_id, npc_id, name_bytes, x, y, direction=0):
    """Build 0x1300 NPC spawn payload (0x4D bytes; client spawns NPCs when id >= 600)."""
    payload = bytearray(0x4D)
    struct.pack_into("<I", payload, 0x00, PROTO_NPC_SPAWN)
    payload[0x04] = 0xFF
    struct.pack_into("<i", payload, 0x0B, direction)
    struct.pack_into("<H", payload, 0x14, npc_id & 0xFFFF)
    raw_name = bytes(name_bytes)[:0x1E]
    payload[0x18:0x18 + len(raw_name)] = raw_name
    struct.pack_into("<I", payload, 0x3D, entity_id & 0xFFFFFFFF)
    struct.pack_into("<I", payload, 0x49, (x & 0xFF) | ((y & 0xFF) << 8))
    return bytes(payload)


def _send_map_npcs(session, map_code):
    """Send 0x1300 spawn packets for all NPCs placed on map_code."""
    map_data = MAP_DATA.get(map_code)
    if map_data is None:
        return
    sent = 0
    for idx, spawn in enumerate(map_data.spawns):
        npc_id, x, y, _f4, f6 = spawn
        name_bytes = NPC_DATA.get(npc_id)
        if name_bytes is None:
            continue
        entity_id = NPC_ENTITY_ID_BASE + (map_code << 16) + idx
        direction = NPC_DIR_MAP.get(f6 & 0xFF, 0)
        session.conn.sendall(_wrap_proto_payload(
            _build_npc_spawn_payload(entity_id, npc_id, name_bytes, x, y, direction),
        ))
        sent += 1
    if sent:
        session.logger.info("Sent %d NPCs for map %d", sent, map_code)


NPC_DATA = _load_npc_data()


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
        map_data = MAP_DATA.get(map_code)
        self.area_name = map_data.name if map_data else ""
        if x is None:
            x = (map_data and map_data.spawn_x) or 0
        if y is None:
            y = (map_data and map_data.spawn_y) or 0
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

    def move_to_map(self, map_code, x, y):
        self.map_code = map_code
        self.area_name = MAP_DATA[map_code].name
        self.x = x
        self.y = y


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
        # Set after a map change notice until the client asks for its position.
        self.changing_map = False
        self.equipment = bytearray(CHAR_EQUIPMENT_SIZE)
        self.inventory = bytearray(CHAR_INVENTORY_SIZE)
        self.settings = bytearray()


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
        _wrap_proto_payload(_build_create_response_payload(
            name, career, nation, equipment=_starter_equipment(career),
        ))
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
    if session.world is not None:
        # Store where the previous character stood before replacing it.
        _save_session_character(session)
        session.world = None
    row = _char_find(session.db_conn, session.db_lock, account, name)
    if row is None:
        session.conn.sendall(_build_error_packet(1, "Character not found"))
        return
    player_id = int(row["uid"])
    state = _char_info_unpack(
        _repair_char_info(row["info"], session.logger, name)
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
    session.settings = bytearray(row["settings"] or b"")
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


def _write_world_stats(payload, info, career):
    """Write base and derived stats, HP and MP (FUN_14016c580, FUN_14016be40).

    Bonuses from equipment, skills and levels above 160 are not included.
    """
    stats = CHAR_STATS_STRUCT.unpack_from(info, CHAR_INFO_OFF_STATS)
    strength, magic, dexterity, vitality, mana = stats
    hp, mp = struct.unpack_from("<HH", info, CHAR_INFO_OFF_HP)
    max_hp = min(vitality * 4, 0xFFFF)
    max_mp = min(mana * 4, 0xFFFF)
    is_mage = career == CAREER_MAGE
    CHAR_STATS_STRUCT.pack_into(payload, 0x008, *stats)
    struct.pack_into("<II", payload, 0x012, vitality * 160, mana * 160)
    # Nothing on this server can revive a character, so never enter with 0 HP.
    struct.pack_into("<HH", payload, 0x01A, min(hp, max_hp) or max_hp, min(mp, max_mp))
    struct.pack_into("<H", payload, 0x01E, 0 if is_mage else strength // 2)
    struct.pack_into("<H", payload, 0x020, magic // 2 if is_mage else 0)
    struct.pack_into("<H", payload, 0x022, dexterity // 2)
    struct.pack_into("<HH", payload, 0x030, max_hp, max_mp)


def _build_world_login_payload(world):
    """Build the original 0x1107 world login response (0x683 bytes)."""
    payload = bytearray(0x683)
    struct.pack_into("<I", payload, 0x000, PROTO_WORLD_LOGIN)
    struct.pack_into("<H", payload, 0x004, 1)
    info = bytes(world.info)
    if len(info) < CHAR_INFO_SIZE:
        info = info.ljust(CHAR_INFO_SIZE, b"\x00")
    # Header fields copied from real persisted character info.
    struct.pack_into("<H", payload, 0x006, struct.unpack_from("<H", info, 0x08)[0])
    _write_world_stats(payload, info, world.career)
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
    # The packet repeats the character name, but the client leaves the career
    # and map fields uninitialised, so only the selected character counts.
    if not session.char_loaded:
        session.logger.error("WorldLogin without a selected character")
        return
    session.changing_map = False
    session.world = WorldState(
        session.player_id, session.char_name, session.map_code,
        level=session.level, x=session.char_x, y=session.char_y, z=session.char_z,
        career=session.career, nation=session.nation, exp=session.exp,
        info=session.char_info,
        equipment=session.equipment, inventory=session.inventory,
    )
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
    chat_filters, _tray_page, _skill_tray = _unpack_settings(session.settings)
    if chat_filters is not None:
        cf_payload = bytearray(0x0F)
        struct.pack_into("<I", cf_payload, 0, PROTO_CHAT_FILTERS)
        cf_payload[9:15] = chat_filters
        session.conn.sendall(_wrap_proto_payload(bytes(cf_payload)))
    _send_map_npcs(session, session.world.map_code)


def _read_move_target(session, plaintext, label):
    """Return (x, y, allowed) for a move packet, or None if it must be dropped."""
    if len(plaintext) < 0x0F:
        session.logger.error("%s packet too short", label)
        return None
    if session.world is None:
        session.logger.error("%s before world login", label)
        return None
    x, y = plaintext[7], plaintext[8]
    map_data = MAP_DATA.get(session.world.map_code)
    allowed = (
        not session.changing_map
        and map_data is not None
        and map_data.is_walkable(x, y)
    )
    return x, y, allowed


def _handle_move_request(session, plaintext):
    """0x1200: the client asks to walk to a cell and waits for the answer.

    With the allowed flag set it finds the path itself and reports each cell
    it reaches with 0x1202. With the flag clear it stays where it is.
    """
    target = _read_move_target(session, plaintext, "MoveRequest")
    if target is None:
        return
    x, y, allowed = target
    session.logger.debug("MoveRequest: %s to (%d,%d) allowed=%s",
                         session.world.name, x, y, allowed)
    payload = bytearray(0x0D)
    struct.pack_into("<I", payload, 0, PROTO_MOVE_REQUEST)
    payload[4] = 1
    payload[5] = 1 if allowed else 0
    payload[8] = x
    payload[9] = y
    session.conn.sendall(_wrap_proto_payload(bytes(payload)))


def _handle_move(session, plaintext):
    """0x1202: the client reached a cell. There is no reply unless it is a portal."""
    target = _read_move_target(session, plaintext, "Move")
    if target is None:
        return
    x, y, allowed = target
    world = session.world
    if not allowed:
        session.logger.warning("Move: %s to (%d,%d) on map %d rejected",
                               world.name, x, y, world.map_code)
        return
    portal = MAP_DATA[world.map_code].portal_at(x, y)
    if portal is None or portal[0] not in MAP_DATA:
        world.x = x
        world.y = y
        return
    session.logger.info("Portal: %s from map %d (%d,%d) to map %d (%d,%d)",
                        world.name, world.map_code, x, y, *portal)
    world.move_to_map(*portal)
    # The client loads the new map and then asks for its position with 0x1111.
    session.changing_map = True
    payload = bytearray(0x0B)
    struct.pack_into("<I", payload, 0, PROTO_MAP_CHANGE)
    payload[9] = world.map_code
    session.conn.sendall(_wrap_proto_payload(bytes(payload)))


def _handle_player_warp(session, plaintext):
    """0x1111: the client has loaded a new map and asks where it stands."""
    if len(plaintext) < 0x0F:
        session.logger.error("PlayerWarp packet too short")
        return
    if session.world is None:
        session.logger.error("PlayerWarp before world login")
        return
    session.changing_map = False
    payload = bytearray(9)
    struct.pack_into("<I", payload, 0, PROTO_PLAYER_WARP)
    payload[5] = session.world.x
    payload[6] = session.world.y
    session.conn.sendall(_wrap_proto_payload(bytes(payload)))
    _send_map_npcs(session, session.world.map_code)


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


def _handle_logout(session, _plaintext):
    """0x1108: save character state, leave world, and acknowledge logout."""
    char_name = session.char_name
    if session.account and char_name:
        _save_session_character(session)
    session.player_id = 0
    session.char_name = ""
    session.world = None
    session.char_loaded = False
    session.changing_map = False
    session.settings = bytearray()
    payload = bytearray(6)
    struct.pack_into("<I", payload, 0, PROTO_LOGOUT)
    session.conn.sendall(_wrap_proto_payload(bytes(payload)))
    session.logger.info("Logout acknowledged for character: %s", char_name or "(none)")


def _handle_skill_tray(session, plaintext):
    """0x1461: persist skill tray page (payload[6]) and 12-byte slots (payload[7:19])."""
    if len(plaintext) < 19:
        session.logger.debug("SkillTray packet too short (%d bytes)", len(plaintext))
        return
    chat_filters, _old_page, _old_tray = _unpack_settings(session.settings)
    tray_page = plaintext[6]
    skill_tray = bytes(plaintext[7:19])
    session.settings = bytearray(_pack_settings(chat_filters, tray_page, skill_tray))
    session.logger.debug("SkillTray saved: page=%d", tray_page)


def _handle_chat_filters(session, plaintext):
    """0x1803: persist 3 x u16 chat tab filter bitfields (payload[4:10])."""
    if len(plaintext) < 10:
        session.logger.debug("ChatFilters packet too short (%d bytes)", len(plaintext))
        return
    _old_cf, tray_page, skill_tray = _unpack_settings(session.settings)
    chat_filters = bytes(plaintext[4:10])
    session.settings = bytearray(_pack_settings(chat_filters, tray_page, skill_tray))
    session.logger.debug("ChatFilters saved: %s", chat_filters.hex())


def _handle_friend_stub(session, proto, plaintext):
    """0x2331 / 0x2332: Friend/Social requests acknowledged quietly until implemented."""
    session.logger.debug("Friend packet proto=%04X len=%d ignored", proto, len(plaintext))


def _handle_npc_click(session, plaintext):
    """0x1308: echo clicked npc_id so the client opens its NPC dialog."""
    if len(plaintext) < 9:
        return
    npc_id = struct.unpack_from("<H", plaintext, 7)[0]
    payload = bytearray(0x0F)
    struct.pack_into("<I", payload, 0, PROTO_NPC_CLICK)
    struct.pack_into("<H", payload, 7, npc_id)
    session.conn.sendall(_wrap_proto_payload(bytes(payload)))
    session.logger.info("NpcClick: npc_id=%d", npc_id)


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
    elif proto == PROTO_WORLD_LOGIN:
        _handle_world_login(session, plaintext)
    elif proto == PROTO_LOGOUT:
        _handle_logout(session, plaintext)
    elif proto == PROTO_MOVE_REQUEST:
        _handle_move_request(session, plaintext)
    elif proto == PROTO_MOVE:
        _handle_move(session, plaintext)
    elif proto == PROTO_PLAYER_WARP:
        _handle_player_warp(session, plaintext)
    elif proto == PROTO_NPC_CLICK:
        _handle_npc_click(session, plaintext)
    elif proto == PROTO_SKILL_TRAY:
        _handle_skill_tray(session, plaintext)
    elif proto == PROTO_CHAT_FILTERS:
        _handle_chat_filters(session, plaintext)
    elif proto == 0x1900:
        _handle_player_option(session, plaintext)
    elif proto in (PROTO_FRIEND_LIST, PROTO_FRIEND_STATUS):
        _handle_friend_stub(session, proto, plaintext)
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