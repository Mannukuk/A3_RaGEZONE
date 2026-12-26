#!/usr/bin/env python3
import os
import random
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
PROTO_NPC_WARP = 0x1112  # Return2Here
PROTO_ENTRY_CHECK = 0x1114  # SubmapInfo
PROTO_MOVE_REQUEST = 0x1200
PROTO_MOVE = 0x1202
PROTO_NPC_SPAWN = 0x1300
PROTO_NPC_FOLLOWUP = 0x1307  # ObjectNpc
PROTO_NPC_CLICK = 0x1308
PROTO_SKILL_TRAY = 0x1461
PROTO_ASK_HEAL = 0x1606
PROTO_ANS_HEAL = 0x1607
PROTO_SHUE_BUY = 0x11A5  # PetBuy
PROTO_SHUE_FEED = 0x11A7  # FeedPet
PROTO_ITEM_DROP = 0x1704
PROTO_ITEM_DROP_RES = 0x1705
PROTO_ITEM_MOVE = 0x1706
PROTO_ITEM_MOVE_RES = 0x1707
PROTO_ITEM_WEAR = 0x1708
PROTO_ITEM_WEAR_RES = 0x1710
PROTO_ITEM_UNEQUIP = 0x1711
PROTO_ITEM_UNEQUIP_RES = 0x1713
PROTO_SHOP_BUY = 0x1714
PROTO_SHOP_BUY_RES = 0x1715
PROTO_SHOP_SELL = 0x1716
PROTO_SHOP_SELL_RES = 0x1717
PROTO_ITEM_IDENTIFY = 0x1742
PROTO_ITEM_IDENTIFY_RES = 0x1743
PROTO_ITEM_USE_SPECIAL = 0x1736
PROTO_ITEM_USE_SPECIAL_RES = 0x1737
PROTO_USE_ITEM = 0x1748
PROTO_USE_POTION = 0x1767
PROTO_CASH_BALANCE = 0x1791
PROTO_CHAT_FILTERS = 0x1803
PROTO_QUEST_REQUEST = 0x2120
PROTO_FRIEND_LIST = 0x2331
PROTO_FRIEND_STATUS = 0x2332
PROTO_HS_HEAL = 0x501C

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
CHAR_INFO_OFF_HP_POT = 0x1C
CHAR_INFO_OFF_MP_POT = 0x20
CHAR_INFO_OFF_WOONZ = 0x24
CHAR_INFO_OFF_MAP = 0x28
CHAR_INFO_OFF_X = 0x29
CHAR_INFO_OFF_Y = 0x2A
CHAR_INFO_OFF_SKILLS = 0x2C

# Item slot blobs from the original characters table: 10 equipment slots and
# 60 inventory slots, each a 12-byte record (<code|flags, attr, sn>).
CHAR_EQUIPMENT_SLOTS = 10
CHAR_INVENTORY_SLOTS = 60
CHAR_SHUE_SLOTS = 5
ITEM_RECORD_SIZE = 12
CHAR_EQUIPMENT_SIZE = CHAR_EQUIPMENT_SLOTS * ITEM_RECORD_SIZE
CHAR_INVENTORY_SIZE = CHAR_INVENTORY_SLOTS * ITEM_RECORD_SIZE
CHAR_SHUE_SIZE = CHAR_SHUE_SLOTS * ITEM_RECORD_SIZE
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
                    map_code=None, x=None, y=None, exp=None,
                    hp=None, mp=None, woonz=None, hp_pot=None, mp_pot=None):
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
    if hp is not None:
        struct.pack_into("<H", data, CHAR_INFO_OFF_HP, hp & 0xFFFF)
    if mp is not None:
        struct.pack_into("<H", data, CHAR_INFO_OFF_HP + 2, mp & 0xFFFF)
    if hp_pot is not None:
        struct.pack_into("<I", data, CHAR_INFO_OFF_HP_POT, hp_pot & 0xFFFFFFFF)
    if mp_pot is not None:
        struct.pack_into("<I", data, CHAR_INFO_OFF_MP_POT, mp_pot & 0xFFFFFFFF)
    if woonz is not None:
        struct.pack_into("<I", data, CHAR_INFO_OFF_WOONZ, woonz & 0xFFFFFFFF)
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
               equipment_blob, inventory_blob, settings_blob=None,
               pets_blob=None):
    """Persist character info, equipment, inventory, and optional settings/pets blobs."""
    if not account or not name:
        return False
    now = int(time.time())
    equipment = bytes(_normalize_item_blob(equipment_blob, CHAR_EQUIPMENT_SIZE))
    inventory = bytes(_normalize_item_blob(inventory_blob, CHAR_INVENTORY_SIZE))
    cols = ["last_save = ?", "info = ?", "equipment = ?", "inventory = ?"]
    params = [now, bytes(info_blob), equipment, inventory]
    if settings_blob is not None:
        cols.append("settings = ?")
        params.append(bytes(settings_blob))
    if pets_blob is not None:
        cols.append("pets = ?")
        params.append(bytes(_normalize_item_blob(pets_blob, CHAR_SHUE_SIZE)))
    params.extend([account, name])
    with db_lock:
        try:
            cursor = db_conn.execute(
                f"UPDATE characters SET {', '.join(cols)} WHERE username = ? AND name = ?",
                params,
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
    hp = None
    mp = None
    woonz = None
    hp_pot = None
    mp_pot = None
    if session.world is not None:
        level = session.world.level
        map_code = session.world.map_code
        x = session.world.x
        y = session.world.y
        equipment = session.world.equipment
        inventory = session.world.inventory
        hp = session.world.hp
        mp = session.world.mp
        woonz = session.world.woonz
        hp_pot = session.world.hp_pot
        mp_pot = session.world.mp_pot
    info = _char_info_pack(
        session.char_info, level=level, map_code=map_code, x=x, y=y,
        hp=hp, mp=mp, woonz=woonz, hp_pot=hp_pot, mp_pot=mp_pot,
    )
    equipment = _normalize_item_blob(equipment, CHAR_EQUIPMENT_SIZE)
    inventory = _normalize_item_blob(inventory, CHAR_INVENTORY_SIZE)
    settings_blob = bytes(session.settings) if session.settings else None
    pets_blob = bytes(session.world.shue_slots) if session.world is not None else None
    if not _char_save(
        session.db_conn, session.db_lock,
        session.account, session.char_name, info,
        bytes(equipment), bytes(inventory),
        settings_blob=settings_blob, pets_blob=pets_blob,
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
            "SELECT uid, name, slot, info, equipment, inventory, settings, pets FROM characters "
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
    if session.world is not None:
        session.world.npc_entities = {}
    sent = 0
    for idx, spawn in enumerate(map_data.spawns):
        npc_id, x, y, _f4, f6 = spawn
        name_bytes = NPC_DATA.get(npc_id)
        if name_bytes is None:
            continue
        entity_id = NPC_ENTITY_ID_BASE + (map_code << 16) + idx
        if session.world is not None:
            session.world.npc_entities[entity_id] = npc_id
        direction = NPC_DIR_MAP.get(f6 & 0xFF, 0)
        session.conn.sendall(_wrap_proto_payload(
            _build_npc_spawn_payload(entity_id, npc_id, name_bytes, x, y, direction),
        ))
        sent += 1
    if sent:
        session.logger.info("Sent %d NPCs for map %d", sent, map_code)


NPC_DATA = _load_npc_data()

SHOP_SPECIAL_SLOT = 0xC8
SHOP_ERR_NO_NPC = 1
SHOP_ERR_NO_TRADE = 4
SHOP_ERR_NOT_FOR_SALE = 6
SHOP_ERR_NO_WOONZ = 7
SHOP_ERR_INV_FULL = 8
SHUE_EGG_PRICES = {
    0x03E8: ("Shue Egg (1000)", 15000),
    0x03EB: ("Shue Egg (1003)", 15000),
    0x03EE: ("Shue Egg (1006)", 15000),
    0x03F1: ("Shue Egg (1009)", 15000),
}
GOLD_BAR_NPCS = frozenset((1032, 1033))
GOLD_BAR_BUY_PRICES = {0x2656: 1001000000, 0x26CD: 2002000000, 0x26CE: 4004000000}
GOLD_BAR_SELL_PRICES = {0x2656: 1000000000, 0x26CD: 2000000000, 0x26CE: 4000000000}
QUIVER_CHARGES = {0x046E: 100, 0x046F: 1000, 0x0470: 5000}
SELL_BLOCKED_CODES = frozenset((0x1EC4, 0x1EC5, 0x26C2, 0x26C3))
SELL_STATUS_CODES = frozenset((0x000B, 0x000D, 0x2658))
UNIDENTIFIED_MISC_CODES = frozenset((0x000B, 0x000D, 0x0011))
IDENTIFY_COST = 100
RETURN_POS_BY_NATION = {
    0: [(1, 149, 92), (1, 153, 102), (1, 125, 118), (1, 113, 138), (1, 107, 145),
        (1, 113, 155), (1, 117, 190), (1, 133, 185), (1, 107, 150), (1, 128, 106)],
    1: [(7, 123, 69), (7, 107, 59), (7, 122, 64), (7, 127, 104), (7, 120, 121),
        (7, 104, 123), (7, 65, 123), (7, 47, 116), (7, 53, 126), (7, 97, 130)],
}
RETURN_POS_HATREL = [(31, 158, 140), (31, 140, 158), (31, 148, 96), (31, 96, 148)]
RETURN_POS_HEYGEND = [(39, 178, 214), (39, 146, 180), (39, 187, 173), (39, 222, 202)]
RETURN_POS_WAIDETE = [(51, 190, 65), (51, 199, 55)]
HATREL_MAPS = frozenset(range(0x1C, 0x27))
HEYGEND_MAPS = frozenset(range(0x27, 0x32)) - {0x2D}
WAIDETE_MAPS = frozenset((0x33, 0x34, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0xB2))
SHOP_ITEM_TABLES = (
    ("IT0_1.ull", 242, 0x08, 0x28),
    ("IT0_2.ull", 242, 0x08, 0x28),
    ("IT0_3.ull", 242, 0x08, 0x28),
    ("IT1.ull", 52, 0x04, 0x24),
    ("IT2.ull", 48, 0x04, 0x24),
    ("IT3.ull", 48, 0x04, 0x24),
)


def _decrypt_ull(path):
    """Decrypt an A3 .ull file using MC_ULL_KEY and return raw bytes."""
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError:
        return b""
    size = len(raw)
    if size == 0:
        return b""
    buf = bytearray(raw)
    for pos in range(size - 1, 0, -1):
        buf[pos] = raw[pos] ^ MC_ULL_KEY[raw[pos - 1]] ^ (size & 0xFF) ^ ((size - pos) & 0xFF)
    return bytes(buf)


def _load_shop_data(lang="en"):
    """Load item prices/meta from IT*.ull and NPC stock lists from GL.ull."""
    base_dir = os.path.dirname(__file__)
    item_prices = {}
    item_meta = {}
    for filename, stride, name_off, price_off in SHOP_ITEM_TABLES:
        path = os.path.join(base_dir, "data", "item", lang, filename)
        if not os.path.isfile(path):
            path = os.path.join(base_dir, "data", "item", "en", filename)
        buf = _decrypt_ull(path)
        for off in range(0, len(buf) - stride + 1, stride):
            tbl, idx = struct.unpack_from("<HH", buf, off)
            code = (tbl << 10) | idx
            if not code:
                continue
            name = buf[off + name_off:off + name_off + 32].split(b"\x00", 1)[0].decode("latin1", "replace").strip()
            price = struct.unpack_from("<I", buf, off + price_off)[0]
            item_prices[code] = (name, price)
            if stride == 242:
                item_meta[code] = (tbl, buf[off + 4], buf[off + 6])
            else:
                item_meta[code] = (tbl, 0, 0)
    npc_shops = {}
    gl_buf = _decrypt_ull(os.path.join(base_dir, "data", "npc", "GL.ull"))
    if len(gl_buf) >= 4:
        count = struct.unpack_from("<I", gl_buf, 0)[0]
        max_count = (len(gl_buf) - 4) // 16
        for i in range(min(count, max_count)):
            npc_id, _tab, code, _flag = struct.unpack_from("<4I", gl_buf, 4 + i * 16)
            npc_shops.setdefault(npc_id, set()).add(code & ITEM_RECORD_VALID_MASK)
    return item_prices, item_meta, npc_shops


ITEM_PRICES, ITEM_META, NPC_SHOPS = _load_shop_data("en")


def _item_group(item_code):
    """Return item table group (tbl) from ITEM_META, or code >> 10."""
    meta = ITEM_META.get(item_code & ITEM_RECORD_VALID_MASK)
    return meta[0] if meta is not None else ((item_code & ITEM_RECORD_VALID_MASK) >> 10)


def _create_item_record(item_code, sn):
    """Build a 12-byte item record matching ZoneServer CItemManage::CreateNewItem."""
    code = item_code & ITEM_RECORD_VALID_MASK
    if code == 5:
        attr = 20
    elif code == 7:
        attr = 0
    elif code in QUIVER_CHARGES:
        attr = QUIVER_CHARGES[code]
    else:
        group, eq_slot, subtype = ITEM_META.get(code, (code >> 10, 0, 0))
        if group in (1, 2, 3):
            grade = random.choice((1, 1, 1, 2, 2, 3))
            attr = grade | ((subtype & 0xF) << 6) | ((eq_slot & 0xF) << 10)
        elif group in (4, 5):
            attr = 1 | 0x20 | (((group + 4) & 0xF) << 10)
        elif code in UNIDENTIFIED_MISC_CODES:
            attr = 0
        else:
            attr = 0x20
    return struct.pack("<III", code, attr, sn & 0xFFFFFFFF)


def _return_pos(nation, map_code):
    """Pick a return (map_code, x, y) matching ZoneServer GetReturnPos*."""
    if map_code in HATREL_MAPS:
        candidates = RETURN_POS_HATREL
    elif map_code in HEYGEND_MAPS:
        candidates = RETURN_POS_HEYGEND
    elif map_code in WAIDETE_MAPS:
        candidates = RETURN_POS_WAIDETE
    else:
        candidates = RETURN_POS_BY_NATION.get(nation)
    if candidates:
        choice = random.choice(candidates)
        if choice[0] in MAP_DATA:
            return choice
    return _nation_spawn(nation)


def _send_drop_reply(conn, slot):
    """Send 0x1705 item drop/consume acknowledgement (0x10 bytes)."""
    reply = bytearray(0x10)
    struct.pack_into("<I", reply, 0x00, PROTO_ITEM_DROP_RES)
    reply[0x0E] = slot & 0xFF
    conn.sendall(_wrap_proto_payload(bytes(reply)))


def _warp_player(session, dest):
    """Move player to dest (map_code, x, y), save, and send 0x1110 map change."""
    world = session.world
    world.move_to_map(*dest)
    session.changing_map = True
    _save_session_character(session)
    warp = bytearray(0x0B)
    struct.pack_into("<I", warp, 0x00, PROTO_MAP_CHANGE)
    warp[0x09] = world.map_code & 0xFF
    session.conn.sendall(_wrap_proto_payload(bytes(warp)))


class WorldState:
    def __init__(self, player_id, name, map_code, level=1, x=None, y=None, z=0,
                 career=0, nation=0, exp=0, info=None,
                 equipment=None, inventory=None, pets=None):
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
        self.shue_slots = _normalize_item_blob(pets, CHAR_SHUE_SIZE)
        self.hp_pot = struct.unpack_from("<I", self.info, CHAR_INFO_OFF_HP_POT)[0]
        self.mp_pot = struct.unpack_from("<I", self.info, CHAR_INFO_OFF_MP_POT)[0]
        self.woonz = struct.unpack_from("<I", self.info, CHAR_INFO_OFF_WOONZ)[0]
        _str, _mag, _dex, vitality, mana = CHAR_STATS_STRUCT.unpack_from(self.info, CHAR_INFO_OFF_STATS)
        self.max_hp = min(vitality * 4, 0xFFFF)
        self.max_mp = min(mana * 4, 0xFFFF)
        self.max_hp_pot = vitality * 160
        self.max_mp_pot = mana * 160
        hp, mp = struct.unpack_from("<HH", self.info, CHAR_INFO_OFF_HP)
        self.hp = min(hp, self.max_hp) or self.max_hp
        self.mp = min(mp, self.max_mp)
        self.next_item_id = 1
        self.next_item_sn = 1
        self.eq_runtime_ids = {}
        self.inv_runtime_ids = {}
        self.npc_entities = {}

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
        self.pets = bytearray(CHAR_SHUE_SIZE)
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
    session.pets = _normalize_item_blob(row["pets"], CHAR_SHUE_SIZE)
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
    equip_slots = _item_slots(world.equipment, CHAR_EQUIPMENT_SLOTS)
    world.eq_runtime_ids = {}
    for index, (slot, _record) in enumerate(equip_slots):
        world.eq_runtime_ids[slot] = next_id + index
    next_id = _write_world_item_entries(
        payload, WORLD_EQUIPMENT_OFFSET, equip_slots, next_id,
    )
    inv_slots = _item_slots(world.inventory, CHAR_INVENTORY_SLOTS)
    world.inv_runtime_ids = {}
    for index, (slot, _record) in enumerate(inv_slots):
        world.inv_runtime_ids[slot] = next_id + index
    world.next_item_id = _write_world_item_entries(
        payload, WORLD_INVENTORY_OFFSET, inv_slots, next_id,
    )
    max_sn = 0
    for _slot, record in equip_slots + inv_slots:
        sn = struct.unpack_from("<I", record, 8)[0]
        if sn > max_sn:
            max_sn = sn
    world.next_item_sn = max_sn + 1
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
        pets=session.pets,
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


def _handle_npc_warp(session, plaintext):
    """0x1112 Return2Here: respawn if npc_id==0xFFFFFFFF, else charge 50*lvl+200 and warp."""
    world = session.world
    if world is None or len(plaintext) < 13:
        return
    map_code = struct.unpack_from("<H", plaintext, 4)[0]
    raw_npc_id = struct.unpack_from("<I", plaintext, 9)[0]
    if raw_npc_id == 0xFFFFFFFF:
        dest = _return_pos(world.nation, world.map_code)
        _warp_player(session, dest)
        session.logger.info("NpcWarp respawn: %s -> map %d (%d,%d)", world.name, *dest)
        return
    map_data = MAP_DATA.get(map_code)
    if map_data is None:
        session.logger.info("NpcWarp denied (unknown map): %s map=%d raw_npc=0x%X raw=%s", world.name, map_code, raw_npc_id, plaintext.hex())
        return
    fee = 50 * world.level + 200
    if world.woonz < fee:
        session.logger.info("NpcWarp denied (no wz): %s map=%d fee=%d wz=%d", world.name, map_code, fee, world.woonz)
        return
    world.woonz -= fee
    _warp_player(session, (map_code, map_data.spawn_x, map_data.spawn_y))
    session.logger.info("NpcWarp: %s -> map %d (%d,%d) fee=%d wz=%d raw_npc=0x%X", world.name, map_code, map_data.spawn_x, map_data.spawn_y, fee, world.woonz, raw_npc_id)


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


def _find_free_inventory_slot(inventory):
    """Return the first empty slot index in 0..59, or -1 if full."""
    for slot in range(CHAR_INVENTORY_SLOTS):
        code = struct.unpack_from("<I", inventory, slot * ITEM_RECORD_SIZE)[0]
        if not (code & ITEM_RECORD_VALID_MASK):
            return slot
    return -1


def _send_shop_buy_reply(conn, status, runtime_id=0, record=b"", slot=0, qty_delta=0, woonz=0):
    """Send 0x1715 merchant buy response (0x24 bytes)."""
    payload = bytearray(0x24)
    struct.pack_into("<I", payload, 0x00, PROTO_SHOP_BUY_RES)
    payload[0x04] = status & 0xFF
    struct.pack_into("<I", payload, 0x07, runtime_id & 0xFFFFFFFF)
    if record:
        payload[0x0B:0x0B + ITEM_RECORD_SIZE] = record[:ITEM_RECORD_SIZE]
    struct.pack_into("<I", payload, 0x17, qty_delta & 0xFFFFFFFF)
    struct.pack_into("<I", payload, 0x1E, woonz & 0xFFFFFFFF)
    payload[0x22] = slot & 0xFF
    conn.sendall(_wrap_proto_payload(bytes(payload)))


def _send_shop_sell_reply(conn, status, runtime_id=0, item_code=0, woonz=0):
    """Send 0x1717 merchant sell response (0x14 bytes)."""
    payload = bytearray(0x14)
    struct.pack_into("<I", payload, 0x00, PROTO_SHOP_SELL_RES)
    struct.pack_into("<I", payload, 0x04, runtime_id & 0xFFFFFFFF)
    struct.pack_into("<I", payload, 0x08, item_code & 0xFFFFFFFF)
    payload[0x0C] = status & 0xFF
    struct.pack_into("<I", payload, 0x0F, woonz & 0xFFFFFFFF)
    conn.sendall(_wrap_proto_payload(bytes(payload)))


def _resolve_npc_id(world, raw_id):
    """Map either a direct npc_id or a spawned entity_id to its npc_id."""
    if raw_id in NPC_DATA or raw_id in NPC_SHOPS:
        return raw_id
    return world.npc_entities.get(raw_id, raw_id)


def _handle_shop_buy(session, plaintext):
    """0x1714 BuyItem: validate NPC stock/price, create item record, and reply with 0x1715."""
    world = session.world
    if world is None or len(plaintext) < 17:
        session.logger.warning("ShopBuy ignored: world=%s len=%d", world is not None, len(plaintext))
        return
    raw_npc_id = struct.unpack_from("<I", plaintext, 5)[0]
    npc_id = _resolve_npc_id(world, raw_npc_id)
    item_code = struct.unpack_from("<H", plaintext, 9)[0] & ITEM_RECORD_VALID_MASK
    count = struct.unpack_from("<I", plaintext, 13)[0]
    if npc_id not in NPC_SHOPS:
        _send_shop_buy_reply(session.conn, SHOP_ERR_NO_NPC, woonz=world.woonz)
        session.logger.info("ShopBuy denied (no npc): %s raw_npc=0x%X npc=%d item=0x%04X count=%d raw=%s", world.name, raw_npc_id, npc_id, item_code, count, plaintext.hex())
        return
    if item_code == 7:
        _send_shop_buy_reply(session.conn, SHOP_ERR_NOT_FOR_SALE, woonz=world.woonz)
        session.logger.info("ShopBuy denied (blocked item 7): %s npc=%d", world.name, npc_id)
        return
    is_potion = item_code in (1, 2)
    is_gold_bar = item_code in GOLD_BAR_BUY_PRICES
    if is_gold_bar:
        if npc_id not in GOLD_BAR_NPCS:
            _send_shop_buy_reply(session.conn, SHOP_ERR_NOT_FOR_SALE, woonz=world.woonz)
            session.logger.info("ShopBuy denied (gold bar wrong npc): %s npc=%d item=0x%04X", world.name, npc_id, item_code)
            return
        name = ITEM_PRICES.get(item_code, (f"Gold {item_code:04X}", 0))[0]
        price = GOLD_BAR_BUY_PRICES[item_code]
    else:
        item_info = ITEM_PRICES.get(item_code)
        if item_info is None or (not is_potion and item_code not in NPC_SHOPS[npc_id]):
            _send_shop_buy_reply(session.conn, SHOP_ERR_NOT_FOR_SALE, woonz=world.woonz)
            session.logger.info("ShopBuy denied (not for sale): %s npc=%d item=0x%04X count=%d raw=%s", world.name, npc_id, item_code, count, plaintext.hex())
            return
        name, price = item_info
    if price <= 0:
        _send_shop_buy_reply(session.conn, SHOP_ERR_NOT_FOR_SALE, woonz=world.woonz)
        session.logger.info("ShopBuy denied (zero price): %s npc=%d item=%s(0x%04X)", world.name, npc_id, name, item_code)
        return
    if is_potion:
        cur_pot = world.hp_pot if item_code == 1 else world.mp_pot
        max_pot = world.max_hp_pot if item_code == 1 else world.max_mp_pot
        space = max(0, max_pot - cur_pot)
        if space == 0:
            _send_shop_buy_reply(session.conn, SHOP_ERR_INV_FULL, woonz=world.woonz)
            session.logger.info("ShopBuy denied (potions full): %s npc=%d item=%04X cur=%d max=%d", world.name, npc_id, item_code, cur_pot, max_pot)
            return
        qty = min(max(1, count), space)
    else:
        qty = 1
    total_cost = price * qty
    if world.woonz < total_cost:
        _send_shop_buy_reply(session.conn, SHOP_ERR_NO_WOONZ, woonz=world.woonz)
        session.logger.info("ShopBuy denied (no wz): %s npc=%d item=%04X cost=%d wz=%d", world.name, npc_id, item_code, total_cost, world.woonz)
        return
    if is_potion:
        world.woonz -= total_cost
        if item_code == 1:
            world.hp_pot += qty
        else:
            world.mp_pot += qty
        record = struct.pack("<III", item_code, 0, 0)
        _save_session_character(session)
        _send_shop_buy_reply(session.conn, 0, runtime_id=0, record=record, slot=SHOP_SPECIAL_SLOT, qty_delta=qty, woonz=world.woonz)
        session.logger.info("ShopBuy potion: %s npc=%d item=%s(%04X) qty=%d cost=%d wz=%d", world.name, npc_id, name, item_code, qty, total_cost, world.woonz)
        return
    slot = _find_free_inventory_slot(world.inventory)
    if slot < 0:
        _send_shop_buy_reply(session.conn, SHOP_ERR_INV_FULL, woonz=world.woonz)
        session.logger.info("ShopBuy denied (inv full): %s npc=%d item=%s(0x%04X)", world.name, npc_id, name, item_code)
        return
    runtime_id = world.next_item_id
    world.next_item_id += 1
    sn = world.next_item_sn
    world.next_item_sn += 1
    record = _create_item_record(item_code, sn)
    off = slot * ITEM_RECORD_SIZE
    world.inventory[off:off + ITEM_RECORD_SIZE] = record
    world.inv_runtime_ids[slot] = runtime_id
    world.woonz -= total_cost
    _save_session_character(session)
    _send_shop_buy_reply(session.conn, 0, runtime_id=runtime_id, record=record, slot=slot, qty_delta=0, woonz=world.woonz)
    session.logger.info("ShopBuy: %s npc=%d item=%s(%04X) slot=%d id=%d cost=%d wz=%d", world.name, npc_id, name, item_code, slot, runtime_id, total_cost, world.woonz)


def _calc_sell_price(code_dword, attr_dword):
    """Return NPC sell price matching ZoneServer CItemManage::GetPrice4Sell."""
    item_code = code_dword & ITEM_RECORD_VALID_MASK
    if item_code == 7:
        return 250
    if ((code_dword >> 14) & 1) and ((attr_dword & 0xF) + ((attr_dword >> 26) & 0x3F) + ((attr_dword >> 14) & 0x3F) + ((attr_dword >> 20) & 0x3F)) <= 1:
        return 10
    group = _item_group(item_code)
    if group in (1, 2, 3) and item_code not in QUIVER_CHARGES and not (attr_dword & 0x20):
        return 100
    _name, price = ITEM_PRICES.get(item_code, ("", 0))
    return price // 10


def _handle_shop_sell(session, plaintext):
    """0x1716 SellItem: pay GetPrice4Sell (10% base, gold bars at 1032/1033) and reply with 0x1717."""
    world = session.world
    if world is None or len(plaintext) < 26:
        session.logger.warning("ShopSell ignored: world=%s len=%d", world is not None, len(plaintext))
        return
    runtime_id = struct.unpack_from("<I", plaintext, 6)[0]
    item_code = struct.unpack_from("<I", plaintext, 10)[0] & ITEM_RECORD_VALID_MASK
    raw_npc_id = struct.unpack_from("<I", plaintext, 22)[0]
    npc_id = _resolve_npc_id(world, raw_npc_id)
    if npc_id not in NPC_DATA:
        _send_shop_sell_reply(session.conn, SHOP_ERR_NO_NPC, runtime_id, item_code, world.woonz)
        session.logger.info("ShopSell denied (no npc): %s raw_npc=0x%X npc=%d id=%d item=0x%04X raw=%s", world.name, raw_npc_id, npc_id, runtime_id, item_code, plaintext.hex())
        return
    if item_code in SELL_STATUS_CODES:
        _send_shop_sell_reply(session.conn, 0xF1, runtime_id, item_code, world.woonz)
        session.logger.info("ShopSell denied (non-sellable): %s npc=%d item=0x%04X", world.name, npc_id, item_code)
        return
    if item_code in SELL_BLOCKED_CODES:
        _send_shop_sell_reply(session.conn, SHOP_ERR_NO_TRADE, runtime_id, item_code, world.woonz)
        session.logger.info("ShopSell denied (blocked): %s npc=%d item=0x%04X", world.name, npc_id, item_code)
        return
    if item_code in GOLD_BAR_SELL_PRICES and npc_id not in GOLD_BAR_NPCS:
        _send_shop_sell_reply(session.conn, SHOP_ERR_NO_TRADE, runtime_id, item_code, world.woonz)
        session.logger.info("ShopSell denied (gold bar wrong npc): %s npc=%d item=0x%04X", world.name, npc_id, item_code)
        return
    matched_slot = -1
    for slot, rid in world.inv_runtime_ids.items():
        if rid == runtime_id:
            slot_code = struct.unpack_from("<I", world.inventory, slot * ITEM_RECORD_SIZE)[0] & ITEM_RECORD_VALID_MASK
            if slot_code == item_code:
                matched_slot = slot
            break
    if matched_slot < 0:
        _send_shop_sell_reply(session.conn, SHOP_ERR_NO_TRADE, runtime_id, item_code, world.woonz)
        session.logger.info("ShopSell denied: %s npc=%d id=%d item=%04X raw=%s", world.name, npc_id, runtime_id, item_code, plaintext.hex())
        return
    off = matched_slot * ITEM_RECORD_SIZE
    code_dword, attr_dword, _sn = struct.unpack_from("<III", world.inventory, off)
    name = ITEM_PRICES.get(item_code, ("", 0))[0]
    if item_code in GOLD_BAR_SELL_PRICES:
        sell_price = GOLD_BAR_SELL_PRICES[item_code]
    else:
        sell_price = _calc_sell_price(code_dword, attr_dword)
    world.inventory[off:off + ITEM_RECORD_SIZE] = b"\x00" * ITEM_RECORD_SIZE
    world.inv_runtime_ids.pop(matched_slot, None)
    world.woonz = min(0xFFFFFFFF, world.woonz + sell_price)
    _save_session_character(session)
    _send_shop_sell_reply(session.conn, 0, runtime_id, item_code, world.woonz)
    session.logger.info("ShopSell: %s npc=%d item=%s(%04X) slot=%d id=%d gain=%d wz=%d", world.name, npc_id, name, item_code, matched_slot, runtime_id, sell_price, world.woonz)


def _handle_use_item(session, plaintext):
    """0x1748 UseScroll: decrement Town Portal Scroll charge and warp via GetReturnPos*."""
    world = session.world
    if world is None or len(plaintext) < 10:
        return
    runtime_id = struct.unpack_from("<I", plaintext, 4)[0]
    slot = plaintext[9]
    if slot == 0xFF:
        for s in range(CHAR_INVENTORY_SLOTS):
            code = struct.unpack_from("<I", world.inventory, s * ITEM_RECORD_SIZE)[0] & ITEM_RECORD_VALID_MASK
            if code == 5 and s in world.inv_runtime_ids:
                slot = s
                runtime_id = world.inv_runtime_ids[s]
                break
    if slot >= CHAR_INVENTORY_SLOTS or world.inv_runtime_ids.get(slot) != runtime_id:
        session.logger.info("UseItem ignored: %s slot=%d id=%d", world.name, slot, runtime_id)
        return
    off = slot * ITEM_RECORD_SIZE
    code, attr, _sn = struct.unpack_from("<III", world.inventory, off)
    item_code = code & ITEM_RECORD_VALID_MASK
    if item_code != 5:
        session.logger.info("UseItem unsupported: %s slot=%d item=0x%04X", world.name, slot, item_code)
        return
    charges = attr & 0xFFFF
    remaining = max(0, charges - 1) if charges > 1 else 0
    if remaining == 0:
        world.inventory[off:off + ITEM_RECORD_SIZE] = b"\x00" * ITEM_RECORD_SIZE
        world.inv_runtime_ids.pop(slot, None)
    else:
        struct.pack_into("<I", world.inventory, off + 4, (attr & ~0xFFFF) | remaining)
    reply = bytearray(0x0D)
    struct.pack_into("<I", reply, 0x00, PROTO_USE_ITEM)
    reply[0x05] = slot & 0xFF
    struct.pack_into("<I", reply, 0x06, runtime_id & 0xFFFFFFFF)
    reply[0x0C] = remaining & 0xFF
    session.conn.sendall(_wrap_proto_payload(bytes(reply)))
    dest = _return_pos(world.nation, world.map_code)
    _warp_player(session, dest)
    session.logger.info("TownPortal: %s slot=%d rem=%d -> map %d (%d,%d)", world.name, slot, remaining, *dest)


def _handle_use_potion(session, plaintext):
    """0x1767 UsePotionEx: restore up to 20% of max HP or MP per click from potion stock."""
    world = session.world
    if world is None or len(plaintext) < 8:
        return
    kind = plaintext[6]
    mode = plaintext[7]
    if mode != 1 or kind not in (1, 2):
        session.logger.debug("UsePotion ignored: kind=%d mode=%d", kind, mode)
        return
    if kind == 1:
        need = max(0, world.max_hp - world.hp)
        step = max(1, world.max_hp // 5)
        used = min(world.hp_pot, need, step)
        if used <= 0:
            return
        world.hp_pot -= used
        world.hp = min(world.max_hp, world.hp + used)
        new_pot, new_val = world.hp_pot, world.hp
    else:
        need = max(0, world.max_mp - world.mp)
        step = max(1, world.max_mp // 5)
        used = min(world.mp_pot, need, step)
        if used <= 0:
            return
        world.mp_pot -= used
        world.mp = min(world.max_mp, world.mp + used)
        new_pot, new_val = world.mp_pot, world.mp
    _save_session_character(session)
    reply = bytearray(0x14)
    struct.pack_into("<I", reply, 0x00, PROTO_USE_POTION)
    reply[0x04] = kind & 0xFF
    struct.pack_into("<I", reply, 0x05, new_pot & 0xFFFFFFFF)
    struct.pack_into("<H", reply, 0x0A, new_val & 0xFFFF)
    reply[0x13] = mode & 0xFF
    session.conn.sendall(_wrap_proto_payload(bytes(reply)))
    session.logger.info("UsePotion: %s kind=%d used=%d val=%d pot=%d", world.name, kind, used, new_val, new_pot)


def _handle_item_drop(session, plaintext):
    """0x1704 DropItem: remove an inventory item and acknowledge with 0x1705."""
    world = session.world
    if world is None or len(plaintext) < 12:
        return
    slot = plaintext[4]
    runtime_id = struct.unpack_from("<I", plaintext, 8)[0]
    if slot >= CHAR_INVENTORY_SLOTS or world.inv_runtime_ids.get(slot) != runtime_id:
        session.logger.info("ItemDrop ignored: %s slot=%d id=%d", world.name, slot, runtime_id)
        return
    off = slot * ITEM_RECORD_SIZE
    world.inventory[off:off + ITEM_RECORD_SIZE] = b"\x00" * ITEM_RECORD_SIZE
    world.inv_runtime_ids.pop(slot, None)
    _save_session_character(session)
    _send_drop_reply(session.conn, slot)
    session.logger.info("ItemDrop: %s slot=%d id=%d", world.name, slot, runtime_id)


def _handle_item_move(session, plaintext):
    """0x1706: move or swap two inventory slots and reply with 0x1707."""
    world = session.world
    if world is None or len(plaintext) < 18:
        return
    src_slot = plaintext[4]
    src_rid = struct.unpack_from("<I", plaintext, 8)[0]
    dst_slot = plaintext[17]
    if src_slot >= CHAR_INVENTORY_SLOTS or dst_slot >= CHAR_INVENTORY_SLOTS or src_slot == dst_slot:
        return
    if world.inv_runtime_ids.get(src_slot) != src_rid:
        session.logger.info("ItemMove ignored: %s %d->%d id=%d", world.name, src_slot, dst_slot, src_rid)
        return
    src_off = src_slot * ITEM_RECORD_SIZE
    dst_off = dst_slot * ITEM_RECORD_SIZE
    src_rec = bytes(world.inventory[src_off:src_off + ITEM_RECORD_SIZE])
    dst_rec = bytes(world.inventory[dst_off:dst_off + ITEM_RECORD_SIZE])
    world.inventory[src_off:src_off + ITEM_RECORD_SIZE] = dst_rec
    world.inventory[dst_off:dst_off + ITEM_RECORD_SIZE] = src_rec
    dst_rid = world.inv_runtime_ids.pop(dst_slot, None)
    world.inv_runtime_ids[dst_slot] = world.inv_runtime_ids.pop(src_slot)
    if dst_rid is not None:
        world.inv_runtime_ids[src_slot] = dst_rid
    _save_session_character(session)
    reply = bytearray(0x18)
    struct.pack_into("<I", reply, 0x00, PROTO_ITEM_MOVE_RES)
    reply[0x04] = dst_slot & 0xFF
    reply[0x0E] = src_slot & 0xFF
    struct.pack_into("<I", reply, 0x14, src_rid & 0xFFFFFFFF)
    session.conn.sendall(_wrap_proto_payload(bytes(reply)))
    session.logger.info("ItemMove: %s %d->%d id=%d", world.name, src_slot, dst_slot, src_rid)


def _send_shue_buy_reply(conn, slot, runtime_id=0, record=b"", flags=0, woonz=0):
    """Send 0x11A5 Shue purchase response (0x1F bytes)."""
    payload = bytearray(0x1F)
    struct.pack_into("<I", payload, 0x00, PROTO_SHUE_BUY)
    struct.pack_into("<I", payload, 0x04, woonz & 0xFFFFFFFF)
    payload[0x08] = slot & 0xFF
    if record:
        struct.pack_into("<I", payload, 0x0B, runtime_id & 0xFFFFFFFF)
        payload[0x0F:0x0F + ITEM_RECORD_SIZE] = record[:ITEM_RECORD_SIZE]
        struct.pack_into("<I", payload, 0x1B, flags & 0xFFFFFFFF)
    conn.sendall(_wrap_proto_payload(bytes(payload)))


def _handle_shue_buy(session, plaintext):
    """0x11A5 PetBuy: buy a Shue egg for 15,000 wz with v219 tier roll (1%/9%/90%)."""
    world = session.world
    if world is None or len(plaintext) < 12:
        return
    item_code = struct.unpack_from("<H", plaintext, 6)[0] & ITEM_RECORD_VALID_MASK
    raw_npc_id = struct.unpack_from("<I", plaintext, 8)[0]
    npc_id = _resolve_npc_id(world, raw_npc_id)
    item_info = SHUE_EGG_PRICES.get(item_code)
    if npc_id not in NPC_SHOPS or item_info is None:
        _send_shue_buy_reply(session.conn, 0xFF, woonz=world.woonz)
        session.logger.info("ShueBuy denied: %s npc=%d item=0x%04X raw=%s", world.name, npc_id, item_code, plaintext.hex())
        return
    name, price = item_info
    if world.woonz < price:
        _send_shue_buy_reply(session.conn, 0xFF, woonz=world.woonz)
        session.logger.info("ShueBuy denied (wz): %s npc=%d item=%s cost=%d wz=%d", world.name, npc_id, name, price, world.woonz)
        return
    free_slot = -1
    for slot in range(CHAR_SHUE_SLOTS):
        code = struct.unpack_from("<I", world.shue_slots, slot * ITEM_RECORD_SIZE)[0]
        if not (code & ITEM_RECORD_VALID_MASK):
            free_slot = slot
            break
    if free_slot < 0:
        _send_shue_buy_reply(session.conn, 0xFF, woonz=world.woonz)
        session.logger.info("ShueBuy denied (full): %s npc=%d", world.name, npc_id)
        return
    roll = random.randrange(100)
    rolled_code = item_code + (2 if roll == 0 else (1 if roll < 10 else 0))
    runtime_id = world.next_item_id
    world.next_item_id += 1
    sn = world.next_item_sn
    world.next_item_sn += 1
    record = struct.pack("<III", rolled_code, 0, sn)
    off = free_slot * ITEM_RECORD_SIZE
    world.shue_slots[off:off + ITEM_RECORD_SIZE] = record
    world.woonz -= price
    _save_session_character(session)
    _send_shue_buy_reply(session.conn, free_slot, runtime_id, record, free_slot << 21, world.woonz)
    session.logger.info("ShueBuy: %s npc=%d item=%s(0x%04X->0x%04X) slot=%d id=%d cost=%d wz=%d", world.name, npc_id, name, item_code, rolled_code, free_slot, runtime_id, price, world.woonz)


def _handle_item_identify(session, plaintext):
    """0x1742 ConfirmItem: identify gear for 100 wz, set attr bit 0x20, roll rarity, reply 0x1743."""
    world = session.world
    if world is None or len(plaintext) < 21:
        return
    runtime_id = struct.unpack_from("<I", plaintext, 4)[0]
    item_code = struct.unpack_from("<I", plaintext, 8)[0] & ITEM_RECORD_VALID_MASK
    raw_npc_id = struct.unpack_from("<I", plaintext, 15)[0]
    slot = plaintext[20]
    npc_id = _resolve_npc_id(world, raw_npc_id)
    if npc_id not in NPC_DATA:
        return
    is_shue = 0x3E8 <= item_code < 0x400 and slot < CHAR_SHUE_SLOTS
    if is_shue:
        buf, off = world.shue_slots, slot * ITEM_RECORD_SIZE
    elif slot < CHAR_INVENTORY_SLOTS and world.inv_runtime_ids.get(slot) == runtime_id:
        buf, off = world.inventory, slot * ITEM_RECORD_SIZE
    else:
        session.logger.info("ItemIdentify ignored: %s npc=%d slot=%d id=%d item=0x%04X", world.name, npc_id, slot, runtime_id, item_code)
        return
    code_dword, attr_dword, sn = struct.unpack_from("<III", buf, off)
    group = _item_group(code_dword)
    if (not is_shue and (code_dword & ITEM_RECORD_VALID_MASK) >= 0x3E8
            and group != 0 and not (attr_dword & 0x20) and world.woonz >= IDENTIFY_COST):
        world.woonz -= IDENTIFY_COST
        attr_dword |= 0x20
        if group in (1, 2, 3) and not ((code_dword >> 14) & 1):
            roll = random.randrange(100)
            tier = 3 if roll < 1 else (2 if roll < 3 else (1 if roll < 6 else 0))
            code_dword = (code_dword & ~0x30000) | (tier << 16)
        struct.pack_into("<III", buf, off, code_dword, attr_dword, sn)
        _save_session_character(session)
    record = bytes(buf[off:off + ITEM_RECORD_SIZE])
    reply = bytearray(0x1B)
    struct.pack_into("<I", reply, 0x00, PROTO_ITEM_IDENTIFY_RES)
    struct.pack_into("<I", reply, 0x04, world.woonz & 0xFFFFFFFF)
    struct.pack_into("<I", reply, 0x08, runtime_id & 0xFFFFFFFF)
    reply[0x0C:0x0C + ITEM_RECORD_SIZE] = record
    reply[0x1A] = slot & 0xFF
    session.conn.sendall(_wrap_proto_payload(bytes(reply)))
    session.logger.info("ItemIdentify: %s npc=%d slot=%d id=%d item=0x%04X wz=%d", world.name, npc_id, slot, runtime_id, item_code, world.woonz)


def _send_item_wear_reply(conn, eq_slot, worn_rid=0, worn_code=0, prev_rid=0, prev_code=0, inv_slot=0xFF, stats=b""):
    """Send 0x1710 wear item response (0x37 bytes)."""
    reply = bytearray(0x37)
    struct.pack_into("<I", reply, 0x00, PROTO_ITEM_WEAR_RES)
    reply[0x04] = eq_slot & 0xFF
    struct.pack_into("<II", reply, 0x09, prev_rid & 0xFFFFFFFF, prev_code & 0xFFFFFFFF)
    struct.pack_into("<II", reply, 0x12, worn_rid & 0xFFFFFFFF, worn_code & 0xFFFFFFFF)
    reply[0x1A] = inv_slot & 0xFF
    if stats:
        reply[0x1D:0x1D + len(stats[:0x1A])] = stats[:0x1A]
    conn.sendall(_wrap_proto_payload(bytes(reply)))


def _handle_item_wear(session, plaintext):
    """0x1708 WearItem: equip an inventory item (swapping if occupied) and reply with 0x1710."""
    world = session.world
    if world is None or len(plaintext) < 15:
        return
    runtime_id = struct.unpack_from("<I", plaintext, 7)[0]
    req_code = struct.unpack_from("<I", plaintext, 11)[0]
    item_code = req_code & ITEM_RECORD_VALID_MASK
    inv_slot = next((s for s, rid in world.inv_runtime_ids.items() if rid == runtime_id), -1)
    if inv_slot < 0 or inv_slot >= CHAR_INVENTORY_SLOTS:
        _send_item_wear_reply(session.conn, 0xFF, runtime_id, req_code)
        session.logger.info("ItemWear ignored: %s id=%d item=0x%04X", world.name, runtime_id, item_code)
        return
    inv_off = inv_slot * ITEM_RECORD_SIZE
    code_dword, attr_dword, sn = struct.unpack_from("<III", world.inventory, inv_off)
    if (code_dword & ITEM_RECORD_VALID_MASK) != item_code or ((code_dword >> 19) & 1):
        _send_item_wear_reply(session.conn, 0xFF, runtime_id, req_code)
        return
    group, meta_slot, _sub = ITEM_META.get(item_code, (item_code >> 10, 0, 0))
    if item_code in QUIVER_CHARGES:
        eq_slot = 0
    elif group in (1, 2, 3):
        eq_slot = ((attr_dword >> 10) & 0xF) if (attr_dword & 0x3C00) else meta_slot
    elif group in (4, 5):
        eq_slot = group + 4
    else:
        _send_item_wear_reply(session.conn, 0xFF, runtime_id, req_code)
        return
    if eq_slot >= CHAR_EQUIPMENT_SLOTS:
        _send_item_wear_reply(session.conn, 0xFF, runtime_id, req_code)
        return
    eq_off = eq_slot * ITEM_RECORD_SIZE
    src_rec = bytes(world.inventory[inv_off:inv_off + ITEM_RECORD_SIZE])
    prev_rec = bytes(world.equipment[eq_off:eq_off + ITEM_RECORD_SIZE])
    prev_code = struct.unpack_from("<I", prev_rec, 0)[0]
    has_prev = bool(prev_code & ITEM_RECORD_VALID_MASK)
    prev_rid = world.eq_runtime_ids.pop(eq_slot, 0) if has_prev else 0
    world.equipment[eq_off:eq_off + ITEM_RECORD_SIZE] = src_rec
    world.eq_runtime_ids[eq_slot] = runtime_id
    if has_prev:
        world.inventory[inv_off:inv_off + ITEM_RECORD_SIZE] = prev_rec
        world.inv_runtime_ids[inv_slot] = prev_rid
    else:
        world.inventory[inv_off:inv_off + ITEM_RECORD_SIZE] = b"\x00" * ITEM_RECORD_SIZE
        world.inv_runtime_ids.pop(inv_slot, None)
    _save_session_character(session)
    stats_buf = bytearray(0x40)
    _write_world_stats(stats_buf, world.info, world.career)
    _send_item_wear_reply(
        session.conn, eq_slot, runtime_id, code_dword,
        prev_rid, prev_code if has_prev else 0,
        inv_slot if has_prev else 0xFF, bytes(stats_buf[0x1E:0x38]),
    )
    session.logger.info("ItemWear: %s inv=%d->eq=%d id=%d item=0x%04X swap=%s", world.name, inv_slot, eq_slot, runtime_id, item_code, prev_rid if has_prev else "-")


def _handle_ask_heal(session, plaintext):
    """0x1606 AskHeal: restore full HP and MP at a healer NPC and reply with 0x1607."""
    world = session.world
    if world is None or len(plaintext) < 11:
        return
    raw_npc_id = struct.unpack_from("<I", plaintext, 7)[0]
    npc_id = _resolve_npc_id(world, raw_npc_id)
    if npc_id not in NPC_DATA:
        return
    world.hp = world.max_hp
    world.mp = world.max_mp
    _save_session_character(session)
    reply = bytearray(0x0A)
    struct.pack_into("<I", reply, 0x00, PROTO_ANS_HEAL)
    struct.pack_into("<HH", reply, 0x06, world.hp & 0xFFFF, world.mp & 0xFFFF)
    session.conn.sendall(_wrap_proto_payload(bytes(reply)))
    session.logger.info("AskHeal: %s npc=%d hp=%d mp=%d", world.name, npc_id, world.hp, world.mp)


def _handle_hs_heal(session, plaintext):
    """0x501C HSHeal: ignored quietly until mercenaries are implemented."""
    npc_id = struct.unpack_from("<I", plaintext, 5)[0] if len(plaintext) >= 9 else 0
    session.logger.debug("HSHeal ignored: npc=0x%X", npc_id)


def _handle_item_unequip(session, plaintext):
    """0x1711: move an equipped item into a free inventory slot and reply with 0x1713."""
    world = session.world
    if world is None or len(plaintext) < 13:
        return
    runtime_id = struct.unpack_from("<I", plaintext, 5)[0]
    eq_slot = -1
    for slot, rid in world.eq_runtime_ids.items():
        if rid == runtime_id:
            eq_slot = slot
            break
    if eq_slot < 0:
        session.logger.info("ItemUnequip ignored: %s id=%d raw=%s", world.name, runtime_id, plaintext.hex())
        return
    dst_slot = _find_free_inventory_slot(world.inventory)
    if dst_slot < 0:
        session.logger.info("ItemUnequip denied (inv full): %s id=%d", world.name, runtime_id)
        return
    eq_off = eq_slot * ITEM_RECORD_SIZE
    dst_off = dst_slot * ITEM_RECORD_SIZE
    record = bytes(world.equipment[eq_off:eq_off + ITEM_RECORD_SIZE])
    world.equipment[eq_off:eq_off + ITEM_RECORD_SIZE] = b"\x00" * ITEM_RECORD_SIZE
    world.inventory[dst_off:dst_off + ITEM_RECORD_SIZE] = record
    world.eq_runtime_ids.pop(eq_slot, None)
    world.inv_runtime_ids[dst_slot] = runtime_id
    _save_session_character(session)
    stats_buf = bytearray(0x40)
    _write_world_stats(stats_buf, world.info, world.career)
    reply = bytearray(0x29)
    struct.pack_into("<I", reply, 0x00, PROTO_ITEM_UNEQUIP_RES)
    reply[0x04:0x1E] = stats_buf[0x1E:0x38]
    struct.pack_into("<I", reply, 0x1E, runtime_id & 0xFFFFFFFF)
    reply[0x28] = dst_slot & 0xFF
    session.conn.sendall(_wrap_proto_payload(bytes(reply)))
    session.logger.info("ItemUnequip: %s eq=%d->inv=%d id=%d", world.name, eq_slot, dst_slot, runtime_id)


def _handle_entry_check(session, plaintext):
    """0x1114 SubmapInfo: deny unimplemented submap entry so client shows 'You cannot enter.'"""
    reply = bytearray(0x1D)
    struct.pack_into("<I", reply, 0x00, PROTO_ENTRY_CHECK)
    session.conn.sendall(_wrap_proto_payload(bytes(reply)))
    session.logger.debug("SubmapInfo denied: len=%d", len(plaintext))


def _send_use_potion_reply(conn, kind, new_pot, new_val, mode=1):
    """Send 0x1767 potion restore update (0x14 bytes)."""
    reply = bytearray(0x14)
    struct.pack_into("<I", reply, 0x00, PROTO_USE_POTION)
    reply[0x04] = kind & 0xFF
    struct.pack_into("<I", reply, 0x05, new_pot & 0xFFFFFFFF)
    struct.pack_into("<H", reply, 0x0A, new_val & 0xFFFF)
    reply[0x13] = mode & 0xFF
    conn.sendall(_wrap_proto_payload(bytes(reply)))


TAKE_ITEM_CODES = (
    frozenset(range(0x24E6, 0x24FA))
    | frozenset((0x0342, 0x2529, 0x252A, 0x252B, 0x252C, 0x25D4, 0x25D5, 0x25D6, 0x261E))
    | frozenset(range(0x26AA, 0x26AE))
    | frozenset(range(0x2710, 0x2715))
)
EXP_BOOK_GAINS = {0x000E: 10000, 0x000F: 5000, 0x0010: 3000}


def _handle_item_use_special(session, plaintext):
    """0x1736 UseItem: apply ZoneServer v219 consumable effects and consume matching items via 0x1705."""
    world = session.world
    if world is None or len(plaintext) < 11:
        return
    runtime_id = struct.unpack_from("<I", plaintext, 7)[0]
    slot = next((s for s, rid in world.inv_runtime_ids.items() if rid == runtime_id), -1)
    item_code = (
        struct.unpack_from("<I", world.inventory, slot * ITEM_RECORD_SIZE)[0] & ITEM_RECORD_VALID_MASK
        if slot >= 0 else 0
    )
    consume = False
    warp_dest = None
    if slot >= 0:
        if item_code in (0x0009, 0x0343):
            world.hp = world.max_hp
            _send_use_potion_reply(session.conn, 1, world.hp_pot, world.hp)
            consume = True
        elif item_code == 0x000A:
            world.mp = world.max_mp
            _send_use_potion_reply(session.conn, 2, world.mp_pot, world.mp)
            consume = True
        elif item_code == 0x0373:
            world.hp, world.mp = world.max_hp, world.max_mp
            _send_use_potion_reply(session.conn, 1, world.hp_pot, world.hp)
            _send_use_potion_reply(session.conn, 2, world.mp_pot, world.mp)
            consume = True
        elif item_code == 0x0341:
            consume = True
            warp_dest = _return_pos(world.nation, world.map_code)
        elif item_code == 0x261D:
            world.hp = min(world.max_hp, world.hp + 5000)
            _send_use_potion_reply(session.conn, 1, world.hp_pot, world.hp)
            consume = True
        elif item_code == 0x261C:
            world.mp = min(world.max_mp, world.mp + 5000)
            _send_use_potion_reply(session.conn, 2, world.mp_pot, world.mp)
            consume = True
        elif item_code in EXP_BOOK_GAINS:
            world.exp = min(0xFFFFFFFF, world.exp + EXP_BOOK_GAINS[item_code])
            consume = True
        elif item_code == 0x000C or item_code in TAKE_ITEM_CODES:
            consume = True
    if consume:
        off = slot * ITEM_RECORD_SIZE
        world.inventory[off:off + ITEM_RECORD_SIZE] = b"\x00" * ITEM_RECORD_SIZE
        world.inv_runtime_ids.pop(slot, None)
        _save_session_character(session)
        _send_drop_reply(session.conn, slot)
        if warp_dest is not None:
            _warp_player(session, warp_dest)
        session.logger.info("ItemUseSpecial: %s slot=%d id=%d item=0x%04X consumed", world.name, slot, runtime_id, item_code)
        return
    reply = bytearray(0x2A)
    struct.pack_into("<I", reply, 0x00, PROTO_ITEM_USE_SPECIAL_RES)
    reply[0x26] = 0xFF
    reply[0x29] = 0xFF
    session.conn.sendall(_wrap_proto_payload(bytes(reply)))
    session.logger.info("ItemUseSpecial (noop): %s slot=%d id=%d item=0x%04X", world.name, slot, runtime_id, item_code)


def _handle_quest_request(session, plaintext):
    """0x2120 QuestExDialogueReq: ignored quietly until quests are implemented."""
    npc_id = struct.unpack_from("<I", plaintext, 7)[0] if len(plaintext) >= 11 else 0
    session.logger.debug("QuestExDialogueReq ignored: npc=%d", npc_id)


def _handle_npc_followup(session, plaintext):
    """0x1307 ObjectNpc: ignored quietly until special quest NPCs are implemented."""
    session.logger.debug("ObjectNpc ignored: len=%d", len(plaintext))


def _handle_shue_feed(session, plaintext):
    """0x11A7 FeedPet: ignored quietly until Shue feeding is implemented."""
    session.logger.debug("FeedPet ignored: len=%d", len(plaintext))


def _handle_cash_balance(session, _plaintext):
    """0x1791: reply with zero cash-shop balance so the UI opens cleanly."""
    payload = bytearray(0x0C)
    struct.pack_into("<I", payload, 0x00, PROTO_CASH_BALANCE)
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
    elif proto == PROTO_NPC_WARP:
        _handle_npc_warp(session, plaintext)
    elif proto == PROTO_ENTRY_CHECK:
        _handle_entry_check(session, plaintext)
    elif proto == PROTO_NPC_FOLLOWUP:
        _handle_npc_followup(session, plaintext)
    elif proto == PROTO_NPC_CLICK:
        _handle_npc_click(session, plaintext)
    elif proto == PROTO_SHUE_BUY:
        _handle_shue_buy(session, plaintext)
    elif proto == PROTO_SHUE_FEED:
        _handle_shue_feed(session, plaintext)
    elif proto == PROTO_ITEM_DROP:
        _handle_item_drop(session, plaintext)
    elif proto == PROTO_ITEM_MOVE:
        _handle_item_move(session, plaintext)
    elif proto == PROTO_ITEM_WEAR:
        _handle_item_wear(session, plaintext)
    elif proto == PROTO_ITEM_UNEQUIP:
        _handle_item_unequip(session, plaintext)
    elif proto == PROTO_ASK_HEAL:
        _handle_ask_heal(session, plaintext)
    elif proto == PROTO_HS_HEAL:
        _handle_hs_heal(session, plaintext)
    elif proto == PROTO_SHOP_BUY:
        _handle_shop_buy(session, plaintext)
    elif proto == PROTO_SHOP_SELL:
        _handle_shop_sell(session, plaintext)
    elif proto == PROTO_ITEM_IDENTIFY:
        _handle_item_identify(session, plaintext)
    elif proto == PROTO_ITEM_USE_SPECIAL:
        _handle_item_use_special(session, plaintext)
    elif proto == PROTO_USE_ITEM:
        _handle_use_item(session, plaintext)
    elif proto == PROTO_USE_POTION:
        _handle_use_potion(session, plaintext)
    elif proto == PROTO_CASH_BALANCE:
        _handle_cash_balance(session, plaintext)
    elif proto == PROTO_SKILL_TRAY:
        _handle_skill_tray(session, plaintext)
    elif proto == PROTO_CHAT_FILTERS:
        _handle_chat_filters(session, plaintext)
    elif proto == 0x1900:
        _handle_player_option(session, plaintext)
    elif proto == PROTO_QUEST_REQUEST:
        _handle_quest_request(session, plaintext)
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