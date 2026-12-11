#!/usr/bin/env python3
"""Clean-room Linux skeleton for zoneserver.

Inferred from strings and SQL schemas:
 - owns characters, bank, clans, alliances, database_version tables
 - CLI: -p/--port (default 5000), -l/--log-level,
   --account-host, --account-port, -d/--db (default data/db/zone.db),
   --login-host, --login-port, --external-ip, --lang, --name.
 - Handler names handle* (clan, friend, chat, character, player, etc.)
 - SQLite DB with schema from a3_server_sqlite_tables.sql
 - PacketDispatcher reads proto=%04X and cmd=%02X; unknown proto 0x2332
 - TODO: handleUnknown_2332 (stub)
"""
import argparse
import sqlite3
import socket
import sys
import threading
import time
from common import base_parser, setup_logging, serve_forever, connect_db, now_ts

HOST = "0.0.0.0"
DEFAULT_DB = "data/db/zone.db"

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
);
"""

DB_PATH = DEFAULT_DB


def init_db(conn: sqlite3.Connection) -> None:
    # execute the full schema; each statement is safe with IF NOT EXISTS
    for stmt in SCHEMA_SQL.split(";"):
        s = stmt.strip()
        if s:
            try:
                conn.execute(s)
            except sqlite3.OperationalError as e:
                # ignore duplicates / already-existent objects
                pass
    conn.commit()


def handle_character_login(conn, addr, args, logger, db_conn):
    """Skeleton: prints the same style log messages seen in the strings."""
    logger.info("handleCharacterLogin: Invalid session")
    # In a full implementation you would validate session tickets
    # received from loginserver and look up the player row.
    conn.sendall(b"OK\n")


def handle_account_validation(conn, addr, args, logger, db_conn):
    """Forward authentication request to accountserver, then respond."""
    # This skeleton just acknowledges; a real implementation would open a
    # TCP connection to 127.0.0.1:3552 and forward the payload.
    logger.info("Account validation requested from %s:%d", addr[0], addr[1])
    # Forward to account server (same host for local dev)
    try:
        with socket.create_connection(("127.0.0.1", args.account_port), timeout=5) as s:
            s.sendall(b"auth_request\n")
            resp = s.recv(4096)
    except OSError as e:
        logger.error("Failed to initialize account connection: %s", e)
        conn.sendall(b"Cannot connect to account server\n")
        return
    conn.sendall(resp)


def handle_bank_open(conn, addr, logger):
    logger.info("handleBankOpen: Invalid session")
    conn.sendall(b"OK\n")


def handle_clan_manage(conn, name, logger):
    logger.info("handleClanManage: Invalid clan name length: %s", name)
    conn.sendall(b"OK\n")


def handle_item_purchase(conn, logger):
    logger.info("handleItemPurchase: Failed: %s", "placeholder")
    conn.sendall(b"OK\n")


def handle_player_attack(conn, logger):
    logger.info("handlePlayerAttack: Invalid session")
    conn.sendall(b"OK\n")


def handle_player_move(conn, dest_x, dest_y, logger):
    logger.info("handlePlayerMoveRequest: player=%u dest (%u,%u) validation failed: %s", 0, dest_x, dest_y, "placeholder")
    conn.sendall(b"OK\n")


def handle_gateway_loop(conn, args, logger, db_conn):
    """Very small packet dispatcher that reads a proto/cmd header and
    dispatches to the appropriate handler, matching the original dispatcher
    structure seen at lines 6086-6115 of zoneserver strings."""
    try:
        header = conn.recv(4)  # 2 bytes proto + 2 bytes cmd (skeleton)
        if len(header) < 4:
            conn.close()
            return
        proto = int.from_bytes(header[:2], "little")
        cmd = int.from_bytes(header[2:4], "little")
        logger.info("PacketDispatcher: proto=%04X cmd=%02X", proto, cmd)

        # Dispatch on proto (matches known entries at strings lines 6089-6113)
        # Unknown proto 0x2332 -> delegate to unknown handler placeholder
        if proto == 0x2332:
            logger.warning("Unknown proto 0x2332 - delegate to handleUnknown_2332 stub")
            conn.sendall(b"Unknown packet: 0x2332\n")
            return

        # Known proto switch (skeleton entries only)
        if proto == 0x0001:   # e.g. CharacterLogin
            handle_character_login(conn, None, args, logger, db_conn)
        elif proto == 0x0002: # BankOpen
            handle_bank_open(conn, None, logger)
        elif proto == 0x0003: # ClanManage
            # name placeholder; in real code you would read the name from the stream
            handle_clan_manage(conn, "UNKNOWN", logger)
        elif proto == 0x0004: # ItemPurchase
            handle_item_purchase(conn, logger)
        elif proto == 0x0005: # PlayerAttack
            handle_player_attack(conn, logger)
        elif proto == 0x0006: # PlayerMove
            # read dest coords
            dest_bytes = conn.recv(4)
            dest_x = int.from_bytes(dest_bytes[:2], "little") if len(dest_bytes) >= 2 else 0
            dest_y = int.from_bytes(dest_bytes[2:4], "little") if len(dest_bytes) >= 4 else 0
            handle_player_move(conn, dest_x, dest_y, logger)
        else:
            # Unknown proto -> emit the same style as the original Unknown proto line
            logger.warning("Unknown proto: %04X", proto)
            conn.sendall(b"Unknown proto: %04X\n" % proto)
    except (ConnectionResetError, OSError) as e:
        logger.warning("Session error: %s", e)
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main(argv=None) -> int:
    p = base_parser("zoneserver (skeleton)")
    p.add_argument("-p", "--port", type=int, default=5000,
                   help="Listen port (default: 5000)")
    p.add_argument("--account-host", default="127.0.0.1",
                   help="Account server host (default: 127.0.0.1)")
    p.add_argument("--account-port", type=int, default=3552,
                   help="Account server port (default: 3552)")
    p.add_argument("-d", "--db", default=DEFAULT_DB,
                   help="Database file path (default: data/db/zone.db)")
    p.add_argument("--login-host", default="127.0.0.1",
                   help="Login server host (default: 127.0.0.1)")
    p.add_argument("--login-port", type=int, default=3551,
                   help="Login server port (default: 3551)")
    p.add_argument("-n", "--name", default="zone",
                   help="Zone name (default: zone)")
    p.add_argument("--external-ip", action="store_true",
                   help="Use external IP for registration (default: false)")
    p.add_argument("--lang", default="en",
                   help="Language code for data files (default: en)")
    args = p.parse_args(argv)
    logger = setup_logging(args.log_level)
    # Initialise / open SQLite
    db_conn = connect_db(args.db)
    init_db(db_conn)
    logger.info("=== Zoneserver Starting ===")
    logger.info("Configuration: port=%d, log-level=%s, account-server=%s:%d",
                args.port, args.log_level, args.account_host, args.account_port)
    logger.info("-d, --db: %s", args.db)
    logger.info("-l, --log-level: %s", args.log_level)
    logger.info("--login-port: %d", args.login_port)
    logger.info("--login-host: %s", args.login_host)
    logger.info("--account-port: %d", args.account_port)
    # Echo other CLI flags the original printed
    logger.info("-v, --version: show version")
    logger.info("-h, --help: show help")
    # Start threaded TCP server
    serve_forever(HOST, args.port,
                  lambda c, a: handle_gateway_loop(c, args, logger, db_conn),
                  logger, "ZoneServer")
    return 0


if __name__ == "__main__":
    sys.exit(main())
