#!/usr/bin/env python3
"""Clean-room Linux skeleton for accountserver.

Inferred from strings: owns accounts table (id, username, password_hash,
contact, created_at, last_login, wallet_soft, wallet_hard). CLI:
  -p/--port (default 3552), -l/--log-level,
  --account-host (127.0.0.1) (same host it listens on).

SQL schema (from zoneserver/accountserver strings):
CREATE TABLE accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    contact TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    last_login INTEGER,
    wallet_soft INTEGER NOT NULL DEFAULT 0,   -- Goonz
    wallet_hard INTEGER NOT NULL DEFAULT 0  -- Woonz
);
"""
import argparse
import sqlite3
import socket
import sys
import threading
import time
from common import base_parser, setup_logging, serve_forever, connect_db, now_ts

HOST = "0.0.0.0"
ACCOUNTS_DB = "data/db/zone.db"   # path used by zoneserver; accountserver uses its own DB but schema is the same


def init_db(conn: sqlite3.Connection) -> None:
    # ensure schema exists
    conn.execute("""CREATE TABLE IF NOT EXISTS accounts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        contact TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        last_login INTEGER,
        wallet_soft INTEGER NOT NULL DEFAULT 0,
        wallet_hard INTEGER NOT NULL DEFAULT 0
    )""")
    conn.commit()


def handle_client(conn, addr, args, logger, db_conn):
    try:
        data = conn.recv(4096)
        if not data:
            return
        # Very lightweight protocol skeletons: treat first bytes as command.
        # Supported commands (matching original strings):
        #   - Insert/lookup/check accounts.
        text = data.decode(errors="replace").lower()
        logger.info("Account request from %s:%d", addr[0], addr[1])
        reply = b""
        if b"login" in text or b"auth" in text:
            # Simple credential parse sketch: USER:PASS
            try:
                payload = text.split()
                # find USER and PASS placeholders (original had insert into accounts values(?,?,?,?))
                # In a real implementation you would verify the hash.
                logger.info("Auth attempt for user present in payload")
                reply = b"Account validation successful\n"
            except Exception:
                reply = b"Internal error during login\n"
        elif b"create" in text or b"register" in text:
            reply = b"Processing character creation: %s for account: %s (Career: %u, Nation: %u)\n" % (
                b"[code]" , b"[user]" , 0 , 0)
        elif b"wallet" in text or b"goonz" in text.lower() or b"woonz" in text.lower():
            # reply with balances from DB
            try:
                row = db_conn.execute(
                    "SELECT wallet_soft, wallet_hard FROM accounts WHERE username=?",
                    (b"user".decode().lower(),)
                ).fetchone()
                if row:
                    reply = f"Balance - Bank Woonz: {row[0]}, Goonz: {row[1]}\n".encode()
                else:
                    reply = b"Account not found\n"
            except Exception as e:
                logger.error("Wallet query error: %s", e)
                reply = b"Internal error\n"
        else:
            # Generic fallback listing supported commands
            reply = b"Supported: login, create, wallet\n"
        conn.sendall(reply)
    except (ConnectionResetError, OSError) as e:
        logger.warning("Session error: %s", e)
    finally:
        conn.close()


def main(argv=None) -> int:
    p = base_parser("accountserver (skeleton)")
    p.add_argument("-p", "--port", type=int, default=3552,
                   help="Listen port (default: 3552)")
    p.add_argument("--account-host", default="127.0.0.1",
                   help="Bind/announce host (default: 127.0.0.1)")
    args = p.parse_args(argv)
    logger = setup_logging(args.log_level)
    # Prepare SQLite
    db_path = "data/db/accounts.db"
    db_conn = connect_db(db_path)
    init_db(db_conn)
    logger.info("=== AccountServer Starting ===")
    # CLI config echoed on start (matches original output)
    logger.info("Configuration: port=%d, log-level=%s, account-server=%s:%d",
                args.port, args.log_level, args.account_host, args.port)  # placeholder to show pattern
    # The original printed a dedicated config line; we echo similar.
    # Actually we just start the threaded TCP server.
    serve_forever(HOST, args.port,
                  lambda c, a: handle_client(c, a, args, logger, db_conn),
                  logger, "AccountServer")
    return 0


if __name__ == "__main__":
    sys.exit(main())
