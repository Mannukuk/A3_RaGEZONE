#!/usr/bin/env python3
"""Clean-room Linux implementation of accountserver.

Protocol matches accountserver.exe (see decompiled/accountserver/structures.md
and opcodes.tsv):
  Header (10 bytes, little-endian): u32 total_length, u32 zero, u8 protocol_low,
  u8 command. Requests use command 0xA0-0xA6; responses set protocol_low to 0x01
  and command to the request command.
  A0 AddAccount       request 0xE0: username[32], password[64], contact[128]
  A1 GetAccount       request 0x25: keyType(u8), id(u32), username[32]
  A2 DeleteAccount    request 4:    account_id(u32)
  A3 UpdateWallet     request 12:   account_id(u32), soft_delta(i32), hard_delta(i32)
  A4 GetWallet        request 4:    account_id(u32)
  A5 ListAccounts     request 0:    (empty)
  A6 ChangePassword   request 0x84: account_id(u32), old_password[64], new_password[64]
  Command 0xA7 (LoginAccount) does not exist in the binary.

Passwords are stored and compared as plain strings, as in the binary.
"""
import os
import sqlite3
import struct
import sys
import threading
import time
from common import base_parser, setup_logging, serve_forever, connect_db

HOST = "0.0.0.0"
DEFAULT_DB = "data/account.db"
DEFAULT_ACCOUNTS = ("admin", "root", "user", "test", "www", "mmm", "kkk", "aaa")
DEFAULT_PASSWORD = "123"
DEFAULT_CONTACT = "admin@a3returns.com"

SCHEMA_SQL = """-- accountserver.exe  (account / auth database)
CREATE TABLE IF NOT EXISTS accounts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    username    TEXT    UNIQUE NOT NULL,
    password_hash TEXT    NOT NULL,
    contact     TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    last_login  INTEGER,
    wallet_soft INTEGER NOT NULL DEFAULT 0,
    wallet_hard INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_accounts_last_login ON accounts (last_login);
"""

# Command byte constants
CMD_ADD_ACCOUNT = 0xA0
CMD_GET_ACCOUNT = 0xA1
CMD_DELETE_ACCOUNT = 0xA2
CMD_UPDATE_WALLET = 0xA3
CMD_GET_WALLET = 0xA4
CMD_LIST_ACCOUNTS = 0xA5
CMD_CHANGE_PASSWORD = 0xA6

HEADER = struct.Struct("<IIBB")
HEADER_SIZE = 10
ERROR_FIELD_SIZE = 96
ADMIN_CONTACT = "admin@a3returns.com"
MAX_ACCOUNTS_PER_CONTACT = 10


def init_db(conn):
    """Initialize DB schema; raise on any error."""
    conn.executescript(SCHEMA_SQL)
    conn.commit()


def account_count(db_conn, db_lock):
    with db_lock:
        return db_conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]


def create_default_accounts(db_conn, db_lock, logger):
    """Create default accounts only when the accounts table is empty."""
    if account_count(db_conn, db_lock) != 0:
        logger.info("Database already contains accounts, skipping default account creation")
        return True
    logger.info("Creating default accounts...")
    now = int(time.time())
    for name in DEFAULT_ACCOUNTS:
        with db_lock:
            try:
                cur = db_conn.execute(
                    "INSERT INTO accounts(username,password_hash,contact,created_at) "
                    "VALUES(?,?,?,?)",
                    (name, DEFAULT_PASSWORD, DEFAULT_CONTACT, now),
                )
                db_conn.commit()
                account_id = int(cur.lastrowid or 0)
            except sqlite3.Error as e:
                db_conn.rollback()
                logger.error("Failed to create default account '%s': %s", name, e)
                return False
        logger.info("Created default account: %s (ID: %u)", name, account_id)
    logger.info("Successfully created all default accounts")
    return True


def force_recreate_default_accounts(db_conn, db_lock, logger):
    """Delete and recreate the default accounts."""
    logger.info("Force recreating default accounts...")
    placeholders = ",".join("?" for _ in DEFAULT_ACCOUNTS)
    with db_lock:
        try:
            db_conn.execute(
                f"DELETE FROM accounts WHERE username IN ({placeholders})",
                DEFAULT_ACCOUNTS,
            )
            db_conn.commit()
        except sqlite3.Error as e:
            db_conn.rollback()
            logger.error("Failed to delete existing default accounts: %s", e)
            return False
    logger.info("Deleted existing default accounts, creating new ones...")
    return create_default_accounts(db_conn, db_lock, logger)


def _cstr(data, offset, size):
    """Read a fixed-size null-terminated string field."""
    raw = data[offset:offset + size]
    raw = raw.split(b"\x00", 1)[0]
    return raw.decode("utf-8", errors="replace")


def _fixed_str(value, size):
    """Encode a string into a fixed-size zero-padded field."""
    if isinstance(value, str):
        raw = value.encode("utf-8", errors="replace")
    else:
        raw = bytes(value)
    raw = raw.split(b"\x00", 1)[0]
    return raw[:size - 1].ljust(size, b"\x00")


def _error_field(message):
    """Encode an error message into the fixed 96-byte field."""
    if isinstance(message, str):
        raw = message.encode("utf-8", errors="replace")
    else:
        raw = bytes(message)
    return raw[:ERROR_FIELD_SIZE - 1].ljust(ERROR_FIELD_SIZE, b"\x00")


def _pack_response(cmd, payload):
    """Wrap a response payload in the 10-byte header."""
    header = HEADER.pack(HEADER_SIZE + len(payload), 0, 0x01, cmd)
    return header + payload


def _u64(value):
    return int(value or 0) & 0xFFFFFFFFFFFFFFFF


def _u32(value):
    return int(value or 0) & 0xFFFFFFFF


def _valid_email(contact: str) -> bool:
    """Match the binary contact check: @ not first, dot after @ with chars around."""
    at = contact.find("@")
    if at <= 0:
        return False
    dot = contact.find(".", at)
    if dot <= at + 1:
        return False
    if dot >= len(contact) - 1:
        return False
    return True


def validate_add_account(db_conn, db_lock, username, password, contact):
    """Return error text for AddAccount, or None when valid."""
    if not username:
        return "Username cannot be empty"
    if not password:
        return "Password cannot be empty"
    is_admin_contact = contact == ADMIN_CONTACT
    if not is_admin_contact and len(username) <= 3:
        return "Username must be at least 4 characters long"
    if not is_admin_contact and len(password) < 6:
        return "Password must be at least 6 characters long"
    if not _valid_email(contact):
        return "Contact must be a valid email address"
    if not is_admin_contact:
        with db_lock:
            count = db_conn.execute(
                "SELECT COUNT(*) FROM accounts WHERE contact = ?", (contact,)
            ).fetchone()[0]
        if count >= MAX_ACCOUNTS_PER_CONTACT:
            return "Maximum 10 accounts allowed per contact email"
    return None


def db_get_by_id(db_conn, db_lock, account_id):
    with db_lock:
        return db_conn.execute(
            "SELECT id, username, password_hash, contact, created_at, last_login, "
            "wallet_soft, wallet_hard FROM accounts WHERE id = ?",
            (account_id,),
        ).fetchone()


def db_get_by_username(db_conn, db_lock, username):
    with db_lock:
        return db_conn.execute(
            "SELECT id, username, password_hash, contact, created_at, last_login, "
            "wallet_soft, wallet_hard FROM accounts WHERE username = ?",
            (username,),
        ).fetchone()


def db_list_accounts(db_conn, db_lock):
    with db_lock:
        return db_conn.execute(
            "SELECT id, username, password_hash, contact, created_at, last_login, "
            "wallet_soft, wallet_hard FROM accounts ORDER BY username"
        ).fetchall()


def db_add_account(db_conn, db_lock, username, password, contact):
    """Insert an account. Return (success, id, error_text)."""
    now = int(time.time())
    with db_lock:
        try:
            cur = db_conn.execute(
                "INSERT INTO accounts(username,password_hash,contact,created_at) "
                "VALUES(?,?,?,?)",
                (username, password, contact, now),
            )
            db_conn.commit()
            return True, int(cur.lastrowid or 0), ""
        except sqlite3.IntegrityError as e:
            db_conn.rollback()
            return False, 0, f"{e} (SQLITE_CONSTRAINT - likely UNIQUE constraint violation)"
        except sqlite3.Error as e:
            db_conn.rollback()
            return False, 0, f"{e} (SQLITE_ERROR)"


def db_delete_account(db_conn, db_lock, account_id):
    with db_lock:
        try:
            db_conn.execute("DELETE FROM accounts WHERE id = ?", (account_id,))
            db_conn.commit()
            return True, ""
        except sqlite3.Error as e:
            db_conn.rollback()
            return False, str(e)


def db_update_wallet(db_conn, db_lock, account_id, soft_delta, hard_delta):
    """Add signed deltas. Return (success, error_text)."""
    row = db_get_by_id(db_conn, db_lock, account_id)
    if row is None:
        return False, "not found"
    soft = int(row["wallet_soft"] or 0) + soft_delta
    hard = int(row["wallet_hard"] or 0) + hard_delta
    if soft < 0 or hard < 0:
        return False, "Insufficient funds"
    with db_lock:
        try:
            db_conn.execute(
                "UPDATE accounts SET wallet_soft = wallet_soft + ?, "
                "wallet_hard = wallet_hard + ? WHERE id = ?",
                (soft_delta, hard_delta, account_id),
            )
            db_conn.commit()
            return True, ""
        except sqlite3.Error as e:
            db_conn.rollback()
            return False, str(e)


def db_change_password(db_conn, db_lock, account_id, old_password, new_password):
    """Check old password and replace stored password. Return (success, error_text)."""
    row = db_get_by_id(db_conn, db_lock, account_id)
    if row is None:
        return False, "not found"
    if row["password_hash"] != old_password:
        return False, "Invalid old password"
    with db_lock:
        try:
            db_conn.execute(
                "UPDATE accounts SET password_hash = ? WHERE id = ?",
                (new_password, account_id),
            )
            db_conn.commit()
            return True, ""
        except sqlite3.Error as e:
            db_conn.rollback()
            return False, str(e)


def _handle_add_account(conn, logger, db_conn, db_lock, addr, body):
    """A0: AddAccount -> response 0xA001 (payload 0x65)."""
    if len(body) != 0xE0:
        logger.error("Bad A0 size from %s:%d - expected %d, got %d",
                     addr[0], addr[1], 0xE0, len(body))
        return
    username = _cstr(body, 0x00, 0x20)
    password = _cstr(body, 0x20, 0x40)
    contact = _cstr(body, 0x60, 0x80)
    logger.info("A0 AddAccount request from %s:%d - username: %s, contact: [%s]",
                addr[0], addr[1], username, contact)

    error = validate_add_account(db_conn, db_lock, username, password, contact)
    if error is None:
        ok, account_id, error = db_add_account(db_conn, db_lock, username, password, contact)
    else:
        ok, account_id = False, 0

    payload = struct.pack("<BI", 1 if ok else 0, account_id)
    payload += _error_field("" if ok else error)
    conn.sendall(_pack_response(CMD_ADD_ACCOUNT, payload))
    logger.info("A0 AddAccount response sent to %s:%d - ok=%d, id=%d",
                addr[0], addr[1], 1 if ok else 0, account_id)


def _handle_get_account(conn, logger, db_conn, db_lock, addr, body):
    """A1: GetAccount -> response 0xA101 (payload 0x15D)."""
    if len(body) != 0x25:
        logger.error("Bad A1 size from %s:%d - expected %d, got %d",
                     addr[0], addr[1], 0x25, len(body))
        return
    key_type = body[0]
    account_id = struct.unpack_from("<I", body, 1)[0]
    username = _cstr(body, 5, 0x20)
    logger.info("A1 GetAccount request from %s:%d - keyType=%d, id=%d, username=%s",
                addr[0], addr[1], key_type, account_id, username)

    row = None
    error = ""
    if key_type == 0:
        row = db_get_by_id(db_conn, db_lock, account_id)
        if row is None:
            error = "not found"
    elif key_type == 1:
        row = db_get_by_username(db_conn, db_lock, username)
        if row is None:
            error = "not found"

    if row is None:
        payload = struct.pack("<BI", 0, 0)
        payload += _fixed_str("", 32)
        payload += _fixed_str("", 64)
        payload += _fixed_str("", 128)
        payload += struct.pack("<IIQQ", 0, 0, 0, 0)
        payload += _error_field(error)
    else:
        payload = struct.pack("<BI", 1, _u32(row["id"]))
        payload += _fixed_str(row["username"], 32)
        payload += _fixed_str(row["password_hash"], 64)
        payload += _fixed_str(row["contact"], 128)
        payload += struct.pack(
            "<IIQQ",
            _u32(row["created_at"]),
            _u32(row["last_login"]),
            _u64(row["wallet_soft"]),
            _u64(row["wallet_hard"]),
        )
        payload += _error_field("")
        logger.info("A1 GetAccount: Retrieved account ID=%d, Username=[%s], Contact=[%s]",
                    _u32(row["id"]), row["username"], row["contact"])

    conn.sendall(_pack_response(CMD_GET_ACCOUNT, payload))
    logger.info("A1 GetAccount response sent to %s:%d - ok=%d, account_id=%d",
                addr[0], addr[1], 1 if row is not None else 0, _u32(row["id"]) if row else 0)


def _handle_delete_account(conn, logger, db_conn, db_lock, addr, body):
    """A2: DeleteAccount -> response 0xA201 (payload 0x61)."""
    if len(body) != 4:
        logger.error("Bad A2 size from %s:%d - expected %d, got %d",
                     addr[0], addr[1], 4, len(body))
        return
    account_id = struct.unpack_from("<I", body, 0)[0]
    logger.info("A2 DeleteAccount request from %s:%d - account_id=%d",
                addr[0], addr[1], account_id)
    ok, error = db_delete_account(db_conn, db_lock, account_id)
    payload = struct.pack("<B", 1 if ok else 0) + _error_field("" if ok else error)
    conn.sendall(_pack_response(CMD_DELETE_ACCOUNT, payload))
    logger.info("A2 DeleteAccount response sent to %s:%d - ok=%d",
                addr[0], addr[1], 1 if ok else 0)


def _handle_update_wallet(conn, logger, db_conn, db_lock, addr, body):
    """A3: UpdateWallet -> response 0xA301 (payload 0x71)."""
    if len(body) != 0xC:
        logger.error("Bad A3 size from %s:%d - expected %d, got %d",
                     addr[0], addr[1], 0xC, len(body))
        return
    account_id, soft_delta, hard_delta = struct.unpack_from("<Iii", body, 0)
    logger.info("A3 UpdateWallet request from %s:%d - account_id=%d, soft_delta=%d, hard_delta=%d",
                addr[0], addr[1], account_id, soft_delta, hard_delta)

    ok, error = db_update_wallet(db_conn, db_lock, account_id, soft_delta, hard_delta)
    if ok:
        row = db_get_by_id(db_conn, db_lock, account_id)
        if row is None:
            ok = False
            error = "not found"

    if ok:
        soft = _u64(row["wallet_soft"])
        hard = _u64(row["wallet_hard"])
    else:
        soft = 0
        hard = 0

    payload = struct.pack("<BQQ", 1 if ok else 0, soft, hard)
    payload += _error_field("" if ok else error)
    conn.sendall(_pack_response(CMD_UPDATE_WALLET, payload))
    logger.info("A3 UpdateWallet response sent to %s:%d - ok=%d, new_soft=%d, new_hard=%d",
                addr[0], addr[1], 1 if ok else 0, soft, hard)


def _handle_get_wallet(conn, logger, db_conn, db_lock, addr, body):
    """A4: GetWallet -> response 0xA401 (payload 0x71)."""
    if len(body) != 4:
        logger.error("Bad A4 size from %s:%d - expected %d, got %d",
                     addr[0], addr[1], 4, len(body))
        return
    account_id = struct.unpack_from("<I", body, 0)[0]
    logger.info("A4 GetWallet request from %s:%d - account_id=%d",
                addr[0], addr[1], account_id)

    row = db_get_by_id(db_conn, db_lock, account_id)
    if row is None:
        payload = struct.pack("<BQQ", 0, 0, 0) + _error_field("not found")
    else:
        payload = struct.pack(
            "<BQQ", 1, _u64(row["wallet_soft"]), _u64(row["wallet_hard"])
        ) + _error_field("")
    conn.sendall(_pack_response(CMD_GET_WALLET, payload))
    logger.info("A4 GetWallet response sent to %s:%d - ok=%d, soft=%d, hard=%d",
                addr[0], addr[1], 1 if row else 0,
                _u64(row["wallet_soft"]) if row else 0,
                _u64(row["wallet_hard"]) if row else 0)


def _handle_list_accounts(conn, logger, db_conn, db_lock, addr, body):
    """A5: ListAccounts -> response 0xA501 (payload 0x65 + count * 0xBC)."""
    if len(body) != 0:
        logger.error("Bad A5 size from %s:%d - expected 0, got %d",
                     addr[0], addr[1], len(body))
        return
    logger.info("A5 ListAccounts request from %s:%d - blen=%d", addr[0], addr[1], len(body))
    try:
        rows = db_list_accounts(db_conn, db_lock)
        ok = True
        error = ""
    except sqlite3.Error as e:
        rows = []
        ok = False
        error = str(e)

    payload = struct.pack("<BI", 1 if ok else 0, len(rows)) + _error_field(error)
    for row in rows:
        payload += struct.pack("<I", _u32(row["id"]))
        payload += _fixed_str(row["username"], 32)
        payload += _fixed_str(row["contact"], 128)
        payload += struct.pack(
            "<IIQQ",
            _u32(row["created_at"]),
            _u32(row["last_login"]),
            _u64(row["wallet_soft"]),
            _u64(row["wallet_hard"]),
        )
    conn.sendall(_pack_response(CMD_LIST_ACCOUNTS, payload))
    logger.info("A5 ListAccounts response sent to %s:%d - %d accounts, ok=%d",
                addr[0], addr[1], len(rows), 1 if ok else 0)


def _handle_change_password(conn, logger, db_conn, db_lock, addr, body):
    """A6: ChangePassword -> response 0xA601 (payload 0x61)."""
    if len(body) != 0x84:
        logger.error("Bad A6 size from %s:%d - expected %d, got %d",
                     addr[0], addr[1], 0x84, len(body))
        return
    account_id = struct.unpack_from("<I", body, 0)[0]
    old_password = _cstr(body, 0x04, 0x40)
    new_password = _cstr(body, 0x44, 0x40)
    logger.info("A6 ChangePassword request from %s:%d - account_id=%d",
                addr[0], addr[1], account_id)

    ok, error = db_change_password(db_conn, db_lock, account_id, old_password, new_password)
    payload = struct.pack("<B", 1 if ok else 0) + _error_field("" if ok else error)
    conn.sendall(_pack_response(CMD_CHANGE_PASSWORD, payload))
    logger.info("A6 ChangePassword response sent to %s:%d - ok=%d",
                addr[0], addr[1], 1 if ok else 0)


def _recv_exact(conn, size):
    """Read exactly size bytes; return None on EOF."""
    buf = bytearray()
    while len(buf) < size:
        chunk = conn.recv(size - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def handle_client(conn, addr, logger, db_conn, db_lock):
    """Serve framed command packets on one connection until EOF."""
    handlers = {
        CMD_ADD_ACCOUNT: _handle_add_account,
        CMD_GET_ACCOUNT: _handle_get_account,
        CMD_DELETE_ACCOUNT: _handle_delete_account,
        CMD_UPDATE_WALLET: _handle_update_wallet,
        CMD_GET_WALLET: _handle_get_wallet,
        CMD_LIST_ACCOUNTS: _handle_list_accounts,
        CMD_CHANGE_PASSWORD: _handle_change_password,
    }
    try:
        while True:
            header = _recv_exact(conn, HEADER_SIZE)
            if header is None:
                break
            total_length, _zero, _proto_low, cmd = HEADER.unpack(header)
            if total_length < HEADER_SIZE:
                logger.error("Invalid packet length %d from %s:%d",
                             total_length, addr[0], addr[1])
                break
            body = _recv_exact(conn, total_length - HEADER_SIZE)
            if body is None:
                break
            logger.info("Received command 0x%02X from %s:%d with body length %d",
                        cmd, addr[0], addr[1], len(body))

            handler = handlers.get(cmd)
            if handler is None:
                logger.error("Unknown command 0x%02X from %s:%d", cmd, addr[0], addr[1])
                continue
            handler(conn, logger, db_conn, db_lock, addr, body)
    except (ConnectionResetError, OSError) as e:
        logger.error("Session error from %s:%d: %s", addr[0], addr[1], e)
    finally:
        conn.close()


def main(argv=None):
    p = base_parser("accountserver")
    p.add_argument("-p", "--port", type=int, default=3552, help="Listen port (default: 3552)")
    p.add_argument("-d", "--db", default=DEFAULT_DB,
                   help="SQLite DB path (default: data/account.db)")
    p.add_argument("-t", "--heartbeat-timeout", type=int, default=15,
                   help="Heartbeat online timeout seconds (default: 15)")
    p.add_argument("-c", "--create-defaults", action="store_true",
                   help="Force create default accounts (admin, root, user, test, www, mmm, kkk, aaa)")
    p.add_argument("-f", "--force-defaults", action="store_true",
                   help="Force recreation of default accounts (overwrites existing)")
    args = p.parse_args(argv)

    logger = setup_logging(args.log_level)
    db_dir = os.path.dirname(args.db)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    try:
        db_conn = connect_db(args.db)
        init_db(db_conn)
    except sqlite3.Error as e:
        logger.error("DB open failed: %s", e)
        return 1
    db_lock = threading.Lock()

    if account_count(db_conn, db_lock) == 0:
        logger.info("Database is empty, creating default accounts...")
        if create_default_accounts(db_conn, db_lock, logger):
            logger.info("Default accounts created successfully")
        else:
            logger.error("Failed to create default accounts")
    if args.create_defaults:
        if not create_default_accounts(db_conn, db_lock, logger):
            logger.error("Failed to create default accounts")
    if args.force_defaults:
        if not force_recreate_default_accounts(db_conn, db_lock, logger):
            logger.error("Failed to force recreate default accounts")

    with db_lock:
        default_count = db_conn.execute(
            "SELECT COUNT(*) FROM accounts WHERE username IN ('admin', 'root', 'user', 'test')"
        ).fetchone()[0]
        rows = db_conn.execute(
            "SELECT id, username FROM accounts ORDER BY username"
        ).fetchall()
    if default_count == 0:
        logger.warning("Default accounts are not available")
    else:
        logger.info("Default accounts are available")
        logger.info("Total accounts in database: %d", len(rows))
        for row in rows:
            logger.info("Account: %s (ID: %u)", row["username"], row["id"])

    logger.info("=== Account Server Starting ===")
    logger.info("Configuration: port=%d, log-level=%s, db=%s",
                args.port, args.log_level, args.db)

    serve_forever(HOST, args.port,
                  lambda c, a: handle_client(c, a, logger, db_conn, db_lock),
                  logger, "Server",
                  on_listen=lambda: logger.info("=== Account Server Started Successfully ==="))
    return 0


if __name__ == "__main__":
    sys.exit(main())
