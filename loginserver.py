#!/usr/bin/env python3
"""Clean-room Linux implementation of loginserver.

Matches loginserver.exe findings under decompiled/loginserver/:
  - 10-byte packet header: u32 total_length, u32 zero, u8 protocol_low,
    u8 command.
  - Login 0xE0 (bodies 50 or 54 bytes), A1 GetAccount verification with
    accountserver, 0xE1 zone list, 0xE2 zone lookup.
  - Zone control 0x20 register (reply 0x21), 0x22 heartbeat, 0x25 unregister.
  - No account database; passwords stay clear text.
"""
import socket
import struct
import sys
import threading
import time

from common import base_parser, setup_logging, serve_forever

HOST = "0.0.0.0"
DEFAULT_PORT = 3551
DEFAULT_ACCOUNT_HOST = "127.0.0.1"
DEFAULT_ACCOUNT_PORT = 3552

HEADER = struct.Struct("<IIBB")
HEADER_SIZE = 10
A1_RESPONSE_BODY_SIZE = 0x15D
ZONE_FRESH_NS = 21_000_000_000
ZONE_RECORD_SIZE = 99


def recv_exact(conn, size):
    """Read exactly size bytes. Return None on EOF."""
    buf = bytearray()
    while len(buf) < size:
        chunk = conn.recv(size - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def pack_packet(command, payload=b""):
    header = HEADER.pack(HEADER_SIZE + len(payload), 0, 0x01, command)
    return header + payload


def cstr(raw):
    return raw.split(b"\x00", 1)[0]


def fixed_field(value, size):
    if isinstance(value, str):
        raw = value.encode("utf-8", errors="replace")
    else:
        raw = bytes(value)
    raw = raw.split(b"\x00", 1)[0]
    return raw[:size - 1].ljust(size, b"\x00")


def c_strncmp_equal(a, b, limit):
    """Match C strncmp over limit bytes, stopping at NUL."""
    for i in range(limit):
        ca = a[i] if i < len(a) else 0
        cb = b[i] if i < len(b) else 0
        if ca != cb:
            return False
        if ca == 0:
            return True
    return True


class Zone:
    def __init__(self, zone_id, name, ip, port, capacity):
        self.id = zone_id
        self.name = name
        self.ip = ip
        self.port = port
        self.capacity = capacity
        self.online = 0
        self.last_seen_ns = time.monotonic_ns()


class ServerState:
    def __init__(self):
        self.lock = threading.Lock()
        self.zones = {}
        self.next_id = 0


class LoginSession:
    def __init__(self, conn, addr, args, state, logger):
        self.conn = conn
        self.host = addr[0]
        self.port = addr[1]
        self.args = args
        self.state = state
        self.logger = logger
        self.acct_sock = None
        self.zone_id = 0

    def close_account(self):
        if self.acct_sock is not None:
            try:
                self.acct_sock.close()
            except OSError:
                pass
            self.acct_sock = None

    def ensure_account_connection(self):
        if self.acct_sock is not None:
            return True
        host = self.args.account_host
        port = self.args.account_port
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as e:
            self.logger.error("account resolve failed: %s", e)
            return False
        last_error = None
        for family, socktype, proto, _canon, sockaddr in infos:
            sock = socket.socket(family, socktype, proto)
            try:
                sock.settimeout(5.0)
                sock.connect(sockaddr)
                sock.settimeout(None)
                self.acct_sock = sock
                self.logger.info("connected to accountserver %s:%d", host, port)
                return True
            except OSError as e:
                last_error = e
                sock.close()
        self.logger.error("account connect failed: %s", last_error)
        return False

    def account_get(self, username):
        username_field = fixed_field(username, 32)
        body = bytes([1]) + struct.pack("<I", 0) + username_field
        try:
            self.acct_sock.sendall(pack_packet(0xA1, body))
            header = recv_exact(self.acct_sock, HEADER_SIZE)
            if header is None:
                raise ConnectionError("connection closed")
            total, _zero, _proto, _cmd = HEADER.unpack(header)
            if total < HEADER_SIZE:
                self.logger.error("Invalid response from account server")
                return None
            body_len = total - HEADER_SIZE
            if body_len != A1_RESPONSE_BODY_SIZE:
                self.logger.error("Invalid response size from account server")
                return None
            payload = recv_exact(self.acct_sock, body_len)
            if payload is None:
                raise ConnectionError("connection closed")
            return payload
        except OSError as e:
            self.logger.error(
                "Account server communication failed: %s, closing connection for reconnection",
                e,
            )
            self.close_account()
            return None

    def send_login_failed(self):
        payload = struct.pack("<H", 2) + b"login failed".ljust(0x50, b"\x00")
        self.conn.sendall(pack_packet(0xE0, payload))

    def handle_login(self, body):
        if len(body) not in (0x32, 0x36):
            for expected in (50, 54):
                self.logger.error(
                    "Unexpected E0 size from %s:%d - expected %d, got %d",
                    self.host, self.port, expected, len(body),
                )
            return
        account = cstr(body[0x00:0x15]).decode("utf-8", errors="replace")
        password = cstr(body[0x15:0x32])
        self.logger.info("Login request from %s:%d - account: %s",
                         self.host, self.port, account)

        ok = False
        if not self.ensure_account_connection():
            self.logger.error(
                "Failed to establish account server connection for login request from %s:%d",
                self.host, self.port,
            )
        else:
            self.logger.info(
                "Account server connection verified for login request from %s:%d",
                self.host, self.port,
            )
            payload = self.account_get(account)
            if payload is not None:
                stored_password = payload[0x25:0x25 + 64]
                if payload[0] != 0 and c_strncmp_equal(stored_password, password, 0x15):
                    ok = True
                    self.logger.info("Account verification successful for %s from %s:%d",
                                     account, self.host, self.port)
                else:
                    self.logger.error("Account verification failed for %s from %s:%d",
                                      account, self.host, self.port)

        if not ok:
            self.logger.error("Login failed for %s from %s:%d - incorrect password",
                              account, self.host, self.port)
            self.send_login_failed()
            return
        self.send_zone_list(account, len(body) == 0x36)

    def handle_zone_query(self, body):
        if len(body) != 1:
            self.logger.error("bad E1 query size")
            return
        zone_id = body[0]
        payload = bytearray(0x18)
        with self.state.lock:
            zone = self.state.zones.get(zone_id)
            fresh = (zone is not None and
                     time.monotonic_ns() - zone.last_seen_ns < ZONE_FRESH_NS)
            if fresh:
                payload[0] = zone_id
                ip = fixed_field(zone.ip, 16)
                payload[4:20] = ip
                struct.pack_into("<H", payload, 20, zone.port)
        self.conn.sendall(pack_packet(0xE2, bytes(payload)))

    def send_zone_list(self, account, long_format):
        now = time.monotonic_ns()
        with self.state.lock:
            zones = [z for z in self.state.zones.values()
                     if now - z.last_seen_ns < ZONE_FRESH_NS]
        zones.sort(key=lambda z: z.id)

        records = bytearray()
        for zone in zones:
            record = bytearray(ZONE_RECORD_SIZE)
            record[0] = zone.id & 0xFF
            name = fixed_field(zone.name, 17)
            record[1:18] = name
            status = fixed_field(f"{zone.online}/{zone.capacity}", 81)
            record[18:99] = status
            records.extend(record)

        count = len(zones) & 0xFF
        if long_format:
            header = bytearray(0x17)
            if zones:
                header[0x15] = count
            payload = bytes(header) + bytes(records)
        else:
            payload = struct.pack("<H", count) + bytes(records)
        self.conn.sendall(pack_packet(0xE1, payload))

        if not zones:
            self.logger.info("Login successful for account %s from %s:%d - sent empty server list",
                             account, self.host, self.port)
        else:
            self.logger.info("Login successful for account %s from %s:%d - sent server list with %d zones",
                             account, self.host, self.port, len(zones))

    def handle_register(self, body):
        if len(body) != 0x38:
            self.logger.error(
                "Bad Z2L_REGISTER size from %s:%d - expected %d, got %d",
                self.host, self.port, 0x38, len(body),
            )
            return
        name = cstr(body[0x00:0x20]).decode("utf-8", errors="replace")
        ip = cstr(body[0x20:0x30]).decode("utf-8", errors="replace")
        port = struct.unpack_from("<H", body, 0x30)[0]
        capacity = struct.unpack_from("<I", body, 0x34)[0]

        with self.state.lock:
            zone_id = 0
            for _ in range(255):
                self.state.next_id = 1 if self.state.next_id >= 255 else self.state.next_id + 1
                if self.state.next_id not in self.state.zones:
                    zone_id = self.state.next_id
                    break
            if zone_id != 0:
                self.state.zones[zone_id] = Zone(zone_id, name, ip, port, capacity)

        if zone_id == 0:
            self.logger.error(
                "Zone registration rejected from %s:%d - no available ID for name=%s",
                self.host, self.port, name,
            )
            payload = b"\x00\x00\x00\x00"
        else:
            self.zone_id = zone_id
            self.logger.info(
                "Zone registered from %s:%d - id=%d, name=%s, ip=%s, port=%d, capacity=%d",
                self.host, self.port, zone_id, name, ip, port, capacity,
            )
            payload = bytes([1, zone_id & 0xFF, 0, 0])
        self.conn.sendall(pack_packet(0x21, payload))

    def handle_heartbeat(self, body):
        if len(body) != 8:
            self.logger.error(
                "Bad Z2L_HEARTBEAT size from %s:%d - expected %d, got %d",
                self.host, self.port, 8, len(body),
            )
            return
        zone_id = body[0]
        online = struct.unpack_from("<I", body, 4)[0]
        with self.state.lock:
            zone = self.state.zones.get(zone_id)
            if zone is None:
                self.logger.error("Heartbeat from unknown zone id=%d via %s:%d",
                                  zone_id, self.host, self.port)
            else:
                zone.online = online
                zone.last_seen_ns = time.monotonic_ns()
                self.logger.info(
                    "Heartbeat from zone %d (%s) via %s:%d - online: %d",
                    zone_id, zone.name, self.host, self.port, online,
                )

    def handle_unregister(self, body):
        if len(body) != 4:
            self.logger.error(
                "Bad Z2L_UNREGISTER size from %s:%d - expected %d, got %d",
                self.host, self.port, 4, len(body),
            )
            return
        zone_id = body[0]
        with self.state.lock:
            zone = self.state.zones.pop(zone_id, None)
        if zone is None:
            self.logger.error("Unregister unknown zone id=%d via %s:%d",
                              zone_id, self.host, self.port)
            return
        self.logger.info("Zone unregistered via %s:%d - id=%d, name=%s",
                         self.host, self.port, zone_id, zone.name)
        if self.zone_id == zone_id:
            self.zone_id = 0

    def cleanup_zone(self):
        if not self.zone_id:
            return
        with self.state.lock:
            zone = self.state.zones.pop(self.zone_id, None)
        if zone is not None:
            self.logger.info("Zone connection closed from %s:%d, removing id=%d, name=%s",
                             self.host, self.port, self.zone_id, zone.name)


def handle_client(conn, addr, args, state, logger):
    session = LoginSession(conn, addr, args, state, logger)
    try:
        while True:
            header = recv_exact(conn, HEADER_SIZE)
            if header is None:
                break
            total, _zero, _proto, command = HEADER.unpack(header)
            if total < HEADER_SIZE:
                logger.error("Client session ended from %s:%d", addr[0], addr[1])
                break
            body = recv_exact(conn, total - HEADER_SIZE)
            if body is None:
                break
            if command == 0x20:
                session.handle_register(body)
            elif command == 0x22:
                session.handle_heartbeat(body)
            elif command == 0x25:
                session.handle_unregister(body)
            elif command == 0xE0:
                session.handle_login(body)
            elif command == 0xE1:
                session.handle_zone_query(body)
    except OSError as e:
        logger.error("Client session error from %s:%d: %s", addr[0], addr[1], e)
    finally:
        session.cleanup_zone()
        session.close_account()
        try:
            conn.close()
        except OSError:
            pass


def main(argv=None):
    p = base_parser("loginserver")
    p.add_argument("-p", "--port", type=int, default=DEFAULT_PORT,
                   help="Listen port (default: 3551)")
    p.add_argument("--account-host", default=DEFAULT_ACCOUNT_HOST,
                   help="Account server host (default: 127.0.0.1)")
    p.add_argument("--account-port", type=int, default=DEFAULT_ACCOUNT_PORT,
                   help="Account server port (default: 3552)")
    args = p.parse_args(argv)
    logger = setup_logging(args.log_level)
    state = ServerState()

    logger.info("=== Loginserver Starting ===")
    logger.info("Configuration: port=%d, log-level=%s, account-server=%s:%d",
                args.port, args.log_level, args.account_host, args.account_port)
    serve_forever(
        HOST, args.port,
        lambda c, a: handle_client(c, a, args, state, logger),
        logger, "Server",
        on_listen=lambda: logger.info("=== Loginserver Started Successfully ==="),
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
