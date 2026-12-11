#!/usr/bin/env python3
"""Clean-room Linux skeleton for loginserver.

Inferred from strings: stateless gateway on 3551, forwards auth to
accountserver on 3552, no SQL tables of its own. CLI:
  -p/--port (default 3551), -l/--log-level,
  --account-host (127.0.0.1), --account-port (3552)
"""
import argparse
import socket
import sys

from common import base_parser, setup_logging, serve_forever, recv_exact

HOST = "0.0.0.0"
# The original used I/O completion ports; this skeleton uses threads.


def handle_client(conn, addr, args, logger):
    try:
        # Original prints: LoginRequest: account=%s password=%s and
        # Account server connection initialized: %s:%d
        logger.info("Client connected from %s:%d", addr[0], addr[1])
        data = conn.recv(4096)
        if not data:
            return
        logger.info("LoginRequest: %r", data[:64])
        # Forward to account server (single TCP round-trip, skeleton framing)
        try:
            with socket.create_connection(
                (args.account_host, args.account_port), timeout=5
            ) as up:
                up.sendall(data)
                reply = up.recv(4096)
        except OSError as e:
            logger.error("Failed to initialize account connection: %s", e)
            reply = b"Cannot connect to account server\n"
        if reply:
            conn.sendall(reply)
    except OSError as e:
        logger.warning("Session disconnected: %s", e)
    finally:
        conn.close()


def main(argv=None) -> int:
    p = base_parser("loginserver (skeleton)")
    p.add_argument("-p", "--port", type=int, default=3551,
                   help="Listen port (default: 3551)")
    p.add_argument("--account-host", default="127.0.0.1",
                   help="Account server host (default: 127.0.0.1)")
    p.add_argument("--account-port", type=int, default=3552,
                   help="Account server port (default: 3552)")
    args = p.parse_args(argv)
    logger = setup_logging(args.log_level)
    logger.info("=== Loginserver Starting ===")
    logger.info("Configuration: port=%d, log-level=%s, account-server=%s:%d",
                args.port, args.log_level, args.account_host, args.account_port)
    serve_forever(HOST, args.port,
                  lambda c, a: handle_client(c, a, args, logger),
                  logger, "LoginServer")
    return 0


if __name__ == "__main__":
    sys.exit(main())
