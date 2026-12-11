"""Shared helpers for the clean-room Linux skeleton servers.

This code is written from the extracted strings and SQL schemas only.
No original binary code is copied. No .exe was run.
"""
import argparse
import logging
import socket
import sqlite3
import sys
import threading
import time

LOG_LEVELS = ["trace", "debug", "info", "warn", "error", "fatal"]


def setup_logging(level_name: str) -> logging.Logger:
    lvl = level_name.lower()
    mapping = {
        "trace": logging.DEBUG,
        "debug": logging.DEBUG,
        "info": logging.INFO,
        "warn": logging.WARNING,
        "error": logging.ERROR,
        "fatal": logging.CRITICAL,
    }
    logging.basicConfig(
        level=mapping.get(lvl, logging.INFO),
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    return logging.getLogger("a3server")


def base_parser(description: str) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=description, add_help=True)
    # version is optional; keep if you need it
    # p.add_argument("-v", "--version", action="version", version="A3 skeleton 0.1.0")
    p.add_argument("-l", "--log-level", default="info",
                   choices=LOG_LEVELS,
                   help="Log level (trace|debug|info|warn|error|fatal) (default: info)")
    return p


def serve_forever(host: str, port: int, handler, logger: logging.Logger, server_name: str) -> None:
    """Run a threaded TCP server. handler(conn, addr) is called per connection."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(128)
    logger.info("%s listening on %s:%d", server_name, host, port)
    try:
        while True:
            conn, addr = srv.accept()
            t = threading.Thread(target=handler, args=(conn, addr), daemon=True)
            t.start()
    except KeyboardInterrupt:
        logger.info("%s shutting down gracefully...", server_name)
    finally:
        try:
            srv.close()
        except OSError:
            pass


def recv_exact(conn: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            break
        data += chunk
    return data


def now_ts() -> int:
    return int(time.time())


def connect_db(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn
