"""Shared helpers for the clean-room Linux skeleton servers.

This code is written from the extracted strings and SQL schemas only.
No original binary code is copied. No .exe was run.
"""
import argparse
import logging
import socket
import sqlite3
import threading

LOG_LEVELS = ["trace", "debug", "info", "warn", "error", "fatal"]
VERSION = "0.4.8-f1cfd6ec"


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
    p.add_argument("-v", "--version", action="version", version=VERSION,
                   help="Show version")
    p.add_argument("-l", "--log-level", default="info",
                   choices=LOG_LEVELS,
                   help="trace|debug|info|warn|error|fatal (default: info)")
    return p


def connect_db(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def _handle_connection(conn, addr, handler, logger):
    """Call handler and catch any exception, logging it so the thread does not die silently."""
    try:
        handler(conn, addr)
    except Exception as e:
        logger.error("Handler raised exception: %s", e)
    finally:
        try:
            conn.close()
        except OSError:
            pass


def serve_forever(host: str, port: int, handler, logger: logging.Logger, server_name: str,
                  on_listen=None) -> None:
    """Run a threaded TCP server. handler(conn, addr) is called per connection."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(128)
    logger.info("%s listening on %s:%d", server_name, host, port)
    if on_listen is not None:
        on_listen()
    try:
        while True:
            conn, addr = srv.accept()
            t = threading.Thread(target=_handle_connection, args=(conn, addr, handler, logger), daemon=True)
            t.start()
    except KeyboardInterrupt:
        logger.info("%s shutting down gracefully...", server_name)
    finally:
        try:
            srv.close()
        except OSError:
            pass
