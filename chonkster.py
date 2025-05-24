#!/usr/bin/env python3
import os
import sys
import logging
import argparse
import pkgutil
import importlib
import yaml
import threading
from protocols.protocol_handler import ProtocolHandler

# --- Logging Setup ---
LOG_DIR = 'logs'
MAX_BYTES = 1 * 1024 * 1024  # 1MB
MAX_FILES = 1000
os.makedirs(LOG_DIR, exist_ok=True)

class SizeRotatingFileHandler(logging.Handler):
    def __init__(self, directory, base='current.log', maxBytes=MAX_BYTES, maxFiles=MAX_FILES):
        super().__init__()
        self.directory = directory
        self.basePath = os.path.join(directory, base)
        self.maxBytes = maxBytes
        self.maxFiles = maxFiles
        self.stream = open(self.basePath, 'a', encoding='utf-8')
        self.rollIndex = 0

    def emit(self, record):
        try:
            msg = self.format(record)
            self.stream.write(msg + '\n')
            self.stream.flush()
            if self.stream.tell() >= self.maxBytes:
                self.doRollover()
        except Exception:
            self.handleError(record)

    def doRollover(self):
        try:
            self.stream.close()
            target = os.path.join(self.directory, f"{self.rollIndex:03d}")
            os.replace(self.basePath, target)
        except Exception:
            pass
        finally:
            self.stream = open(self.basePath, 'a', encoding='utf-8')
            self.rollIndex = (self.rollIndex + 1) % self.maxFiles

# Configure root logger
logger = logging.getLogger()
logger.setLevel(logging.INFO)
file_handler = SizeRotatingFileHandler(LOG_DIR)
file_handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(threadName)s %(message)s'))
logger.addHandler(file_handler)
console_handler = logging.StreamHandler(sys.stdout)
console_handler.setLevel(logging.INFO)
console_handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(threadName)s %(message)s'))
logger.addHandler(console_handler)

# Redirect stdout/stderr to logger
class StreamToLogger:
    def __init__(self, logger, level):
        self.logger = logger
        self.level = level
    def write(self, msg):
        msg = msg.strip()
        if msg:
            self.logger.log(self.level, msg)
    def flush(self):
        pass

sys.stdout = StreamToLogger(logger, logging.INFO)
sys.stderr = StreamToLogger(logger, logging.ERROR)
# --- End Logging Setup ---


def load_handlers():
    handlers = {}
    for finder, name, _ in pkgutil.iter_modules(['protocols']):
        module = importlib.import_module(f"protocols.{name}")
        for attr in dir(module):
            cls = getattr(module, attr)
            if isinstance(cls, type) and issubclass(cls, ProtocolHandler) and cls is not ProtocolHandler:
                handlers[cls.NAME] = cls
    return handlers


def main():
    parser = argparse.ArgumentParser(description="Exfil Suite: DNS + NTP + ICMP (+ future)")
    parser.add_argument('--config', '-c', required=True, help='YAML config file')
    args = parser.parse_args()

    logger.info(f"Loading config from {args.config}")
    with open(args.config) as f:
        cfg = yaml.safe_load(f)

    handlers = load_handlers()
    threads = []
    dns_key = None

    # Start DNS handler first
    dns_conf = cfg.get('dns', {})
    if dns_conf.get('enabled', False):
        dns_cls = handlers.get('dns')
        if dns_cls:
            dns_inst = dns_cls(dns_conf)
            t = threading.Thread(target=dns_inst.start, name='dns-thread', daemon=True)
            t.start()
            threads.append(t)
            logger.info('[+] Started dns handler')
            dns_key = dns_inst.key_str

    # Propagate DNS key to any protocol needing decrypt fallback
    if dns_key:
        for proto in ('ntp', 'icmp'):
            conf = cfg.get(proto)
            if isinstance(conf, dict) and conf.get('decrypt', False) and not conf.get('key'):
                conf['key'] = dns_key
                logger.info(f"[*] Propagated DNS key to {proto}")

    # Start all other handlers
    for name, handler_cls in handlers.items():
        if name == 'dns':
            continue
        conf = cfg.get(name, {})
        if not conf.get('enabled', False):
            continue
        inst = handler_cls(conf)
        t = threading.Thread(target=inst.start, name=f'{name}-thread', daemon=True)
        t.start()
        threads.append(t)
        logger.info(f'[+] Started {name} handler')

    try:
        for t in threads:
            t.join()
    except KeyboardInterrupt:
        logger.info('Shutting down…')

if __name__ == '__main__':
    main()
