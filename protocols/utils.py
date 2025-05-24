class ProtocolHandler:
    """
    Base class for all protocol handlers.
    Subclasses must define:
      - NAME: unique string key matching config.yaml
      - __init__(self, config: dict)
      - start(self) → blocking or long-running
    """
    NAME = None

    def __init__(self, config: dict):
        self.config = config

    def start(self):
        raise NotImplementedError("must implement in subclass")
root@debian-s-1vcpu-512mb-10gb-sfo3-01:~/chonkster# cat protocols/utils.py 
import hashlib
from typing import List

def derive_key(key_str: str) -> bytes:
    try:
        raw = bytes.fromhex(key_str)
        if len(raw)==32:
            return raw
    except:
        pass
    return hashlib.sha256(key_str.encode()).digest()

def split_into_chunks(s: str, size: int) -> List[str]:
    return [s[i:i+size] for i in range(0, len(s), size)]