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