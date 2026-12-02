import logging
import os
import time
from pathlib import Path

_logger: logging.Logger | None = None


def init_audit(instance_path: str | Path) -> None:
    global _logger
    if _logger is not None:
        return

    instance_dir = Path(instance_path)
    instance_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(instance_dir, 0o700)

    log_path = instance_dir / "audit.log"
    log_path.touch(exist_ok=True)
    os.chmod(log_path, 0o600)

    logger = logging.getLogger("zerovault.audit")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if not logger.handlers:
        handler = logging.FileHandler(log_path)
        fmt = logging.Formatter("%(asctime)s %(message)s")
        fmt.converter = time.gmtime
        handler.setFormatter(fmt)
        logger.addHandler(handler)
    _logger = logger


def audit(event: str, **fields: object) -> None:
    if _logger is not None:
        details = "".join(f" {key}={value!r}" for key, value in fields.items())
        _logger.info("%s%s", event, details)
