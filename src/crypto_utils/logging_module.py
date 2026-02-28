import base64
import json
import logging
from typing import cast

from colorama import init, Fore, Style

INSIDE_LEVEL = 15
OUTSIDE_LEVEL = 21

LOG_FORMAT = ".%(msecs)03d | %(levelname)s | %(message)s"


class StructuredLogger(logging.Logger):
    def inside(self, message, *args, **kwargs):
        if self.isEnabledFor(15):
            safe_args = self._safe_args(args)
            self._log(15, message, safe_args, **kwargs)  # type: ignore

    def outside(self, message, *args, **kwargs):
        if self.isEnabledFor(21):
            safe_args = self._safe_args(args)
            self._log(21, message, safe_args, **kwargs)  # type: ignore

    @staticmethod
    def _safe_args(args):
        if args is None:
            return ""
        return tuple(
            base64.b64encode(a).decode() if isinstance(a, bytes) else a for a in args
        )


class ColoredFormatter(logging.Formatter):
    def format(self, record):
        levelname = record.levelname
        if "INSIDE" in levelname:
            levelname_color = f"{Fore.GREEN}{levelname}{Style.RESET_ALL}"
        elif "OUTSIDE" in levelname:
            levelname_color = f"{Fore.CYAN}{levelname}{Style.RESET_ALL}"
        else:
            levelname_color = levelname
        record.levelname = levelname_color
        return super().format(record)


def instantiate_logger(name: str) -> StructuredLogger:
    logging.addLevelName(INSIDE_LEVEL, f"{name.upper()}_INSIDE")
    logging.addLevelName(OUTSIDE_LEVEL, f"{name.upper()}_OUTSIDE")

    logging.setLoggerClass(StructuredLogger)
    basic_logger = logging.getLogger(name)
    basic_logger.setLevel(logging.DEBUG)

    handler = logging.StreamHandler()
    formatter = ColoredFormatter(LOG_FORMAT)
    handler.setFormatter(formatter)
    basic_logger.addHandler(handler)

    logger = cast(StructuredLogger, basic_logger)
    return logger


def log_data(
    logger: StructuredLogger, direction: str, data: bytes, description: str = ""
):
    """
    direction: "SEND" or "RECV"
    data: coming/going bytes
    description: eg ClientHello, Finished, Application data
    """
    try:
        obj = json.loads(data.decode())
        formatted = json.dumps(obj, indent=2)
        logger.outside(f"{direction} {description} (JSON):\n{formatted}")
    except (json.JSONDecodeError, UnicodeDecodeError):
        hex_preview = data.hex()[:64] + ("..." if len(data) > 32 else "")
        b64_preview = base64.b64encode(data).decode()[:64] + (
            "..." if len(data) > 48 else ""
        )
        logger.outside(f"{direction} {description}:")
        logger.outside(f"  Bytes ({len(data)}): {data[:50]!r}...")
        logger.outside(f"  Hex: {hex_preview}")
        logger.outside(f"  Base64: {b64_preview}")


init()
