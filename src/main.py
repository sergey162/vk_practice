import asyncio
import json
import logging
import os
import signal
import sys
from pathlib import Path
from typing import List

from dotenv import load_dotenv
from pydantic import BaseModel, Field, validator

from src.database import DatabaseManager
from src.exceptions import ConfigurationError
from src.notifier import TelegramNotifier, EmailNotifier, Notifier
from src.orchestrator import Orchestrator
from src.scanner import ScannerEngine

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout)
    ]
)

logger = logging.getLogger("port_watcher")

class ConfigModel(BaseModel):
    targets: List[str]
    ports: str
    masscan_rate: int = Field(ge=1, le=1000000)
    interface: str = "eth0"
    scan_interval_seconds: int = Field(3600, ge=60)
    nmap_enabled: bool = False
    telegram: dict = Field(default_factory=lambda: {"enabled": False})
    email: dict = Field(default_factory=lambda: {"enabled": False})

    @validator('targets')
    def targets_not_empty(cls, v):
        if not v:
            raise ValueError('targets list cannot be empty')
        return v

def load_config(config_path: str) -> dict:
    try:
        with open(config_path, 'r') as f:
            raw = json.load(f)
        validated = ConfigModel(**raw).dict()
        logger.info("Configuration loaded and validated")
        return validated
    except Exception as e:
        raise ConfigurationError(f"Invalid config: {e}") from e

def setup_notifiers(config: dict) -> List[Notifier]:
    notifiers = []
    if config.get('telegram', {}).get('enabled'):
        token = os.getenv("TELEGRAM_BOT_TOKEN")
        chat_id = os.getenv("TELEGRAM_CHAT_ID")
        if token and chat_id:
            notifiers.append(TelegramNotifier(token, chat_id))
            logger.info("Telegram notifier enabled")
        else:
            logger.warning("Telegram enabled but TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID missing")

    if config.get('email', {}).get('enabled'):
        smtp_host = os.getenv("SMTP_HOST")
        smtp_port = int(os.getenv("SMTP_PORT", "587"))
        smtp_user = os.getenv("SMTP_USER")
        smtp_pass = os.getenv("SMTP_PASSWORD")
        email_from = os.getenv("EMAIL_FROM")
        email_to = os.getenv("EMAIL_TO")
        if all([smtp_host, smtp_user, smtp_pass, email_from, email_to]):
            notifiers.append(EmailNotifier(
                smtp_host, smtp_port, smtp_user, smtp_pass,
                email_from, email_to
            ))
            logger.info("Email notifier enabled")
        else:
            logger.warning("Email enabled but missing env variables")
    return notifiers

async def main_async(config_path: str):

    config = load_config(config_path)

    db_path = os.getenv("DATABASE_PATH", "data/scans.db")

    Path(os.path.dirname(db_path)).mkdir(parents=True, exist_ok=True)

    db = DatabaseManager(db_path)
    await db.init_db()

    scanner = ScannerEngine(config)

    notifiers = setup_notifiers(config)

    orchestrator = Orchestrator(config, db, scanner, notifiers)

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, lambda: asyncio.create_task(orchestrator.stop()))

    logger.info("Starting Port Watcher")
    try:
        await orchestrator.run_forever(config['scan_interval_seconds'])
    except asyncio.CancelledError:
        logger.info("Main task cancelled")
    finally:
        logger.info("Shutdown complete")

def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} config.json")
        sys.exit(1)
    config_file = sys.argv[1]
    try:
        asyncio.run(main_async(config_file))
    except KeyboardInterrupt:
        logger.info("Received keyboard interrupt")
    except ConfigurationError as e:
        logger.error(f"Configuration error: {e}")
        sys.exit(1)
    except Exception as e:
        logger.exception("Unhandled exception")
        sys.exit(1)

if __name__ == "__main__":
    main()