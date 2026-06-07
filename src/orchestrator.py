import asyncio
import logging

from typing import List
from .models import ScanResult
from .database import DatabaseManager
from .scanner import ScannerEngine
from .notifier import Notifier
from .exceptions import PortWatcherError

logger = logging.getLogger(__name__)

class Orchestrator:
    def __init__(self, config: dict, db: DatabaseManager, scanner: ScannerEngine,
                 notifiers: List[Notifier]):
        self.config = config
        self.db = db
        self.scanner = scanner
        self.notifiers = notifiers
        self._stop_event = asyncio.Event()

    async def stop(self):
        self._stop_event.set()

    async def run_cycle(self):
        logger.info("Starting scan cycle")
        try:
            scan_results = await self.scanner.run_masscan()
            if not scan_results:
                logger.info("No open ports found")
                return

            sem = asyncio.Semaphore(5)

            async def process_one(res: ScanResult):
                async with sem:
                    if self.config.get('nmap_enabled'):
                        res = await self.scanner.enrich_with_nmap(res)
                    status, old = await self.db.upsert(res)
                    if status in ("new", "changed"):
                        await self._notify(status, res, old)
                    return status

            tasks = [process_one(r) for r in scan_results]
            await asyncio.gather(*tasks)
            logger.info("Scan cycle finished")
        except PortWatcherError as e:
            logger.error(f"PortWatcher error: {e}")
            await self._notify_error(str(e))
        except Exception as e:
            logger.exception("Unexpected error in cycle")
            await self._notify_error(f"Unexpected error: {e}")

    async def _notify(self, status: str, new: ScanResult, old: dict = None):
        if status == "new":
            msg = (f"<b>NEW PORT FOUND</b>\n"
                   f"IP: {new.ip}\nPort: {new.port}/{new.protocol}\n"
                   f"Service: {new.service_name}\nBanner: {new.banner}")
        elif status == "changed":
            msg = (f"<b>SERVICE CHANGED</b>\n"
                   f"IP: {new.ip}\nPort: {new.port}/{new.protocol}\n"
                   f"Old: {old['service']} - {old['banner']}\n"
                   f"New: {new.service_name} - {new.banner}")
        else:
            return
        for n in self.notifiers:
            try:
                await n.send(msg)
            except Exception as e:
                logger.error(f"Notifier failed: {e}")

    async def _notify_error(self, error_msg: str):
        msg = f"<b>Scanner Error</b>\n{error_msg}"
        for n in self.notifiers:
            try:
                await n.send(msg)
            except Exception:
                pass

    async def run_forever(self, interval: int):
        while not self._stop_event.is_set():
            await self.run_cycle()
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=interval)
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                break
        logger.info("Orchestrator stopped")