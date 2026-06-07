import aiosqlite
import logging

from datetime import datetime
from typing import Optional, Tuple
from .models import ScanResult
from .exceptions import DatabaseError

logger = logging.getLogger(__name__)

class DatabaseManager:
    def __init__(self, db_path: str):
        self.db_path = db_path

    async def init_db(self):
        try:
            async with aiosqlite.connect(self.db_path) as db:
                await db.execute("""
                    CREATE TABLE IF NOT EXISTS hosts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ip TEXT NOT NULL,
                        port INTEGER NOT NULL,
                        proto TEXT DEFAULT 'tcp',
                        service TEXT,
                        banner TEXT,
                        first_seen DATETIME,
                        last_seen DATETIME,
                        UNIQUE(ip, port, proto)
                    )
                """)
                await db.commit()
        except Exception as e:
            raise DatabaseError(f'Failed to init db: {e}') from e

    async def get_existing(self, ip: str, port: int, proto: str = 'tcp') -> Optional[dict]:
        try:
            async with aiosqlite.connect(self.db_path) as db:
                db.row_factory = aiosqlite.Row
                cursor = await db.execute(
                    "SELECT * FROM hosts WHERE ip = ? AND port = ? AND proto = ?",
                    (ip, port, proto)
                )
                row = await cursor.fetchone()
                return dict(row) if row else None
        except Exception as e:
            raise DatabaseError(f'Failed to query DB: {e}') from e

    async def upsert(self, result: ScanResult) -> Tuple[str, Optional[dict]]:
        now = datetime.now()
        existing = await self.get_existing(result.ip, result.port, result.protocol)

        try:
            async with aiosqlite.connect(self.db_path) as db:
                if existing:
                    await db.execute("""
                        UPDATE hosts
                        SET last_seen = ?, service = ?, banner = ?
                        WHERE id = ?
                    """, (now, result.service_name, result.banner, existing['id']))
                    
                    if existing['service'] != result.service_name or existing['banner'] != result.banner:
                        status = 'changed'
                    else:
                        status = 'updated'
                else:
                    await db.execute("""
                        INSERT INTO hosts (ip, port, proto, service, banner, first_seen, last_seen)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                    """, (result.ip, result.port, result.protocol, result.service_name, result.banner, now, now))  # исправлено: result.protocol
                    status = 'new'
                    existing = None
                await db.commit()
                
                return status, existing
        except Exception as e:
            raise DatabaseError(f'Failed to upsert: {e}') from e