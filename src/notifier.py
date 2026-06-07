import logging
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Optional
import aiohttp
import asyncio
from .exceptions import NotificationError

logger = logging.getLogger(__name__)

class Notifier:
    async def send(self, message: str):
        raise NotImplementedError

class TelegramNotifier(Notifier):
    def __init__(self, token: str, chat_id: str):
        self.token = token
        self.chat_id = chat_id
        self.api_url = f"https://api.telegram.org/bot{self.token}/sendMessage"

    async def send(self, text: str):
        if not self.token or not self.chat_id:
            logger.warning("Telegram not configured, skipping")
            return
        payload = {
            "chat_id": self.chat_id,
            "text": text,
            "parse_mode": "HTML"
        }
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(self.api_url, json=payload) as resp:
                    if resp.status != 200:
                        error_text = await resp.text()
                        logger.error(f"Telegram API error: {error_text}")
                        raise NotificationError(f"Telegram API error: {resp.status}")
                    logger.debug("Telegram notification sent")
        except Exception as e:
            raise NotificationError(f"Failed to send Telegram: {e}") from e

class EmailNotifier(Notifier):
    def __init__(self, smtp_host: str, smtp_port: int, user: str, password: str,
                 from_addr: str, to_addr: str):
        self.smtp_host = smtp_host
        self.smtp_port = smtp_port
        self.user = user
        self.password = password
        self.from_addr = from_addr
        self.to_addr = to_addr

    async def send(self, text: str):
        loop = asyncio.get_event_loop()
        try:
            await loop.run_in_executor(None, self._send_sync, text)
        except Exception as e:
            raise NotificationError(f"Failed to send email: {e}") from e

    def _send_sync(self, text: str):
        msg = MIMEMultipart()
        msg["From"] = self.from_addr
        msg["To"] = self.to_addr
        msg["Subject"] = "Port Watcher Alert"
        msg.attach(MIMEText(text, "plain", "utf-8"))

        if self.smtp_port == 465:
            server = smtplib.SMTP_SSL(self.smtp_host, self.smtp_port)
        else:
            server = smtplib.SMTP(self.smtp_host, self.smtp_port)
            server.starttls()
        server.login(self.user, self.password)
        server.send_message(msg)
        server.quit()