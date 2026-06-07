# Port Watcher

Automated port scanner using masscan with notifications (Telegram/Email) and historical tracking in SQLite.

## Features

- Fast scanning with masscan (multi-threaded)
- Service detection via nmap (optional)
- Persistent storage with change tracking (new ports, service changes)
- Notifications via Telegram and/or Email
- Asynchronous architecture (asyncio)
- Configuration via JSON + environment variables

## Requirements

- Python 3.9+
- masscan installed and in PATH (requires root for raw sockets)
- nmap installed and in PATH (optional, for service detection)
- Telegram bot token (if using Telegram)

## Installation

1. Clone repository
2. Create virtual environment:
   python -m venv venv
   source venv/bin/activate
3. Install dependencies
    pip install -r requirements.txt
4. Copy example env and config
    cp .env.example .env
    cp config/config.json.example config/config.json
5. Edit .env with your token and credentials
6. Edit config/config.json to set scan targets, ports, rate, etc.

## Usage
    python3 -m src.main config/config.json