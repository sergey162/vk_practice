import asyncio
import json
import logging
import re

from typing import List

from .models import ScanResult
from .utils import run_subprocess, check_executable
from .exceptions import ScannerError

logger = logging.getLogger(__name__)

class ScannerEngine:
    def __init__(self, config: dict):
        self.targets = config['targets']
        self.ports = config['ports']
        self.rate = config['masscan_rate']
        self.interface = config.get('interface', 'eth0')
        self.nmap_enabled = config.get('nmap_enabled', False)

        if not check_executable('masscan'):
            raise ScannerError('Masscan not found in PATH')
        if self.nmap_enabled and not check_executable('nmap'):
            raise ScannerError('Nmap not found in PATH (nmap_enabled=True)')
        
    async def run_masscan(self) -> List[ScanResult]:
        if not check_executable("masscan"):
            logger.error("Masscan not found in PATH. Skipping scan.")
            return []

        targets_str = ",".join(self.targets)
        cmd = [
            "masscan", targets_str,
            "-p", self.ports,
            "--rate", str(self.rate),
            "-e", self.interface,
            "-oJ", "-"
        ]
        logger.info(f"Starting masscan: {' '.join(cmd)}")
        stdout, stderr = await run_subprocess(cmd)
        if stderr:
            logger.warning(f"Masscan stderr: {stderr}")

        results = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line or not line.startswith('{'):
                continue
            try:
                data = json.loads(line)
                ip = data.get("ip")
                for port_rec in data.get("ports", []):
                    if port_rec.get("status") == "open":
                        results.append(ScanResult(
                            ip=ip,
                            port=port_rec["port"],
                            protocol=port_rec.get("proto", "tcp")
                        ))
            except json.JSONDecodeError:
                continue

        logger.info(f"Masscan discovered {len(results)} open ports")
        return results

    async def enrich_with_nmap(self, target: ScanResult) -> ScanResult:
        if not self.nmap_enabled:
            return target

        cmd = [
            "nmap", "-sV", "--version-intensity", "5",
            "-p", str(target.port), target.ip,
            "-oX", "-"   
        ]
        logger.debug(f"Enriching {target.ip}:{target.port} with nmap")
        stdout, stderr = await run_subprocess(cmd)
        if stderr:
            logger.warning(f"Nmap stderr: {stderr}")

        service_match = re.search(r'service name="([^"]+)"', stdout)
        product_match = re.search(r'product="([^"]+)"', stdout)
        version_match = re.search(r'version="([^"]+)"', stdout)

        if service_match:
            target.service_name = service_match.group(1)

        banner_parts = []
        if product_match:
            banner_parts.append(product_match.group(1))
        if version_match:
            banner_parts.append(version_match.group(1))
        if banner_parts:
            target.banner = " ".join(banner_parts)

        return target