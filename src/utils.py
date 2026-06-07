import asyncio
import logging
import shutil

from typing import List

logger = logging.getLogger(__name__)

async def run_subprocess(cmd: List[str]) -> tuple[str, str]:
    logger.debug(f'Running command: {" ".join(cmd)}')
    process = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE
    )
    stdout, stderr = await process.communicate()
    if process.returncode != 0:
        logger.error(f'Command failed with code "{process.returncode}"')
    return stdout.decode(), stderr.decode()

def check_executable(name: str) -> bool:
    return shutil.which(name) is not None