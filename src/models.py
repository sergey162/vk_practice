from dataclasses import dataclass
from datetime import datetime
from typing import Optional

@dataclass
class ScanResult:
    ip: str
    port: int
    protocol: str = "tcp"
    service_name: str = "unknown"
    banner: str = ""
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    def __hash__(self):
        return hash((self.ip, self.port, self.protocol))
    
    def __eq__(self, other):
        if not isinstance(other, ScanResult):
            return False
        return (self.ip, self.port, self.protocol) == (other.ip, other.port, other.protocol)