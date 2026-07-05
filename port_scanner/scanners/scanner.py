import enum
import dataclasses
import abc
import random
from collections.abc import Callable
from typing import Any

OnProgressFn = Callable[[int, int], Any]

class PortStatus(enum.Enum):
    OPEN = enum.auto()
    CLOSED = enum.auto()
    FILTERED = enum.auto()
    OPEN_FILTERED = enum.auto()
    ERROR = enum.auto()
    NO_RESPONSE = enum.auto()

@dataclasses.dataclass(slots=True)
class ProbeResult:
    address: str
    port: int
    status: PortStatus
    
    @property
    def is_open(self) -> bool:
        return self.status == PortStatus.OPEN or self.status == PortStatus.OPEN_FILTERED
    
    @property
    def is_closed(self) -> bool:
        return self.status == PortStatus.CLOSED
    
    @property
    def is_filtered(self) -> bool:
        return self.status == PortStatus.FILTERED or self.status == PortStatus.OPEN_FILTERED

@dataclasses.dataclass(slots=True)
class ScanResult:
    results: list[ProbeResult]
    elapsed_seconds: float
    
    @property
    def open_ports_count(self) -> int:
        return sum(1 for x in self.results if x.is_open)
    
    @property
    def open_ports(self) -> list[ProbeResult]:
        return [x for x in self.results if x.is_open]
    
    @property
    def filtered_ports(self) -> list[ProbeResult]:
        return [x for x in self.results if x.is_filtered]
    
    @property
    def closed_ports(self) -> list[ProbeResult]:
        return [x for x in self.results if x.is_closed]

@dataclasses.dataclass(slots=True)
class ScannerConfig:
    address_list: list[str]
    port_range: range
    threads_count: int
    connection_timeout: float
    randomize_search_order: bool
    stop_on_error: bool
    
    def get_scan_targets(self) -> list[tuple[str, int]]:
        targets = [
            (addr, port)
            for addr in self.address_list
            for port in self.port_range]
        if self.randomize_search_order:
            random.shuffle(targets)
            
        return targets
        
class Scanner(abc.ABC):
    @abc.abstractmethod
    def run(self, on_progress: OnProgressFn) -> ScanResult:
        pass