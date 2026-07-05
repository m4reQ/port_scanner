import socket
import time
from threading import Lock
from concurrent import futures
from port_scanner.scanners.scanner import OnProgressFn, PortStatus, ProbeResult, ScanResult, Scanner, ScannerConfig

class TCPScanner(Scanner):
    def __init__(self,
                 config: ScannerConfig) -> None:
        self._config = config
        self._targets = config.get_scan_targets()
        self._current_progress = 0
        self._max_progress = len(self._targets)
        self._progress_lock = Lock()
        
    def run(self, on_progress: OnProgressFn) -> ScanResult:
        start = time.perf_counter()
        
        results = list[ProbeResult]()
        with futures.ThreadPoolExecutor(self._config.threads_count) as executor:
            for result in executor.map(self._probe_port, self._targets):
                results.append(result)
                
                self._current_progress += 1
                on_progress(self._current_progress, self._max_progress)
            
        return ScanResult(
            results,
            time.perf_counter() - start)
        
    def _probe_port(self, target: tuple[str, int]) -> ProbeResult:
        status = PortStatus.OPEN
        
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(self._config.connection_timeout)
            
            try:
                if s.connect_ex(target) != 0:
                    status = PortStatus.CLOSED
            except socket.timeout:
                status = PortStatus.FILTERED
            except Exception:
                status = PortStatus.ERROR
        
        return ProbeResult(
            target[0],
            target[1],
            status)
        
        