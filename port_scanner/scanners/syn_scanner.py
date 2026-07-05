import random
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Event, Lock, Thread
from dataclasses import dataclass

from port_scanner.scanners.scanner import PortStatus, ProbeResult, ScanResult, Scanner, ScannerConfig

_IP_HEADER = struct.Struct("!BBHHHBBH4s4s")
_TCP_HEADER = struct.Struct("!HHLLBBHHH")
_PSEUDO_HEADER = struct.Struct("!4s4sBBH")

@dataclass(slots=True)
class PortProbe:
    address: str
    port: int
    sent_at: float

class SYNScanner(Scanner):
    def __init__(self, config: ScannerConfig) -> None:
        self._config = config
        self._tasks = config.get_scan_targets()
        self._total_tasks = len(self._tasks)
        self._completed_tasks = 0
        self._ip_id = 0
        self._ip_id_lock = Lock()
        self._lock = Lock()
        self._pending = dict[tuple[str, int], PortProbe]()
        self._results = dict[tuple[str, int], PortStatus]()
        self._sending_finished = Event()
        self._receiver_stop = Event()
        self._src_port = _choose_random_port()
        self._send_socket = socket.socket(
            socket.AF_INET,
            socket.SOCK_RAW,
            socket.IPPROTO_RAW)
        self._recv_socket = socket.socket(
            socket.AF_INET,
            socket.SOCK_RAW,
            socket.IPPROTO_TCP)
        self._recv_socket.settimeout(0.05)
        
    def run(self) -> ScanResult:
        start = time.perf_counter()
        
        receiver = Thread(target=self._receiver)
        receiver.start()
        
        with ThreadPoolExecutor(self._config.threads_count) as executor:
            executor.map(
                self._probe_port,
                self._config.get_scan_targets())
            
        self._sending_finished.set()
        
        receiver.join()
        
        return ScanResult(
            [ProbeResult(addr, port, status) for (addr, port), status in self._results.items()],
            time.perf_counter() - start)
            
    def _probe_port(self, target: tuple[str, int]) -> None:
        address, port = target
        
        probe = PortProbe(address, port, time.monotonic())
        with self._lock:
            self._pending[target] = probe
            
        self._send_socket.sendto(
            _build_syn_packet(
                address,
                port,
                self._src_port,
                self._next_ip_id()),
            (address, 0))
        
    def _next_ip_id(self) -> int:
        with self._ip_id_lock:
            value = self._ip_id
            self._ip_id = (value + 1) & 0xFFFF
            
            return value
    
    def _expire_timeouts(self) -> None:
        now = time.monotonic()
        expired = [
            key
            for key, probe
            in self._pending.items()
            if now - probe.sent_at > self._config.connection_timeout]
        for key in expired:
            self._pending.pop(key)
            self._results[key] = PortStatus.FILTERED
            self._completed_tasks += 1
            
    def _receiver(self) -> None:
        while True:
            with self._lock:
                self._expire_timeouts()
                    
                if self._sending_finished.is_set() and not self._pending:
                    return

            try:
                packet = self._recv_socket.recv(65535)
            except socket.timeout:
                continue
            
            reply = _parse_reply(packet)
            if reply is None:
                continue
            
            src_ip, remote_port, local_port, flags = reply
            if local_port != self._src_port:
                continue
            
            key = (src_ip, remote_port)
            
            with self._lock:
                if key not in self._pending:
                    continue
                
                del self._pending[key]
                
                if flags & 0x12 == 0x12: # SYN | ACK
                    self._results[key] = PortStatus.OPEN
                elif flags & 0x04: # RST
                    self._results[key] = PortStatus.CLOSED
                else:
                    self._results[key] = PortStatus.FILTERED
                    
                self._completed_tasks += 1
            
def _build_syn_packet(dst_address: str, dst_port: int, src_port: int, ident: int) -> bytes:
    src_ip = _get_local_ip_for(dst_address)
    src_ip_bytes = socket.inet_aton(src_ip)
    
    dst_ip_bytes = socket.inet_aton(dst_address)
    
    packet = bytearray(40)
    
    _IP_HEADER.pack_into(
        packet,
        0,
        0x45,
        0,
        40,
        ident,
        0,
        64,
        socket.IPPROTO_TCP,
        0,
        src_ip_bytes,
        dst_ip_bytes)
    
    struct.pack_into('!H', packet, 10, _compute_checksum(packet[:20])) # type: ignore[reportArgumentType]
    
    _TCP_HEADER.pack_into(
        packet,
        20,
        src_port,
        dst_port,
        random.randbytes(4),
        0,
        5 << 4,
        0x02,
        65535,
        0,
        0)
    
    pseudo_header = _PSEUDO_HEADER.pack(
        src_ip_bytes,
        dst_ip_bytes,
        0,
        socket.IPPROTO_TCP,
        20)
    checksum = _compute_checksum(pseudo_header + packet[20:])
    struct.pack_into('!H', packet, 36, checksum)
    
    return bytes(packet)

def _get_local_ip_for(dst: str) -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((dst, 1))
        return s.getsockname()[0]

def _compute_checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b'\0'

    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    
    return (~total) & 0xFFFF

def _parse_reply(packet: bytes) -> tuple[str, int, int, int] | None:
    if len(packet) < 20:
        return None
    
    ip_header = _IP_HEADER.unpack_from(packet)
    if ip_header[6] != socket.IPPROTO_TCP:
        return None
    
    ihl = (ip_header[0] & 0x0F) * 4
    if len(packet) < ihl + 20:
        return None
    
    tcp_header = _TCP_HEADER.unpack_from(packet, ihl)
    return (
        socket.inet_ntoa(ip_header[8]),
        tcp_header[0],
        tcp_header[1],
        tcp_header[5])        
            
def _choose_random_port() -> int:
    return random.randint(49152, 65536)