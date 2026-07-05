import time
import socket
import enum
import random
import logging
import struct
from PyQt6.QtCore import QObject, QRunnable, pyqtSignal, pyqtBoundSignal
from dataclasses import dataclass
from threading import Lock
from port_scanner.scanners.scanner import Scanner

_IP_VERSION_IHL = (4 << 4) + 5
_IP_TOS = 0
_IP_TOTAL_LENGTH = 40
_IP_FRAGMENT_OFFSET = 0
_IP_TTL = 64

_TCP_ACK_SEQ = 0
_TCP_OFFSET_RES_FLAGS = (1 << 5) | (1 << 1) # data offset + SYN bit
_TCP_WINDOW = 65535

_ICMP_TYPE_DST_UNREACHABLE = 3
_ICMP_CODE_PORT_UNREACHABLE = 3

_IP_HEADER_STRUCT = struct.Struct('!BBHHHBBH4s4s')
_UDP_HEADER_STRUCT = struct.Struct('!HHHH')
_ICMP_HEADER_STRUCT = struct.Struct('!BBHI')
_TCP_HEADER_STRUCT = struct.Struct('!HHLLHHHH')
_TCP_PSEUDO_HEADER_STRUCT = struct.Struct('!4s4sBBH')

class _ScanningJobSignals(QObject):
    finished = pyqtSignal(object)
    failed = pyqtSignal(object)
    progress = pyqtSignal(int, int)

class PortStatus(enum.Enum):
    OPEN = enum.auto()
    CLOSED = enum.auto()
    FILTERED = enum.auto()
    ERROR = enum.auto()
    NO_RESPONSE = enum.auto()

@dataclass(slots=True)
class ScanningJobProgress:
    ports_scanned: int
    ports_total: int
    current_address: str
    current_port: int
    current_status: PortStatus
    
@dataclass(slots=True)
class PortScanResult:
    address: str
    port: int
    status: PortStatus
    
    @property
    def is_open(self) -> bool:
        return self.status == PortStatus.OPEN
    
    @property
    def is_closed(self) -> bool:
        return self.status == PortStatus.CLOSED
    
    @property
    def is_filtered(self) -> bool:
        return self.status == PortStatus.FILTERED

@dataclass(slots=True)
class ScanningJobConfig:
    address_list: list[str]
    port_range: range
    threads_count: int
    connection_timeout: float
    randomize_search_order: bool
    stop_on_error: bool

class ScanningJob(QRunnable):
    def __init__(self, scanner: Scanner) -> None:
        super().__init__()
    
        self._scanner = scanner
        self._should_run = True
        self._current_progress = 0
        self._progress_lock = Lock()
        self._signals = _ScanningJobSignals()
    
    @property
    def finished(self) -> pyqtBoundSignal:
        return self._signals.finished
    
    @property
    def failed(self) -> pyqtBoundSignal:
        return self._signals.failed
    
    @property
    def progress(self) -> pyqtBoundSignal:
        return self._signals.progress

    def stop(self) -> None:
        self._should_run = False
    
    def run(self) -> None:
        self._signals.finished.emit(self._scanner.run(self._emit_progress))
        
    def _emit_progress(self, current: int, maximum: int) -> None:
        self._signals.progress.emit(current, maximum)

def _scan_port_udp(address: str, port: int, timeout: float) -> PortStatus:
    _logger.debug('Starting UDP scan on %s:%d...', address, port)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s_send, socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as s_recv:
        s_recv.settimeout(timeout)
        
        s_send.sendto(b'twoj_stary', (address, port))

        start = time.perf_counter()
        while time.perf_counter() - start < timeout:
            try:
                response = s_recv.recvfrom(65535)
                icmp_type, icmp_code, dst_port = _parse_icmp_packet(response[0])
                _logger.debug('Got UDP response from %s. type: %d, code: %d, port: %d', address, icmp_type, icmp_code, dst_port)

                if dst_port != port:
                    _logger.debug('UDP response port mismatch %s:%d (expected: %d). Skipping...', address, port, dst_port)
                    continue
                
                if icmp_type == _ICMP_TYPE_DST_UNREACHABLE:
                    if icmp_code == _ICMP_CODE_PORT_UNREACHABLE:
                        return PortStatus.CLOSED
                    else:
                        return PortStatus.FILTERED
            except socket.timeout:
                _logger.debug('UDP response from %s:%d timed out', address, port)
                return PortStatus.NO_RESPONSE
            except Exception:
                _logger.exception('An error encountered while performing UDP scan on %s:%d.', address, port)
                return PortStatus.ERROR
    
    _logger.debug('UDP scan found open port at %s:%d.', address, port)            
    return PortStatus.OPEN

def _parse_icmp_packet(packet: bytes) -> tuple[int, int, int]:
    ip_header = _IP_HEADER_STRUCT.unpack_from(packet)

    icmp_offset = (ip_header[0] & 0x0F) * 4
    icmp_header = _ICMP_HEADER_STRUCT.unpack_from(
        packet,
        icmp_offset)
    
    orig_ip_offset = icmp_offset + _ICMP_HEADER_STRUCT.size
    orig_ip_header = _IP_HEADER_STRUCT.unpack_from(packet, orig_ip_offset)

    udp_offset = orig_ip_offset + (orig_ip_header[0] & 0x0F) * 4
    udp_header = _UDP_HEADER_STRUCT.unpack_from(packet, udp_offset)
    
    return (
        icmp_header[0], # ICMP type
        icmp_header[1], # ICMP code
        udp_header[1]) # destination port

def _build_syn_packet(src_address: bytes,
                      dst_address: bytes,
                      src_port: int,
                      dst_port: int):
    ip_header = _build_ip_header(src_address, dst_address)
    tcp_header = _build_tcp_header(src_port, dst_port)
    pseudo_header = _build_tcp_pseudo_header(src_address, dst_address)
    tcp_header = _build_tcp_header(
        src_port,
        dst_port,
        _calculate_tcp_header_checksum(tcp_header, pseudo_header))
    
    return ip_header + tcp_header

def _build_tcp_pseudo_header(source_ip: bytes, target_ip: bytes) -> bytes:
    return _TCP_PSEUDO_HEADER_STRUCT.pack(
        source_ip,
        target_ip,
        0,
        socket.IPPROTO_TCP,
        _TCP_HEADER_STRUCT.size)

def _build_tcp_header(source_port: int, target_port: int, checksum: int = 0) -> bytes:
    return _TCP_HEADER_STRUCT.pack(
        source_port,
        target_port,
        random.randint(0, 0xffffffff), # sequence
        _TCP_ACK_SEQ,
        _TCP_OFFSET_RES_FLAGS,
        _TCP_WINDOW,
        checksum, # header checksum
        0) # urgent ptr

def _build_ip_header(source_ip: bytes, target_ip: bytes) -> bytes:
    return _IP_HEADER_STRUCT.pack(
        _IP_VERSION_IHL,
        _IP_TOS,
        _IP_TOTAL_LENGTH,
        random.randint(0, 65535), # packet ID
        _IP_FRAGMENT_OFFSET,
        _IP_TTL,
        socket.IPPROTO_TCP, # protocol
        0, # header checksum
        source_ip,
        target_ip)

def _calculate_tcp_header_checksum(header: bytes, pseudo_header: bytes) -> int:
    return _calculate_checksum(pseudo_header + header)

def _calculate_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b'\x00'

    s = 0

    for i in range(0, len(data), 2):
        w = data[i] << 8 | data[i + 1]
        s += w

    s = (s >> 16) + (s & 0xffff)
    s += s >> 16

    return ~s & 0xffff

_logger = logging.getLogger(__name__)