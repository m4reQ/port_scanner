import socket
import struct

from port_scanner.scanners.scanner import PortStatus, ScanResult, Scanner, ScannerConfig

_IP_HEADER = struct.Struct("!BBHHHBBH4s4s")
_UDP_HEADER = struct.Struct("!HHHH")
_ICMP_HEADER = struct.Struct("!BBHI")
_DNS_QUERY = (
    b"\x12\x34"              # Transaction ID
    b"\x01\x00"              # Standard query, recursion desired
    b"\x00\x01"              # Questions
    b"\x00\x00"              # Answer RRs
    b"\x00\x00"              # Authority RRs
    b"\x00\x00"              # Additional RRs
    b"\x03www"
    b"\x07example"
    b"\x03com"
    b"\x00"
    b"\x00\x01"              # Type A
    b"\x00\x01")              # Class IN
_NTP_REQUEST = (
    b"\x23"                  # LI=0 VN=4 Mode=3 (client)
    + b"\x00" * 47)
_SNMP_GET = bytes.fromhex("302902010004067075626c6963a01c02046a5b5c7d020100020100300e300c06082b060102010101000500")
_SSDP_MSEARCH = (
    b"M-SEARCH * HTTP/1.1\r\n"
    b"HOST:239.255.255.250:1900\r\n"
    b"MAN:\"ssdp:discover\"\r\n"
    b"MX:1\r\n"
    b"ST:ssdp:all\r\n"
    b"\r\n")
_MEMCACHED_VERSION = b"version\r\n"
_QOTD = b""
_CHARGEN = b""
_ECHO = b"Hello"
_TIME = b""
_DAYTIME = b""
_NBNS_QUERY = bytes.fromhex(
    "123401100001000000000000"
    "20434b414141414141414141414141414141414141414141414141414141414100"
    "00210001")

_COMMON_PAYLOADS = {
    53: _DNS_QUERY,
    123: _NTP_REQUEST,
    161: _SNMP_GET,
    1900: _SSDP_MSEARCH,
    11211: _MEMCACHED_VERSION,
    7: _ECHO,
    13: _DAYTIME,
    17: _QOTD,
    19: _CHARGEN,
    37: _TIME,
    137: _NBNS_QUERY}

class UDPScanner(Scanner):
    def __init__(self, config: ScannerConfig) -> None:
        self._config = config
        
        self._udp_socket = socket.socket(
            socket.AF_INET,
            socket.SOCK_DGRAM)
        self._udp_socket.bind(('0.0.0.0', 0))
        self._udp_socket.settimeout(config.connection_timeout)
        
        self._scr_port = self._udp_socket.getsockname()[1]
        
        self._icmp_socket = socket.socket(
            socket.AF_INET,
            socket.SOCK_RAW,
            socket.IPPROTO_ICMP)
        self._icmp_socket.settimeout(0.1)
        
    def run(self) -> ScanResult:
        while True:
            self._expire_timeouts()
    
    def _expire_timeouts(self) -> None:
        pass
    
    def _send_probe(self, target: tuple[str, int]) -> None:
        self._udp_socket.sendto(
            _COMMON_PAYLOADS.get(
                target[1],
                b"l33t"),
            target)
        
def _parse_icmp(packet: bytes) -> tuple[str, int, PortStatus] | None:
    icmp_offset = (packet[0] & 0x0F) * 4
    icmp_type, icmp_code, _, _ = _ICMP_HEADER.unpack_from(
        packet,
        icmp_offset)
    version_ihl = packet[icmp_offset + 8]
    embedded_ihl = (version_ihl & 0x0F) * 4
    src_port, dst_port, _, _ = _UDP_HEADER.unpack_from(
        packet,
        icmp_offset + 8 + embedded_ihl,)
    
    _, _, _, _, _, _, _, _, _, dst = _IP_HEADER.unpack_from(
        packet,
        icmp_offset + 8)
    
    address = socket.inet_ntoa(dst)

    if icmp_type == 3 and icmp_code == 3:
        status = PortStatus.CLOSED
    elif icmp_type == 3 and icmp_code in (1, 2, 9, 10, 13):
        status = PortStatus.FILTERED
    
    return (
        address,
        dst_port,
        status)