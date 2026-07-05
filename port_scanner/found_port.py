from PyQt6 import uic
from PyQt6.QtWidgets import QLabel
from port_scanner.scanners.scanner import PortStatus

_KNOWN_PORTS = {
    20: ("FTP-DATA", "#1565C0"),
    21: ("FTP", "#1976D2"),
    22: ("SSH", "#2E7D32"),
    23: ("TELNET", "#C62828"),
    25: ("SMTP", "#6A1B9A"),
    53: ("DNS", "#00897B"),
    67: ("DHCP", "#EF6C00"),
    68: ("DHCP", "#FB8C00"),
    69: ("TFTP", "#8E24AA"),
    80: ("HTTP", "#0277BD"),
    110: ("POP3", "#5D4037"),
    111: ("RPCBIND", "#455A64"),
    123: ("NTP", "#3949AB"),
    135: ("MS RPC", "#6D4C41"),
    137: ("NETBIOS-NS", "#7B1FA2"),
    138: ("NETBIOS-DGM", "#8E24AA"),
    139: ("NETBIOS-SSN", "#5E35B1"),
    143: ("IMAP", "#00838F"),
    161: ("SNMP", "#558B2F"),
    162: ("SNMPTRAP", "#689F38"),
    179: ("BGP", "#AD1457"),
    389: ("LDAP", "#00897B"),
    443: ("HTTPS", "#1B5E20"),
    445: ("SMB", "#4E342E"),
    465: ("SMTPS", "#512DA8"),
    514: ("SYSLOG", "#37474F"),
    515: ("LPD", "#6D4C41"),
    587: ("SMTP SUBMISSION", "#7B1FA2"),
    631: ("IPP", "#00838F"),
    636: ("LDAPS", "#00695C"),
    873: ("RSYNC", "#283593"),
    989: ("FTPS-DATA", "#1565C0"),
    990: ("FTPS", "#1976D2"),
    993: ("IMAPS", "#00695C"),
    995: ("POP3S", "#5D4037"),
    1194: ("OPENVPN", "#2E7D32"),
    1433: ("MSSQL", "#0D47A1"),
    1521: ("ORACLE", "#B71C1C"),
    1701: ("L2TP", "#6A1B9A"),
    1723: ("PPTP", "#8E24AA"),
    1883: ("MQTT", "#EF6C00"),
    2049: ("NFS", "#455A64"),
    2375: ("DOCKER", "#0277BD"),
    2376: ("DOCKER TLS", "#01579B"),
    3306: ("MYSQL", "#1565C0"),
    3389: ("RDP", "#C62828"),
    3690: ("SVN", "#00897B"),
    4369: ("EPMD", "#6D4C41"),
    5000: ("UPNP", "#AD1457"),
    5432: ("POSTGRESQL", "#33691E"),
    5672: ("AMQP", "#EF6C00"),
    5900: ("VNC", "#C62828"),
    5985: ("WINRM", "#5E35B1"),
    5986: ("WINRM HTTPS", "#4527A0"),
    6379: ("REDIS", "#B71C1C"),
    6443: ("K8S API", "#0277BD"),
    6667: ("IRC", "#7B1FA2"),
    8080: ("HTTP ALT", "#0277BD"),
    8443: ("HTTPS ALT", "#1B5E20"),
    9000: ("SONARQUBE", "#00695C"),
    9092: ("KAFKA", "#DD21D0"),
    9200: ("ELASTICSEARCH", "#00838F"),
    9418: ("GIT", "#E65100"),
    11211: ("MEMCACHED", "#57CAFF"),
    27017: ("MONGODB", "#2E7D32"),
}

_FoundPortWidgetUI, _FoundPortWidgetBase = uic.load_ui.loadUiType('./ui/found_port_widget.ui')

class FoundPortWidget(_FoundPortWidgetUI, _FoundPortWidgetBase):
    def __init__(self, address: str, port: int, status: PortStatus) -> None:
        super().__init__()
        self.setupUi(self)
        
        self.port_icon: QLabel
        icon = _get_port_icon(port, status != PortStatus.OPEN)
        if icon is not None:
            self.port_icon.setText(icon[0])
            self.port_icon.setStyleSheet(icon[1])
        
        self.port_number: QLabel
        self.port_number.setText(f'{address}:{port}')
        
        self.port_status: QLabel
        self.port_status.setText(status.name)
        self.port_status.setStyleSheet(_get_status_stylesheet(status))

def _get_status_font_style(status: PortStatus) -> str:
    if status == PortStatus.OPEN:
        return 'bold'
    
    return 'normal'

def _get_status_label_color(status: PortStatus) -> str:
    match status:
        case PortStatus.OPEN:
            return "green"
        case PortStatus.CLOSED:
            return "red"
        case PortStatus.FILTERED:
            return "lightgray"
        case _:
            return "transparent"

def _get_status_stylesheet(status: PortStatus) -> str:
    return f'color: {_get_status_label_color(status)}; font-style: {_get_status_font_style(status)}'

def _get_port_text(port: int) -> str | None:
    result = _KNOWN_PORTS.get(port)
    if result is not None:
        return result[0]
    
    return None

def _get_port_color(port: int, is_closed: bool) -> str:
    if is_closed:
        return "#818181"
    
    result = _KNOWN_PORTS.get(port)
    if result is not None:
        return result[1]
    
    return ''

def _get_port_icon(port: int, is_closed: bool) -> tuple[str, str] | None:
    port_text = _get_port_text(port)
    if port_text is None:
        return None
    
    return (
        port_text,
        f'background-color: {_get_port_color(port, is_closed)}; color: white; border-radius: 10px; font-weight: bold')