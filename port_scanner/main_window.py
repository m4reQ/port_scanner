import ipaddress
import os
import ctypes
from collections.abc import Iterable
from PyQt6 import uic
from PyQt6.QtWidgets import QButtonGroup, QCheckBox, QFileDialog, QLabel, QLineEdit, QMainWindow, QProgressBar, QPushButton, QRadioButton, QTextEdit, QSpinBox
from PyQt6.QtCore import QThreadPool, pyqtSlot
from port_scanner import logging
from port_scanner.found_port import FoundPortWidget
from port_scanner.scanners.scanner import ProbeResult, ScanResult, ScannerConfig
from port_scanner.scanners.syn_scanner import SYNScanner
from port_scanner.scanners.tcp_scanner import TCPScanner
from port_scanner.scanning_job import ScanningJob
from port_scanner.scroll_area import VerticalScrollArea
from port_scanner.search_address import SearchAddress

_ADDRESS_INVALID_TOOLTIP = 'Provided text is not a valid IP4 address.'
_ADDRESS_ALREADY_ADDED = 'Address already in the search list'
_NO_ADDRESSES_PROVIDED = 'No addresses provided'
_ALREADY_RUNNING = 'Port scan in progress'
_SCAN_REQUIRES_ADMIN = 'This method uses raw sockets. To enable it, run program as an administrator'
_ADDRESS_LOCALHOST = '127.0.0.1'

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        uic.load_ui.loadUi('./ui/main_window.ui', self)
        
        self.save_ports_button: QPushButton
        self.save_ports_button.clicked.connect(self._save_ports_list)
        
        self.found_ports_filter_open: QCheckBox
        self.found_ports_filter_open.clicked.connect(self._found_ports_filter_changed)
        
        self.found_ports_filter_closed: QCheckBox
        self.found_ports_filter_closed.clicked.connect(self._found_ports_filter_changed)
        
        self.found_ports_filter_filtered: QCheckBox
        self.found_ports_filter_filtered.clicked.connect(self._found_ports_filter_changed)
        
        self.found_ports: VerticalScrollArea
        
        self.addresses: VerticalScrollArea

        self.address_input: QLineEdit
        self.address_input.textChanged.connect(self._address_text_edited)
        self.address_input.returnPressed.connect(self._address_add_requested)

        self.address_add: QPushButton
        self.address_add.setEnabled(False)
        self.address_add.clicked.connect(self._address_add_requested)
        
        self.add_localhost_button: QPushButton
        self.add_localhost_button.clicked.connect(self._address_add_localhost_requested)
        
        self.address_invalid_label: QLabel

        self.port_min: QSpinBox
        self.port_min.valueChanged.connect(self._port_min_changed)

        self.port_max: QSpinBox
        self.port_max.valueChanged.connect(self._port_max_changed)

        self.port_reset: QPushButton
        self.port_reset.clicked.connect(self._port_reset_requested)

        self.randomize_search_order: QCheckBox

        self.scan_progress: QProgressBar

        self.ports_found_label: QLabel

        self.start_button: QPushButton
        self.start_button.setEnabled(False)
        self.start_button.setToolTip(_NO_ADDRESSES_PROVIDED)
        self.start_button.clicked.connect(self._start_scanning)
        
        self.radio_syn: QRadioButton
        self.radio_tcp: QRadioButton
        self.radio_udp: QRadioButton
        self.method_button_group: QButtonGroup
        self.method_button_group.setId(self.radio_tcp, 1)
        self.method_button_group.setId(self.radio_udp, 2)
        self.method_button_group.setId(self.radio_syn, 3)
        
        if not _check_admin_rights():
            self.radio_syn.setEnabled(False)
            self.radio_syn.setToolTip(_SCAN_REQUIRES_ADMIN)
            
            self.radio_udp.setEnabled(False)
            self.radio_udp.setToolTip(_SCAN_REQUIRES_ADMIN)
        
        self.checkbox_stop_on_error: QCheckBox

        self.log_display: QTextEdit
        logging.set_output_widget(self.log_display)
        
        self.connection_timeout: QSpinBox

        cpu_count = os.cpu_count()
        if cpu_count is None:
            cpu_count = 8

        self.scanning_threads: QSpinBox
        self.scanning_threads.setValue(cpu_count)

        self.thread_pool = _get_thread_pool()

        self.scanning_job: ScanningJob | None = None
        self.scanning_job_result: ScanResult | None = None
    
    def _add_port_result_widgets(self, results: Iterable[ProbeResult]) -> None:
        for result in results:
            self.found_ports.add_widget(
                FoundPortWidget(
                    result.address,
                    result.port,
                    result.status))
        
    def _update_found_ports_widget(self) -> None:
        self.found_ports.clear()
        
        if self.scanning_job_result is None:
            return
        
        if self.found_ports_filter_open.isChecked():
            self._add_port_result_widgets(self.scanning_job_result.open_ports)
            
        if self.found_ports_filter_closed.isChecked():
            self._add_port_result_widgets(self.scanning_job_result.closed_ports)
            
        if self.found_ports_filter_filtered.isChecked():
            self._add_port_result_widgets(self.scanning_job_result.filtered_ports)
    
    def _adjust_start_button(self, is_address_removed: bool = False) -> None:
        if self.scanning_job is not None:
            self.start_button.setEnabled(False)
            self.start_button.setToolTip(_ALREADY_RUNNING)
            return
        
        if len(self._get_address_list()) - (1 if is_address_removed else 0) <= 0:
            self.start_button.setEnabled(False)
            self.start_button.setToolTip(_NO_ADDRESSES_PROVIDED)
            return
        
        self.start_button.setEnabled(True)
        self.start_button.setToolTip(None)
        
    @pyqtSlot()
    def _save_ports_list(self) -> None:
        assert self.scanning_job_result is not None
        
        filename, _ = QFileDialog.getSaveFileName(
            self, 
            'Save ports list', 
            os.getcwd(),
            'CSV (*.csv);; All files(*)')
        if len(filename) == 0:
            return
        
        with open(filename, 'w+') as f:
            f.write('address,port,status\n')
            f.writelines(f'{x.address},{x.port},{x.status.name}\n' for x in self.scanning_job_result.results)
    
    @pyqtSlot(bool)    
    def _found_ports_filter_changed(self, is_checked: bool) -> None:
        self._update_found_ports_widget()
    
    @pyqtSlot(bool)
    def _checkbox_syn_clicked(self, _: bool) -> None:
        self._adjust_start_button()
    
    @pyqtSlot(bool)
    def _checkbox_tcp_clicked(self, _: bool) -> None:
        self._adjust_start_button()
    
    @pyqtSlot(bool)
    def _checkbox_udp_clicked(self, _: bool) -> None:
        self._adjust_start_button()
        
    def _get_address_list(self) -> list[str]:
        return [x.address for x in self.addresses.get_children() if isinstance(x, SearchAddress)]
    
    def _add_address(self, address: str) -> None:
        self.addresses.add_widget(SearchAddress(address, self._remove_address))
        self._adjust_buttons_state()
        self._adjust_start_button()
        
    def _remove_address(self, widget: SearchAddress) -> None:
        address = widget.address
        
        self.addresses.remove_widget(widget)
        self._adjust_buttons_state(address)
        self._adjust_start_button(True)
        
    def _adjust_buttons_state(self, removed_address: str | None = None) -> None:
        addresses_list = self._get_address_list()
        if removed_address is not None:
            try:
                addresses_list.remove(removed_address)
            except ValueError:
                pass
            
        localhost_added = _ADDRESS_LOCALHOST in addresses_list
        self.add_localhost_button.setEnabled(not localhost_added)
        self.add_localhost_button.setToolTip(_ADDRESS_ALREADY_ADDED if localhost_added else None)
        
    def _set_address_error(self, error: str) -> None:
        self.address_invalid_label.setText(error)
        self.address_invalid_label.setStyleSheet('color: red')
        
    def _clear_address_error(self) -> None:
        self.address_invalid_label.setText(None)
            
    @pyqtSlot()
    def _port_reset_requested(self) -> None:
        self.port_max.setMaximum(65535)
        self.port_max.setValue(65535)

        self.port_min.setMinimum(0)
        self.port_min.setValue(0)
    
    @pyqtSlot(int)
    def _port_min_changed(self, value: int) -> None:
        self.port_max.setMinimum(value)

    @pyqtSlot(int)
    def _port_max_changed(self, value: int) -> None:
        self.port_min.setMaximum(value)

    @pyqtSlot()
    def _address_add_localhost_requested(self) -> None:
        self._add_address(_ADDRESS_LOCALHOST)
        
        if self.address_input.text() == _ADDRESS_LOCALHOST:
            self.address_add.setEnabled(False)
            self.address_add.setToolTip(_ADDRESS_ALREADY_ADDED)
            self._set_address_error(_ADDRESS_ALREADY_ADDED)

    @pyqtSlot()
    def _address_add_requested(self) -> None:
        self._add_address(self.address_input.text())
        self.address_input.clear()

    @pyqtSlot(str)
    def _address_text_edited(self, new_address: str) -> None:
        if len(new_address) == 0:
            self.address_add.setEnabled(False)
            self.address_add.setToolTip(None)
            self._clear_address_error()
            return
        
        try:
            ipaddress.ip_address(new_address)
        except ValueError:
            self.address_add.setEnabled(False)
            self.address_add.setToolTip(_ADDRESS_INVALID_TOOLTIP)
            self._set_address_error(_ADDRESS_INVALID_TOOLTIP)
            return
        
        if new_address in self._get_address_list():
            self.address_add.setEnabled(False)
            self.address_add.setToolTip(_ADDRESS_ALREADY_ADDED)
            self._set_address_error(_ADDRESS_ALREADY_ADDED)
            return
        
        self.address_add.setEnabled(True)
        self.address_add.setToolTip(None)
        self._clear_address_error()

    @pyqtSlot()
    def _start_scanning(self) -> None:
        assert self.scanning_job is None
        
        self.scanning_job_result = None
        self._update_found_ports_widget()
        
        self.save_ports_button.setEnabled(False)

        config = ScannerConfig(
            self._get_address_list(),
            range(self.port_min.value(), self.port_max.value()),
            self.scanning_threads.value(),
            self.connection_timeout.value() / 1000.0,
            self.randomize_search_order.isChecked(),
            self.checkbox_stop_on_error.isChecked())
        
        if self.method_button_group.checkedId() == 1:
            scanner = TCPScanner(config)
        elif self.method_button_group.checkedId() == 2:
            pass
        else:
            scanner = SYNScanner(config)
        
        self.scan_progress.setValue(0)

        self.start_button.setEnabled(False)
        self.start_button.setToolTip(_ALREADY_RUNNING)

        self.address_input.setEnabled(False)

        self.address_add.setEnabled(False)
        self.address_add.setToolTip(_ALREADY_RUNNING)
            
        self.scanning_job = ScanningJob(scanner)
        self.scanning_job.finished.connect(self._scanning_finished)
        self.scanning_job.progress.connect(self._scanning_progress)

        self.thread_pool.start(self.scanning_job)

    @pyqtSlot(object)
    def _scanning_finished(self, result: ScanResult) -> None:
        self.scanning_job = None
        self.scanning_job_result = result
        
        self.scan_progress.setValue(self.scan_progress.maximum())

        self.start_button.setEnabled(True)
        self.start_button.setToolTip(None)

        self.address_input.setEnabled(True)
        
        self.ports_found_label.setText(_get_ports_found_text(result.open_ports_count))
        
        self.save_ports_button.setEnabled(True)
        
        self._update_found_ports_widget()

    @pyqtSlot(int, int)
    def _scanning_progress(self, current: int, maximum: int) -> None:
        self.scan_progress.setValue(current)
        self.scan_progress.setMaximum(maximum)

def _get_thread_pool() -> QThreadPool:
    tp = QThreadPool.globalInstance()
    if tp is None:
        tp = QThreadPool()

    return tp

def _get_ports_found_text(ports_found: int) -> str:
    if ports_found > 0:
        suffix = 's' if ports_found > 1 else ''
        return f'Found {ports_found} open port{suffix}'
    
    return 'No open ports found'

def _check_admin_rights() -> bool:
    try:
        return os.getuid() == 0 # type: ignore[reportAttributeAccessIssue]
    except AttributeError:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0