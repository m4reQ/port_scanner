from PyQt6.QtWidgets import QWidget, QLabel, QPushButton
from PyQt6.QtCore import pyqtSlot
from PyQt6 import uic
from collections.abc import Callable
from typing import Self

# TODO Try to resolve DNS name and display it beside IP (if possible in a non-blocking way)

_SearchAddressUI, _SearchAddressBase = uic.load_ui.loadUiType('./ui/search_address_widget.ui')

class SearchAddress(_SearchAddressUI, _SearchAddressBase):
    def __init__(self, address: str, on_remove: Callable[[Self], None]) -> None:
        super().__init__()
        
        self._address = address
        self._on_remove = on_remove
        
        self.setupUi(self)

        self.address_text: QLabel
        self.address_text.setText(address)

        self.remove_button: QPushButton
        self.remove_button.clicked.connect(self._remove_button_clicked)

    @property
    def address(self) -> str:
        return self._address
    
    @pyqtSlot()
    def _remove_button_clicked(self):
        self._on_remove(self)