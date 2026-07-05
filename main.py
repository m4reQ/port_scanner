from PyQt6.QtWidgets import QApplication
from PyQt6.QtGui import QSurfaceFormat
import sys

from port_scanner.main_window import MainWindow
from port_scanner import logging

if __name__ == '__main__':
    logging.setup()
    
    surface_format = QSurfaceFormat()
    surface_format.setVersion(4, 6)
    surface_format.setProfile(QSurfaceFormat.OpenGLContextProfile.CoreProfile)
    surface_format.setSamples(4)
    surface_format.setSwapInterval(1)
    QSurfaceFormat.setDefaultFormat(surface_format)

    app = QApplication(sys.argv)

    main_window = MainWindow()
    main_window.showMaximized()
    
    app.exec()