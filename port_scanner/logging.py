import logging
import sys
from PyQt6.QtWidgets import QTextEdit

_LOG_FORMAT = '[{levelname:>8s}][{asctime}.{msecs:.0f}][{thread}][{name}] {message}'
_TIME_FORMAT = '%d.%m.%Y %H:%M:%S'

class _ColorHtmlFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        font_color, bg_color = self._font_colors_from_loglevel(record.levelno)
        return f'<span style="color: {font_color}; background-color: {bg_color}; whitespace: pre-wrap">{super().format(record)}</span><br>'
    
    def _font_colors_from_loglevel(self, log_level: int) -> tuple[str, str]:
        match log_level:
            case logging.DEBUG:
                return ("gray", "transparent")
            case logging.INFO:
                return ("white", "transparent")
            case logging.WARNING:
                return ("yellow", "transparent")
            case logging.ERROR:
                return ("red", "transparent")
            case logging.FATAL:
                return ("white", "red")
        
        return ("white", "transparent")

class _QTextEditHandler(logging.Handler):
    def __init__(self, level: int | str = 0) -> None:
        super().__init__(level)
        self.set_name(self.__class__.__name__)
        self.createLock()

        self._widget: QTextEdit | None = None
        self._msg_backlog = list[str]()

    def emit(self, record: logging.LogRecord) -> None:
        message = self.format(record)

        if self._widget is None:
            self._msg_backlog.append(message)
        else:
            self._append_message(message)

    def set_widget(self, widget: QTextEdit) -> None:
        assert self.lock is not None
        
        self._widget = widget

        with self.lock:
            self._empty_backlog()

    def _empty_backlog(self) -> None:
        for message in self._msg_backlog:
            self._append_message(message)
        
        self._msg_backlog.clear()

    def _append_message(self, message: str) -> None:
        assert self._widget is not None
        assert self.lock is not None
        
        with self.lock:
            self._widget.insertHtml(message)
            self._widget.ensureCursorVisible()

def set_output_widget(widget: QTextEdit) -> None:
    handler = logging.getHandlerByName(_QTextEditHandler.__name__)
    if isinstance(handler, _QTextEditHandler):
        handler.set_widget(widget)

def setup() -> None:
    file_handler = logging.FileHandler('./port_scanner.log', 'w+')
    
    stdout_handler = logging.StreamHandler(sys.stdout)
    
    widget_handler = _QTextEditHandler()
    widget_handler.setFormatter(
        _ColorHtmlFormatter(
            _LOG_FORMAT,
            _TIME_FORMAT,
            style='{'))
    
    logging.basicConfig(
        level=logging.DEBUG,
        format=_LOG_FORMAT,
        datefmt=_TIME_FORMAT,
        style='{',
        handlers=[
            file_handler,
            stdout_handler,
            widget_handler])