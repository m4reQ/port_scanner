from PyQt6.QtWidgets import QScrollArea, QVBoxLayout, QWidget

class VerticalScrollArea(QScrollArea):
    def layout(self) -> QVBoxLayout:
        container = self.widget()
        if container is None:
            container = QWidget()
            self.setWidget(container)
            self.setWidgetResizable(True)
        
        layout = container.layout()
        if not isinstance(layout, QVBoxLayout):
            layout = QVBoxLayout()
            layout.addStretch()
            container.setLayout(layout)
        
        return layout
        
    def add_widget(self, widget: QWidget) -> None:
        self.layout().insertWidget(self.layout().count() - 1, widget)

    def remove_widget(self, widget: QWidget) -> None:
        self.layout().removeWidget(widget)
        widget.deleteLater()

    def clear(self) -> None:
        while self.layout().count() > 1:
            item = self.layout().takeAt(0)
            if item.widget(): # type: ignore[reportOptionalMemberAccess]
                item.widget().deleteLater() # type: ignore[reportOptionalMemberAccess]
                
    def get_children(self):
        children = []
        for i in range(self.layout().count() - 1):  # Ignore the stretch
            item = self.layout().itemAt(i)
            widget = item.widget()  # type: ignore[reportOptionalMemberAccess]
            if widget is not None:
                children.append(widget)
                
        return children