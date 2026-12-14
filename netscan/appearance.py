"""Shared desktop theme and Fluent controls."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QLabel, QVBoxLayout
from PySide6.QtGui import QColor, QFont, QPalette
from qfluentwidgets import ComboBox, Theme, setFontFamilies, setTheme, setThemeColor


class ChoiceBox(ComboBox):
    """Text and application data use the same argument order as QComboBox."""
    def addItem(self, text, userData=None):
        super().addItem(text, userData=userData)


def section(title):
    frame = QFrame()
    frame.setObjectName('connectionStep')
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(18, 14, 18, 14)
    layout.setSpacing(10)
    heading = QLabel(title)
    heading.setObjectName('stepHeading')
    layout.addWidget(heading)
    return frame, layout


def table_message(table, text):
    viewport = table.viewport()
    layout = QVBoxLayout(viewport)
    label = QLabel(text)
    label.setObjectName('muted')
    label.setWordWrap(True)
    label.setAlignment(Qt.AlignmentFlag.AlignCenter)
    label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
    layout.addWidget(label)
    return label


def apply_theme(app):
    app.setStyle('Fusion')
    app.setFont(QFont('Noto Sans', 10))
    setFontFamilies(['Noto Sans', 'Segoe UI', 'sans-serif'])
    setTheme(Theme.DARK)
    setThemeColor('#60aaff')
    palette = app.palette()
    colors = {
        'Window': '#111620', 'WindowText': '#ececf0', 'Base': '#171e2a',
        'AlternateBase': '#1c2432', 'Text': '#eeeef2', 'Button': '#263143',
        'ButtonText': '#ececf0', 'Highlight': '#244e78', 'HighlightedText': '#ffffff',
        'PlaceholderText': '#a5a6ad', 'ToolTipBase': '#303136', 'ToolTipText': '#ffffff',
    }
    for role, color in colors.items():
        palette.setColor(getattr(QPalette.ColorRole, role), QColor(color))
    app.setPalette(palette)
    app.setStyleSheet(STYLE)


STYLE = """
QMainWindow, QDialog { background: #111620; }
QFrame#sidebar { background: #0c1018; border-right: 1px solid #232d3d; }
QFrame#sidebar QLabel { background: transparent; }
QLabel#heading { color: #f1f1f3; font-size: 26px; font-weight: 600; }
QLabel#profileTitle { font-size: 18px; font-weight: 600; padding-bottom: 4px; }
QLabel#muted { color: #abb9ce; }
QLabel#counter { color: #c8c9cd; font-weight: 600; }
QListWidget#navigation { background: transparent; border: 0; outline: 0; }
QListWidget#navigation::item { padding: 10px 12px; margin: 2px 0; border-radius: 6px; color: #bcc9db; }
QListWidget#navigation::item:hover { background: #1a2230; }
QListWidget#navigation::item:selected { background: #1d3c60; border-left: 3px solid #78baff; color: #fff; }
QFrame#connectionStep { background: #1a2230; border: 1px solid #303e53; border-radius: 12px; }
QLabel#stepHeading { font-size: 15px; font-weight: 600; }
QLabel#serverAddress { font-family: "Noto Sans Mono", monospace; color: #98cdff; font-size: 28px; font-weight: 600; }
QLabel#historyPath { font-size: 15px; color: #d7d9de; }
QLabel#vpnName { font-size: 23px; font-weight: 600; }
QFrame#connectionStep QLabel { background: transparent; }
QPushButton#primary { border: 1px solid #78baff; background: #78baff; color: #081c34;
    padding: 7px 17px; border-radius: 6px; font-weight: 600; }
QPushButton#primary:hover { background: #99ceff; }
QPushButton#primary:pressed { background: #569ce0; }
QPushButton#primary:disabled { background: #424348; color: #999ba1; border-color: #494a50; }
QPushButton#quiet { background: transparent; border: 0; padding: 6px 0; color: #c3c4cb; }
QTabWidget::pane { border: 0; border-top: 1px solid #393a3e; padding-top: 12px; }
QTabBar::tab { background: transparent; color: #acadb5; padding: 9px 16px; }
QTabBar::tab:selected { color: #f5f5f6; border-bottom: 2px solid #78baff; }
QTableView, QListWidget#networks { border: 1px solid #2c394d; border-radius: 6px;
    background: #171e2a; alternate-background-color: #1c2432; gridline-color: #2c394d; }
QHeaderView::section { background: #212c3e; padding: 8px; color: #c5c6cd; border: 0; }
QListWidget#networks::item { padding: 8px 12px; }
QComboBox, QPlainTextEdit { background: #1e2939; border: 1px solid #41516b; border-radius: 5px; padding: 6px; }
QLineEdit[invalid="true"] { border-color: #e5a277; }
QTableView::item { padding: 3px 6px; border-bottom: 1px solid #263246; }
QTableView::item:selected { background: #224a73; color: white; }
QComboBox:focus, QPlainTextEdit:focus { border-color: #78baff; }
QLabel#routeStatus { color: #b7d9ff; background: #192e46; border-radius: 8px; padding: 10px 14px; }
QLabel#routeError { color: #ffbc96; }
QProgressBar { background: #303136; border: 0; border-radius: 3px; }
QProgressBar::chunk { background: #69afff; border-radius: 3px; }
"""
