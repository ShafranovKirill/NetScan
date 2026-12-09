"""Shared desktop theme and Fluent controls."""
from PySide6.QtCore import QSignalBlocker
from PySide6.QtGui import QColor, QFont, QPalette
from qfluentwidgets import ComboBox, SwitchButton, Theme, setFontFamilies, setTheme, setThemeColor


class ChoiceBox(ComboBox):
    """Text and application data use the same argument order as QComboBox."""
    def addItem(self, text, userData=None):
        super().addItem(text, userData=userData)


class RouteSwitch(SwitchButton):
    def setChecked(self, checked):
        # Reflect an API reply without issuing a new routing request.
        with QSignalBlocker(self):
            super().setChecked(checked)


def apply_theme(app):
    app.setStyle('Fusion')
    app.setFont(QFont('Noto Sans', 10))
    setFontFamilies(['Noto Sans', 'Segoe UI', 'sans-serif'])
    setTheme(Theme.DARK)
    setThemeColor('#c7c9d0')
    palette = app.palette()
    colors = {
        'Window': '#191a1d', 'WindowText': '#ececf0', 'Base': '#202125',
        'AlternateBase': '#242529', 'Text': '#eeeef2', 'Button': '#2d2e33',
        'ButtonText': '#ececf0', 'Highlight': '#484a52', 'HighlightedText': '#ffffff',
        'PlaceholderText': '#a5a6ad', 'ToolTipBase': '#303136', 'ToolTipText': '#ffffff',
    }
    for role, color in colors.items():
        palette.setColor(getattr(QPalette.ColorRole, role), QColor(color))
    app.setPalette(palette)
    app.setStyleSheet(STYLE)


STYLE = """
QMainWindow, QDialog { background: #191a1d; }
QFrame#sidebar { background: #121315; border-right: 1px solid #2a2b2e; }
QFrame#sidebar QLabel { background: transparent; }
QLabel#heading { color: #f1f1f3; font-size: 26px; font-weight: 600; }
QLabel#profileTitle { font-size: 18px; font-weight: 600; padding-bottom: 4px; }
QLabel#muted { color: #a3a4ac; }
QLabel#counter { color: #c8c9cd; font-weight: 600; }
QListWidget#navigation { background: transparent; border: 0; outline: 0; }
QListWidget#navigation::item { padding: 10px 12px; margin: 2px 0; border-radius: 6px; color: #b6b7bd; }
QListWidget#navigation::item:hover { background: #222327; }
QListWidget#navigation::item:selected { background: #343539; color: #fff; }
QFrame#connectionStep { background: #222327; border: 1px solid #37383d; border-radius: 12px; }
QLabel#stepHeading { font-size: 15px; font-weight: 600; }
QLabel#serverAddress { font-family: "Noto Sans Mono", monospace; font-size: 31px; font-weight: 600; }
QLabel#historyPath { font-size: 15px; color: #d7d9de; }
QLabel#vpnName { font-size: 25px; font-weight: 600; }
QFrame#connectionStep QLabel { background: transparent; }
QPushButton#primary { border: 1px solid #dadbe1; background: #cdd0d6; color: #18191c;
    padding: 7px 17px; border-radius: 6px; font-weight: 600; }
QPushButton#primary:hover { background: #e4e5e9; }
QPushButton#primary:pressed { background: #b6b8bf; }
QPushButton#primary:disabled { background: #424348; color: #999ba1; border-color: #494a50; }
QPushButton#quiet { background: transparent; border: 0; padding: 6px 0; color: #c3c4cb; }
QTabWidget::pane { border: 0; border-top: 1px solid #393a3e; padding-top: 12px; }
QTabBar::tab { background: transparent; color: #acadb5; padding: 9px 16px; }
QTabBar::tab:selected { color: #f5f5f6; border-bottom: 2px solid #cdd0d6; }
QTableWidget, QListWidget#networks { border: 1px solid #34353a; border-radius: 6px;
    background: #202125; alternate-background-color: #242529; gridline-color: #34353a; }
QHeaderView::section { background: #292a2e; padding: 8px; color: #c5c6cd; border: 0; }
QListWidget#networks::item { padding: 8px 12px; }
QComboBox, QPlainTextEdit { background: #28292e; border: 1px solid #47484d; border-radius: 5px; padding: 6px; }
QLineEdit[invalid="true"] { border-color: #e5a277; }
QProgressBar { background: #303136; border: 0; border-radius: 3px; }
QProgressBar::chunk { background: #c4c6cc; border-radius: 3px; }
"""
