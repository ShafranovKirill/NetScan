"""Routing editor for the managed NetScan profile in Throne."""
from __future__ import annotations

import json
import os

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (QApplication, QDialog, QDialogButtonBox,
                               QFormLayout, QHBoxLayout, QLabel,
                               QAbstractItemView, QFrame, QHeaderView, QPlainTextEdit, QTabWidget,
                               QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget)

from qfluentwidgets import PrimaryPushButton, CheckBox as QCheckBox, LineEdit as QLineEdit, SpinBox as QSpinBox
from netscan.appearance import ChoiceBox as QComboBox, section, table_message
from netscan.source_ui import CLASSIC
from netscan import mobile_lists
from netscan.preferences import THRONE_VAULT_WAIT, load_throne_key, save_throne_key
from netscan.throne import SERVICE_DOMAINS, ROUTE, THRONE_KEY_REQUIRED, THRONE_KEY_REJECTED, Throne, ThroneError, normalize_domain


class RoutesPage(QWidget):
    def __init__(self, window):
        super().__init__(window)
        self.window = window
        self.settings = window.settings
        self.connected = False
        self.enabled = False
        self.waiting_for_vault = False
        self.selected_services = self.settings.value('throne/services', list(SERVICE_DOMAINS), type=list)
        services_version = self.settings.value('throne/services_version', 1, type=int)
        if services_version < 3:
            previous_defaults = set(SERVICE_DOMAINS) - {'RUTUBE'}
            selected = set(self.selected_services)
            if selected == previous_defaults or (services_version < 2 and selected == previous_defaults - {'CTF Cup'}):
                self.selected_services = list(SERVICE_DOMAINS)
                self.settings.setValue('throne/services', self.selected_services)
            self.settings.setValue('throne/services_version', 3)
        try:
            self.overrides = json.loads(self.settings.value('throne/overrides', '{}'))
        except (ValueError, TypeError):
            self.overrides = {}
        layout = QVBoxLayout(self)
        layout.setSpacing(14)
        layout.addWidget(window.heading('Маршруты'))

        api = QFormLayout()
        guide = QLabel('1. В Throne откройте Settings → Integration Settings → Throne API.\n'
                       '2. Включите Enable the Throne API, выберите This computer only, нажмите Copy for scripts и затем OK.\n'
                       '3. Нажмите кнопку ниже. NetScan возьмёт порт и ключ из буфера и сохранит ключ после подключения.')
        guide.setWordWrap(True)
        api.addRow(guide)
        paste = PrimaryPushButton('Вставить из Throne и подключить')
        paste.clicked.connect(self.paste_api)
        api.addRow(paste)
        previous = self.settings.value('throne/address', '') or os.environ.get('THRONE_ADDR', '')
        self.api_port = QSpinBox()
        self.api_port.setRange(1, 65535)
        port = previous.rsplit(':', 1)[-1]
        self.api_port.setValue(int(port) if port.isdecimal() and 0 < int(port) < 65536 else 9095)
        self.key = QLineEdit()
        self.key.setEchoMode(QLineEdit.EchoMode.Password)
        self.key.setPlaceholderText('Ключ из настроек интеграции Throne')
        manual = QWidget()
        manual_form = QFormLayout(manual)
        manual_form.setContentsMargins(0, 0, 0, 0)
        manual_form.addRow('Порт API Throne', self.api_port)
        manual.hide()
        api.addRow(window.button('Ввести порт и ключ вручную', lambda: manual.setVisible(manual.isHidden())))
        api.addRow(manual)
        key_controls = QHBoxLayout()
        key_controls.addWidget(self.key, 1)
        key_controls.addWidget(window.button('Запомнить ключ', self.remember_api))
        manual_form.addRow('Ключ API', key_controls)
        self.api_state = QLabel()
        self.api_state.setWordWrap(True)
        api.addRow(window.button('Проверить подключение', self.refresh), self.api_state)
        api_box = QWidget()
        api_box.setLayout(api)
        api_box.show()
        self.api_controls = QWidget()
        api_layout = QVBoxLayout(self.api_controls)
        api_layout.setContentsMargins(0, 0, 0, 0)
        api_layout.addWidget(api_box)
        self.status = QLabel('Проверяем локальный Throne…')
        self.status.setWordWrap(True)
        self.status.setObjectName('routeStatus')
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.status)
        tabs = QTabWidget()
        layout.addWidget(tabs, 1)
        lists = QWidget()
        tabs.addTab(lists, 'Белые списки')
        presets = QVBoxLayout(lists)
        presets.setContentsMargins(0, 4, 0, 0)
        presets.setSpacing(12)
        source, destination = section('Источник для белых списков')
        self.route_source = QComboBox()
        self.route_source.addItem('HTTP-источник с главной', 'selected')
        self.route_source.addItem(f'Классический · {CLASSIC}', 'classic')
        self.route_source.setCurrentIndex(int(self.settings.value('throne/route_source_mode') == 'classic'))
        self.route_source.setAccessibleName('Источник для белых списков')
        destination.addWidget(self.route_source)
        presets.addWidget(source)

        self.basic = QCheckBox('Основные RU-сервисы')
        self.basic.setChecked(self.settings.value('throne/basic', True, type=bool))
        self.mobile = QCheckBox('Полный мобильный белый список')
        self.mobile.setChecked(self.settings.value('throne/mobile', False, type=bool))
        self.service_summary = QLabel()
        self.list_info = QLabel()
        self.show_services()
        self.show_mobile(mobile_lists.snapshot())
        for toggle, summary, title, action in (
            (self.basic, self.service_summary, 'Выбрать сервисы', self.choose_services),
            (self.mobile, self.list_info, 'Обновить список', self.update_mobile),
        ):
            card = QFrame()
            card.setObjectName('connectionStep')
            groups = QVBoxLayout(card)
            groups.setContentsMargins(18, 12, 18, 12)
            row = QHBoxLayout()
            row.addWidget(toggle, 1)
            row.addWidget(window.button(title, action))
            groups.addLayout(row)
            summary.setObjectName('muted')
            summary.setWordWrap(True)
            groups.addWidget(summary)
            presets.addWidget(card)
        presets.addStretch()

        custom = QWidget()
        tabs.addTab(custom, 'Правила доменов')
        self.build_rules(custom)
        actions = QHBoxLayout()
        actions.addStretch()
        self.disable = window.button('Выключить маршрут', self.deactivate)
        self.disable.setEnabled(False)
        actions.addWidget(self.disable)
        self.apply = PrimaryPushButton('Применить ко всему Throne')
        self.apply.clicked.connect(self.activate)
        actions.addWidget(self.apply)
        layout.addLayout(actions)

        self.timer = QTimer(self)
        self.timer.setInterval(6000)
        self.timer.timeout.connect(self.poll)
        self.timer.start()

    def build_rules(self, page):
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 4, 0, 0)
        layout.setSpacing(10)
        layout.addWidget(QLabel('Дополнительные домены через источник белого списка'))
        self.direct = QPlainTextEdit(self.settings.value('throne/direct', ''))
        self.direct.setPlaceholderText('По одному домену на строку')
        self.direct.setFixedHeight(72)
        layout.addWidget(self.direct)
        header = QHBoxLayout()
        heading = QLabel('Индивидуальные правила')
        heading.setObjectName('stepHeading')
        header.addWidget(heading, 1)
        self.search = QLineEdit()
        self.search.setPlaceholderText('Домен или маршрут')
        self.search.setAccessibleName('Поиск по правилам')
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumWidth(220)
        self.search.textChanged.connect(self.filter_rules)
        header.addWidget(self.search)
        layout.addLayout(header)
        self.rules = QTableWidget(0, 2)
        self.rules.setHorizontalHeaderLabels(['Домен', 'Маршрут'])
        self.rules.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.rules.verticalHeader().hide()
        self.rules.setShowGrid(False)
        self.rules.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.rules.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.rules.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.rules.itemDoubleClicked.connect(self.edit_rule)
        self.rules_hint = table_message(self.rules, '')
        layout.addWidget(self.rules, 1)
        self.edit = self.window.button('Изменить', self.edit_rule)
        self.remove = self.window.button('Удалить', self.remove_rule)
        header.addWidget(self.edit)
        header.addWidget(self.remove)
        self.rules.itemSelectionChanged.connect(self.update_selection)
        self.domain = QLineEdit()
        self.domain.setPlaceholderText('Например, example.org')
        self.domain.returnPressed.connect(self.add_rule)
        self.outbound = QComboBox()
        self.outbound.setAccessibleName('Маршрут домена')
        self.outbound.setPlaceholderText('Выберите маршрут')
        self.editing = None
        self.set_outbounds([])
        editor = QHBoxLayout()
        editor.addWidget(self.domain, 1)
        editor.addWidget(self.outbound, 1)
        self.assign = self.window.button('Назначить', self.add_rule)
        editor.addWidget(self.assign)
        self.cancel = self.window.button('Отмена', self.cancel_edit)
        editor.addWidget(self.cancel)
        layout.addLayout(editor)
        self.rule_error = QLabel()
        self.rule_error.setObjectName('routeError')
        self.rule_error.setWordWrap(True)
        layout.addWidget(self.rule_error)
        self.render_rules()

    def save(self):
        self.settings.setValue('throne/address', f'127.0.0.1:{self.api_port.value()}')
        self.settings.setValue('throne/route_source_mode', self.route_source.currentData())
        self.settings.setValue('throne/basic', self.basic.isChecked())
        self.settings.setValue('throne/services', self.selected_services)
        self.settings.setValue('throne/mobile', self.mobile.isChecked())
        self.settings.setValue('throne/direct', self.direct.toPlainText())
        self.settings.setValue('throne/overrides', json.dumps(self.overrides, ensure_ascii=False))
        self.settings.sync()

    def paste_api(self):
        values = {}
        for line in QApplication.clipboard().text().splitlines():
            name, _, value = line.strip().removeprefix('export ').partition('=')
            if name in {'THRONE_ADDR', 'THRONE_KEY'}:
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
                    value = value[1:-1]
                values[name] = value
        if not values.get('THRONE_KEY') or not values.get('THRONE_ADDR'):
            self.api_state.setText('Нажмите Copy for scripts на вкладке Throne API и повторите вставку.')
            return
        host, _, port = values['THRONE_ADDR'].rpartition(':')
        if host not in {'localhost', '127.0.0.1'} or not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535:
            self.api_state.setText('В Throne выберите This computer only и проверьте порт API.')
            return
        if self.window.task_running():
            self.api_state.setText('Дождитесь окончания текущей операции и повторите подключение.')
            return
        self.api_port.setValue(int(port))
        self.key.setText(values['THRONE_KEY'])
        self.api_state.setText('Проверяем подключение…')
        self.refresh(remember_key=True)

    def remember_api(self):
        key = self.key.text().strip()
        if not key:
            self.status.setText('Сначала вставьте ключ Throne API.')
            return
        try:
            save_throne_key(key)
        except RuntimeError as exc:
            self.status.setText(str(exc))
            return
        self.api_state.setText('Ключ сохранён в системном хранилище паролей.')

    def client_options(self):
        self.save()
        return f'127.0.0.1:{self.api_port.value()}', self.key.text().strip()

    def choose_services(self):
        dialog = QDialog(self)
        dialog.setWindowTitle('Основные RU-сервисы')
        layout = QVBoxLayout(dialog)
        choices = {}
        for service, domains in SERVICE_DOMAINS.items():
            item = QCheckBox(service)
            item.setChecked(service in self.selected_services)
            item.setToolTip(', '.join(domains))
            choices[service] = item
            layout.addWidget(item)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        if dialog.exec():
            self.selected_services = [service for service, item in choices.items() if item.isChecked()]
            self.show_services()
            self.basic.setChecked(bool(self.selected_services))
            self.save()

    def show_services(self):
        self.service_summary.setText(', '.join(self.selected_services) or 'Сервисы не выбраны')

    def show_mobile(self, data):
        domains, ips, ranges = data['counts']
        counts = f'{domains:,} доменов  ·  {ips:,} IP  ·  {ranges:,} подсетей'.replace(',', ' ')
        self.list_info.setText(f"{counts}  ·  от {data['date']}")

    def update_mobile(self):
        def done(data):
            self.show_mobile(data)
            self.status.setText('Список обновлён. Для включения новых правил нажмите «Применить ко всему Throne».')
        if self.window.run_task(mobile_lists.update, done,
                                lambda _: self.status.setText('Обновление не удалось. Доступна последняя сохранённая копия.')):
            self.status.setText('Загружаем белый список…')

    def set_outbounds(self, profiles):
        selected = self.outbound.currentData()
        self.outbound.clear()
        self.outbound.addItem('Напрямую', -2)
        self.outbound.addItem('Текущий VPN', -1)
        for profile in profiles:
            self.outbound.addItem(profile['name'], profile['id'])
        index = self.outbound.findData(selected)
        self.outbound.setCurrentIndex(0 if selected is None and not self.editing else index)

    def render_rules(self):
        self.cancel_edit()
        self.rules.setRowCount(0)
        for domain, target in self.overrides.items():
            row = self.rules.rowCount()
            self.rules.insertRow(row)
            self.rules.setItem(row, 0, QTableWidgetItem(domain))
            self.rules.setItem(row, 1, QTableWidgetItem(target['name']))
        self.filter_rules()

    def filter_rules(self):
        query = self.search.text().strip().casefold()
        self.rules.clearSelection()
        visible = 0
        for row in range(self.rules.rowCount()):
            match = any(query in self.rules.item(row, col).text().casefold() for col in (0, 1))
            self.rules.setRowHidden(row, not match)
            visible += int(match)
        self.rules_hint.setText('Совпадений нет' if query else 'Добавьте домен и выберите маршрут ниже')
        self.rules_hint.setVisible(not visible)
        self.update_selection()

    def update_selection(self):
        selected = bool(self.rules.selectedItems())
        self.edit.setEnabled(selected)
        self.remove.setEnabled(selected)

    def edit_rule(self):
        if not self.rules.selectedItems():
            return
        domain = self.rules.item(self.rules.currentRow(), 0).text()
        self.editing = domain
        self.domain.setText(domain)
        self.outbound.setCurrentIndex(self.outbound.findData(self.overrides[domain]['id']))
        self.assign.setText('Сохранить')
        self.cancel.show()
        self.domain.setFocus()
        self.rule_error.setText('Выберите доступный маршрут.' if self.outbound.currentIndex() < 0 else '')

    def cancel_edit(self):
        self.editing = None
        self.domain.clear()
        self.assign.setText('Назначить')
        self.cancel.hide()
        if self.outbound.currentIndex() < 0:
            self.outbound.setCurrentIndex(0)
        self.rule_error.clear()

    def add_rule(self):
        try:
            domain = normalize_domain(self.domain.text())
        except ValueError:
            self.rule_error.setText('Введите домен, например example.org.')
            return
        if self.outbound.currentIndex() < 0:
            self.rule_error.setText('Выберите доступный маршрут.')
            return
        if domain != self.editing and domain in self.overrides:
            self.rule_error.setText('Правило уже есть. Выберите его в таблице и нажмите «Изменить».')
            return
        if self.editing and self.editing != domain:
            del self.overrides[self.editing]
        self.overrides[domain] = {'id': self.outbound.currentData(), 'name': self.outbound.currentText()}
        self.search.clear()
        self.render_rules()
        self.save()

    def remove_rule(self):
        if self.rules.selectedItems():
            domain = self.rules.item(self.rules.currentRow(), 0).text()
            del self.overrides[domain]
            self.render_rules()
            self.save()

    def select_default_services(self):
        self.selected_services = list(SERVICE_DOMAINS)
        self.show_services()

    def policy(self):
        domains = [domain for service in self.selected_services
                   for domain in SERVICE_DOMAINS.get(service, ())] if self.basic.isChecked() else []
        if self.mobile.isChecked():
            mobile = mobile_lists.snapshot()
            domains.extend(mobile['domains'])
        domains.extend(normalize_domain(line) for line in self.direct.toPlainText().splitlines() if line.strip())
        policy = {domain: None for domain in domains
                  if not any(domain == override or domain.endswith('.' + override) for override in self.overrides)}
        if self.mobile.isChecked():
            policy.update(dict.fromkeys(mobile['networks']))
        policy.update({domain: target['id'] for domain, target in self.overrides.items()})
        return policy

    def policy_applier(self, policy):
        from netscan.connection_ui import http_profile
        address = CLASSIC if self.route_source.currentData() == 'classic' else self.window.connection_panel.address
        native_id = self.window.connection_panel.native_id if address == self.window.connection_panel.address else None
        options = self.window.options()
        credentials = self.window.include_credentials.isChecked()

        def apply(client, previous, remember):
            source = http_profile(client, address, options, credentials, verify=False, native_id=native_id) if None in policy.values() else None
            profiles = client.profiles()
            if set(policy.values()) - {None, -1, -2} - {p['id'] for p in profiles}:
                raise ThroneError('Один из назначенных профилей удалён из Throne. Замените его в правилах.')
            return client.activate(policy, previous, remember, source_id=source, source_address=address)

        return apply

    def snapshot_received(self, value):
        (status, routes), profiles = value
        self.connected = True
        self.api_state.setText(f'Подключено к Throne {status.get("version", "")}')
        page = getattr(self.window, 'throne_page', None)
        if page:
            page.connection_changed(True, self.api_state.text())
        self.set_outbounds(profiles)
        self.route_source.setItemText(0, f'Источник с главной · {self.window.connection_panel.address}')
        current = status.get('route') or {}
        managed = next((r for r in routes if r['active'] and r['name'] == ROUTE), None)
        self.enabled = managed is not None
        self.disable.setEnabled(self.enabled)
        if not managed:
            message = 'Общий маршрут выключен'
        elif current.get('id') != managed['id']:
            message = 'Общий маршрут включён. У текущей группы Throne свой маршрут.'
        else:
            addresses = {p['id']: p.get('address') or p['name'] for p in profiles}
            targets = ', '.join(addresses.get(i, f'Профиль {i}') for i in managed.get('academic_targets', []))
            message = f'Белый список → {targets}' if targets else 'Общий маршрут включён'
            message += '  ·  Остальные сайты → активный профиль Throne'
        self.status.setText(message)

    def failed(self, message):
        self.connected = False
        self.api_state.setText(message)
        self.status.setText(message)
        self.window.state.setText(message)

    def poll(self):
        if self.waiting_for_vault or (self.connected and self.isVisible()):
            self.refresh()

    def refresh(self, *, remember_key=False):
        if self.window.task_running():
            return
        address, entered_key = self.client_options()
        restore = (not entered_key and os.environ.get('NETSCAN_NO_CREDENTIALS') != '1'
                   and not (os.environ.get('THRONE_KEY') or os.environ.get('THRONE_KEY_FILE')))

        def run():
            try:
                key = load_throne_key() if restore else entered_key
            except RuntimeError as exc:
                raise ThroneError(THRONE_VAULT_WAIT) from exc
            client = Throne(address, key)
            return (client.snapshot(route_details=True), client.profiles()), key

        def received(value):
            snapshot, key = value
            self.waiting_for_vault = False
            if restore and key and not self.key.text():
                self.key.setText(key)
            self.snapshot_received(snapshot)
            if remember_key and key:
                try:
                    save_throne_key(key)
                except RuntimeError as exc:
                    self.api_state.setText(f'{self.api_state.text()}. {exc}')
                else:
                    self.api_state.setText(f'{self.api_state.text()}. Ключ сохранён.')

        def unavailable(message):
            self.waiting_for_vault = message == THRONE_VAULT_WAIT
            self.failed(message)
            page = getattr(self.window, 'throne_page', None)
            if page:
                page.connection_changed(False, message, needs_key=message in (THRONE_KEY_REQUIRED, THRONE_KEY_REJECTED))
        self.window.run_task(run, received, unavailable)

    def activate(self):
        try:
            policy = self.policy()
        except (RuntimeError, ValueError) as exc:
            self.status.setText(str(exc))
            self.window.state.setText(str(exc))
            return
        if not policy:
            self.status.setText('В разделе «Маршруты» выберите набор или добавьте домены.')
            self.window.state.setText(self.status.text())
            return
        options = self.client_options()
        previous = self.settings.value('throne/previous', -1, type=int)
        apply = self.policy_applier(policy)

        def run():
            client = Throne(*options)
            return apply(client, previous, self.window.throne_previous.emit), client.profiles()

        def applied(value):
            self.snapshot_received(value)
            self.window.state.setText(self.status.text())

        self.window.run_task(run, applied, self.failed)

    def deactivate(self):
        options = self.client_options()
        previous = self.settings.value('throne/previous', -1, type=int)

        def run():
            client = Throne(*options)
            return client.deactivate(previous), client.profiles()

        def done(value):
            self.snapshot_received(value)
            self.window.state.setText(self.status.text())

        self.window.run_task(run, done, self.failed)
