# SPDX-License-Identifier: GPL-3.0-or-later
"""Router for Windows as a person uses it, on a real Windows desktop.

Runs the installer wizard, then drives the installed Router.exe with the real mouse
pointer and keyboard (pywinauto click_input and send_keys go through SendInput, as a
hand on the mouse does). After every step the whole screen is saved as a picture and
the visible texts of Router's windows are written next to it.

  python user_walkthrough.py SETUP.exe OUT_DIR [PREVIOUS_SETUP.exe]

With PREVIOUS_SETUP (the release the user has now) it also installs that version, signs
in with it, leaves it connected in the tray and installs SETUP over it, as a person
updating Router does.

The gateway cannot be reached from CI. The first sign-in runs the real engine to show
what a person sees then; the next ones put fake_gateway_engine.py in place of
Engine\\session.py, which asks the same questions as the gateway.
Exit code 1 lists the problems found in OUT_DIR\\problems.txt.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import time
import traceback
import urllib.request
import winreg
from pathlib import Path

from PIL import ImageGrab
from pywinauto import Desktop, mouse
from pywinauto.keyboard import send_keys

sys.stdout.reconfigure(encoding='utf-8')
sys.stderr.reconfigure(encoding='utf-8')
SETUP = Path(sys.argv[1]).resolve()
OUT = Path(sys.argv[2]).resolve()
OUT.mkdir(parents=True, exist_ok=True)
PREVIOUS = Path(sys.argv[3]).resolve() if len(sys.argv) > 3 else None
DATA = Path(os.environ['LOCALAPPDATA']) / 'Corporate VPN Router'
INTERNET = r'Software\Microsoft\Windows\CurrentVersion\Internet Settings'
RUN = r'Software\Microsoft\Windows\CurrentVersion\Run'
EDGE = Path(os.environ.get('ProgramFiles(x86)', r'C:\Program Files (x86)')) / 'Microsoft/Edge/Application/msedge.exe'
APP = Path(os.environ['LOCALAPPDATA']) / 'Programs' / 'Corporate VPN Router'
ENGINE = APP / 'Engine'
START_MENU = Path(os.environ['APPDATA']) / 'Microsoft' / 'Windows' / 'Start Menu' / 'Programs' / 'Corporate VPN Router.lnk'
MAIN = 'Corporate VPN Router'
ACCESS = 'Доступы · Corporate VPN Router'
DIAGNOSTICS = 'Диагностика · Corporate VPN Router'
SECRETS = ('123456', 'Pa ss')

problems = []
step_number = 0
desktop = Desktop(backend='uia')


def note(text):
    line = time.strftime('%H:%M:%S ') + text
    print(line, flush=True)
    with open(OUT / 'steps.txt', 'a', encoding='utf-8') as steps:
        steps.write(line + '\n')


def problem(text):
    note('PROBLEM: ' + text)
    problems.append(f'{step_number:02d}: {text}')


def app_window(title):
    """Router's own window: its confirmations (TaskDialog) carry the same title."""
    return desktop.window(title=title, control_type='Window', class_name_re='WindowsForms10.*')


def window(title, timeout=20):
    spec = app_window(title)
    spec.wait('visible', timeout=timeout)
    return spec


def shown(element):
    try:
        return element.is_visible()
    except Exception:
        return False


def visible_texts(title):
    try:
        spec = app_window(title)
        if not spec.exists(timeout=0.5):
            return []
        return [(e.element_info.control_type, e.window_text()) for e in spec.wrapper_object().descendants() if shown(e) and e.window_text()]
    except Exception as error:
        return [('error', repr(error))]


def shot(name):
    global step_number
    step_number += 1
    stem = f'{step_number:02d}-{name}'
    ImageGrab.grab(all_screens=True).save(OUT / (stem + '.png'))
    with open(OUT / (stem + '.txt'), 'w', encoding='utf-8') as texts:
        for title in (MAIN, ACCESS, DIAGNOSTICS):
            items = visible_texts(title)
            if items:
                texts.write(f'== {title}\n')
                texts.writelines(f'{kind}: {text}\n' for kind, text in items)
    note('shot ' + stem)
    for title in (MAIN, ACCESS, DIAGNOSTICS):
        check_inside(title)


def find(title, name, kind='Button', timeout=10):
    spec = window(title).child_window(title=name, control_type=kind)
    spec.wait('visible', timeout=timeout)
    return spec.wrapper_object()


def front(title):
    """Brings the window forward, as a person clicks on it before using it."""
    window(title).wrapper_object().set_focus()
    time.sleep(0.3)


def close_explorer():
    """Explorer windows Router opened to show a file: a person closes them with ×."""
    for top in desktop.windows(class_name='CabinetWClass'):
        rect = top.rectangle()
        top.set_focus()
        mouse.click(coords=(rect.right - 23, rect.top + 15))
        note('closed Explorer: ' + top.window_text())
        time.sleep(1)


def check_inside(title):
    """Every visible text of the window lies inside it: nothing runs past an edge."""
    try:
        spec = app_window(title)
        if not spec.exists(timeout=0.3):
            return
        top = spec.wrapper_object()
        frame = top.rectangle()
        dialogs = [w.rectangle() for w in top.children(control_type='Window')]
        for element in top.descendants():
            box0 = element.rectangle()
            if any(d.left <= box0.left and box0.right <= d.right and d.top <= box0.top and box0.bottom <= d.bottom for d in dialogs):
                continue
            if element.element_info.control_type not in ('Text', 'Button', 'RadioButton', 'CheckBox', 'Edit') or not shown(element) or not element.window_text():
                continue
            box = element.rectangle()
            if box.width() <= 0 or box.height() <= 0:
                continue
            if box.left < frame.left or box.right > frame.right + 1 or box.top < frame.top or box.bottom > frame.bottom + 1:
                problem(f'«{element.window_text()[:60]}» runs past the edge of {title}: {box} outside {frame}')
    except Exception as error:
        note('edge check failed ' + repr(error))


def click(title, name, kind='Button', timeout=10):
    front(title)
    element = find(title, name, kind, timeout)
    if not element.is_enabled():
        problem(f'«{name}» is shown but disabled')
    element.click_input()
    note(f'clicked «{name}» in {title}')
    time.sleep(0.8)


def escape(text):
    return ''.join('{' + c + '}' if c in '{}+^%~()' else c for c in text)


def type_text(text):
    send_keys(escape(text), with_spaces=True, pause=0.03)
    note('typed ' + ('*' * len(text) if any(s in text for s in SECRETS) else repr(text)))


def press(keys):
    send_keys(keys)
    note('pressed ' + keys)


def until(condition, what, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if condition():
                return True
        except Exception:
            pass
        time.sleep(0.4)
    problem('did not see ' + what + f' within {timeout} s')
    return False


def main_texts():
    return [text for _, text in visible_texts(MAIN)]


def has_text(title, fragment):
    return any(fragment in text for _, text in visible_texts(title))


def primary():
    for name in ('Подключить', 'Отменить вход', 'Отключить рабочий туннель', 'Отключение…'):
        if app_window(MAIN).child_window(title=name, control_type='Button').exists(timeout=0.2):
            return name
    return None


def check_main(step):
    """What must hold in the main window at any moment."""
    texts = main_texts()
    if not texts:
        problem(f'{step}: the Router window is not on screen')
        return
    for single in ('Код + пароль', 'Ключ доступа в браузере', 'Доступы…', 'Диагностика…'):
        count = texts.count(single)
        if count != 1:
            problem(f'{step}: «{single}» shown {count} times')
    if texts.count('Отменить вход') > 1:
        problem(f'{step}: «Отменить вход» shown twice')
    for secret in SECRETS:
        if any(secret in text for text in texts):
            problem(f'{step}: a typed secret is visible as text')
    try:
        rect = window(MAIN).wrapper_object().rectangle()
        screen = ImageGrab.grab(all_screens=True).size
        if rect.left < 0 or rect.top < 0 or rect.right > screen[0] or rect.bottom > screen[1]:
            problem(f'{step}: the window does not fit on the screen: {rect}')
    except Exception as error:
        problem(f'{step}: {error!r}')


def close(title):
    """The × in the window's corner, clicked with the mouse."""
    target = window(title).wrapper_object()
    target.set_focus()
    rect = target.rectangle()
    mouse.click(coords=(rect.right - 23, rect.top + 15))
    note('clicked × of ' + title)
    time.sleep(1)


def edit_boxes(title, secret=None):
    boxes = [e for e in window(title).wrapper_object().descendants(control_type='Edit') if shown(e)]
    if secret is not None:
        boxes = [e for e in boxes if bool(e.element_info.element.CurrentIsPassword) == secret]
    return boxes


def table_rows():
    """The first column of «Мои доступы» as screen readers see it."""
    rows = []
    try:
        for item in window(ACCESS).wrapper_object().descendants():
            name = item.window_text()
            if name.startswith('Адрес Row ') or name.startswith('Адрес Строка '):
                try:
                    rows.append(item.legacy_properties().get('Value', ''))
                except Exception:
                    rows.append('?')
    except Exception as error:
        note('table read failed ' + repr(error))
    return rows


# --- Steps -----------------------------------------------------------------------------

def setup_problem_dialog():
    """Setup's error box (a file it cannot replace, a failed step), if one is on screen."""
    for top in desktop.windows():
        try:
            texts = ' '.join(e.window_text() for e in top.descendants() if e.window_text())
        except Exception:
            continue
        if top.window_text() == 'Ошибка' or 'DeleteFile' in texts or 'Отказано в доступе' in texts:
            return top, texts
    return None, ''


def run_setup(setup, label):
    """The installer wizard clicked through as a person does. False if it stopped with an error."""
    note(f'running {setup.name} ({label})')
    process = subprocess.Popen([str(setup)])
    wizard = desktop.window(title_re='Установка.*Corporate VPN Router.*', control_type='Window')
    wizard.wait('visible', timeout=60)
    for page in range(14):
        time.sleep(1.5)
        error, texts = setup_problem_dialog()
        if error is not None:
            shot(f'{label}-setup-error')
            problem(f'{label}: Setup stopped with an error: {texts[:300]}')
            for element in error.descendants():
                if 'Отменить установку' in element.window_text():
                    element.click_input()
                    break
            for _ in range(8):
                time.sleep(1.5)
                for top in desktop.windows():
                    if not top.window_text().startswith(('Установка', 'Выход')):
                        continue
                    for button in top.descendants(control_type='Button'):
                        if button.window_text() in ('Да', 'Завершить', 'ОК', 'OK'):
                            button.click_input()
                            break
            subprocess.run(['taskkill', '/PID', str(process.pid), '/T', '/F'], capture_output=True)
            return False
        shot(f'{label}-page-{page + 1}')
        accept = wizard.child_window(title_re='^Я принимаю.*', control_type='RadioButton')
        if accept.exists(timeout=0.5) and not accept.wrapper_object().is_selected():
            accept.wrapper_object().click_input()
            note('accepted the license')
            time.sleep(0.5)
        pressed = None
        for name in ('Установить', 'Далее', 'Завершить'):
            button = wizard.child_window(title_re=f'.*{name}.*', control_type='Button')
            if button.exists(timeout=0.5) and button.wrapper_object().is_enabled():
                button.wrapper_object().click_input()
                note(f'{label}: «{name}»')
                pressed = name
                break
        if pressed == 'Завершить':
            break
        if not wizard.exists(timeout=1):
            break
    try:
        process.wait(60)
    except subprocess.TimeoutExpired:
        problem(f'{label}: Setup did not finish')
        shot(f'{label}-setup-stuck')
        subprocess.run(['taskkill', '/PID', str(process.pid), '/T', '/F'], capture_output=True)
        return False
    if process.returncode != 0:
        problem(f'{label}: Setup exited with {process.returncode}')
    if not (APP / 'Router.exe').exists():
        problem(f'{label}: Router.exe is not installed')
        return False
    return True


def install():
    run_setup(SETUP, 'install')


def in_front(step):
    """Started by Setup's «Запустить», Router's window must be the one in front, not behind."""
    import ctypes
    user32 = ctypes.windll.user32
    handle = user32.GetForegroundWindow()
    buffer = ctypes.create_unicode_buffer(256)
    user32.GetWindowTextW(handle, buffer, 256)
    if buffer.value != MAIN:
        problem(f'{step}: Router started but its window is not in front (in front: «{buffer.value}»)')


def first_window():
    window(MAIN, timeout=60)
    time.sleep(2)
    in_front('after install')
    shot('router-first-launch')
    check_main('first launch')
    click(MAIN, 'Подключить')
    time.sleep(1)
    shot('connect-without-rules')
    if not has_text(MAIN, 'Откройте «Доступы…» и добавьте адреса.'):
        problem('connecting without rules says nothing')


def access_by_hand():
    click(MAIN, 'Доступы…')
    window(ACCESS)
    time.sleep(1.5)
    shot('access-opened')
    boxes = edit_boxes(ACCESS)
    if not boxes:
        problem('no field to type addresses in «Доступы»')
        return
    boxes[0].click_input()
    type_text('superset.corp.example')
    press('{ENTER}')
    type_text('https://owa.example/owa/')
    shot('access-addresses-typed')
    click(ACCESS, 'Разобрать')
    until(lambda: any(name.startswith('Добавить ') and name != 'Добавить 0' for _, name in visible_texts(ACCESS)), 'the parsed addresses', 60)
    shot('access-parsed')
    added = [name for _, name in visible_texts(ACCESS) if name.startswith('Добавить ') and name[9:].isdigit()]
    if added:
        click(ACCESS, added[0])
        time.sleep(1)
    shot('access-added-by-hand')
    note('rows after adding by hand: ' + json.dumps(table_rows(), ensure_ascii=False))


def file_dialog():
    """Windows shows the open-file dialog inside the window that asked for it."""
    dialog = window(ACCESS).child_window(title_re='Open|Открытие|Открыть', control_type='Window')
    dialog.wait('visible', timeout=20)
    return dialog


def access_import(rules_file):
    click(ACCESS, 'Импорт…')
    dialog = file_dialog()
    time.sleep(1)
    shot('import-dialog')
    type_text(rules_file.name)
    press('{ENTER}')
    time.sleep(2)
    shot('access-imported')
    rows = table_rows()
    note('rows after import: ' + json.dumps(rows, ensure_ascii=False))
    if not has_text(ACCESS, 'Правил в файле: 16.'):
        problem('import note «Правил в файле: 16.» is not shown')
    if rows and len(rows) != len(set(rows)):
        problem('duplicate rows after import: ' + ', '.join(rows))
    if not has_text(ACCESS, 'без короткого имени: db2.corp.example (db)'):
        problem('the import does not say that «db» cannot be the short name of db2.corp.example')
    if rows and not any('redis.corp.example' in row for row in rows):
        problem('imported rule redis.corp.example is not in the table')
    # The same file again changes nothing.
    click(ACCESS, 'Импорт…')
    file_dialog()
    time.sleep(1)
    type_text(rules_file.name)
    press('{ENTER}')
    time.sleep(2)
    shot('access-imported-twice')
    if rows and table_rows() != rows:
        problem('the second import changed the table')
    if not has_text(ACCESS, 'Все они уже есть в списке.'):
        problem('the second import does not say the rules are already there')


def access_save_and_reopen():
    click(ACCESS, 'Сохранить')
    until(lambda: has_text(ACCESS, 'Список сохранён') or has_text(ACCESS, 'Не сохранено'), 'the save result', 60)
    shot('access-saved')
    if not has_text(ACCESS, 'Список сохранён'):
        problem('«Сохранить» did not save the list')
    rows = table_rows()
    close(ACCESS)
    shot('access-closed')
    click(MAIN, 'Доступы…')
    window(ACCESS)
    time.sleep(1.5)
    shot('access-reopened')
    if rows and table_rows() != rows:
        problem('rows changed after reopening «Доступы»')
    close(ACCESS)


def diagnostics():
    click(MAIN, 'Диагностика…')
    window(DIAGNOSTICS)
    time.sleep(1.5)
    shot('diagnostics-opened')
    texts = [text for _, text in visible_texts(DIAGNOSTICS)]
    for needed in ('Проверки текущего сеанса', 'Проверить HTTPS', 'Сохранить и открыть логи…'):
        if needed not in texts:
            problem(f'the diagnostics window has no «{needed}», as on macOS')
    try:
        click(DIAGNOSTICS, 'Сохранить и открыть логи…')
        save_report('Диагностика')
    except Exception as error:
        problem('«Сохранить и открыть логи…»: ' + repr(error))
    close(DIAGNOSTICS)


def save_report(where):
    """The save dialog opens in Downloads with Router-Logs-….txt; Enter saves it. The report opens
    and is on the clipboard as a file, as on macOS."""
    started = time.time()
    # Windows shows the save dialog inside the window that asked for it.
    dialog = window(DIAGNOSTICS).child_window(title='Сохранить журналы Router', control_type='Window')
    try:
        dialog.wait('visible', timeout=20)
    except Exception:
        press('{ESC}')
        raise
    time.sleep(1)
    shot(f'{where}-save-dialog')
    press('{ENTER}')
    downloads = Path.home() / 'Downloads'
    report = None

    def written():
        nonlocal report
        found = [item for item in downloads.glob('Router-Logs-*.txt') if item.stat().st_mtime >= started - 1]
        report = max(found, key=lambda item: item.stat().st_mtime) if found else None
        return report is not None
    if not until(written, f'{where}: the report in Downloads', 120):
        problem(f'{where}: «Сохранить и открыть логи…» saved no Router-Logs-….txt in Downloads')
        return
    until(lambda: has_text(DIAGNOSTICS, 'Отчёт сохранён'), f'{where}: the saved note', 30)
    time.sleep(3)
    shot(f'{where}-report-opened')
    subprocess.run(['taskkill', '/IM', 'notepad.exe', '/F'], capture_output=True)
    text = report.read_text(encoding='utf-8-sig', errors='replace')
    shutil.copy2(report, OUT / f'report-{where}.txt')
    note(f'{where}: report {report.name}, {len(text)} characters')
    for needed in ('# Corporate VPN Router — отчёт диагностики', 'Последняя записанная ошибка подключения',
                   '## Последнее состояние Router и проверки', '## Штатный Check Point', '## Журнал окна (router.log)'):
        if needed not in text:
            problem(f'{where}: the report has no «{needed}»')
    if (DATA / 'engine.log').exists() and '— engine.log' not in text:
        problem(f'{where}: the report has no engine.log')
    for secret in ('Pa ss', 'ivanov'):
        if secret in text:
            problem(f'{where}: the report has a typed value')
    if not has_text(DIAGNOSTICS, 'Файл в буфере'):
        problem(f'{where}: the report was not put on the clipboard')


def check_engine_log():
    """The real engine wrote engine.log: stages, the gateway's DNS/TCP/TLS outcome and why it stopped."""
    log = DATA / 'engine.log'
    if not log.exists():
        problem('the real engine wrote no engine.log')
        return
    text = log.read_text(encoding='utf-8', errors='replace')
    shutil.copy2(log, OUT / 'engine.log')
    lines = text.splitlines()
    note(f'engine.log: {len(lines)} lines; last: ' + ' | '.join(lines[-6:]))
    for needed in ('engine_started', '] stage', 'session_failed'):
        if needed not in text:
            problem(f'engine.log has no «{needed}»')
    stopped_before_network = 'code=OFFICIAL_' in text and 'tcp_' not in text
    if not stopped_before_network and not any(word in text for word in ('dns_ok', 'dns_error', 'tcp_ok', 'tcp_error')):
        problem('engine.log does not show the network outcome')
    if 'ivanov' in text:
        problem('engine.log has the typed login')
    if 'tcp_' in text and 'bounded_tcp_attempt' not in text:
        problem('the gateway was dialled without the re-dial of the macOS release (ConnectionResilience.json)')
    files = [item.name for item in DATA.glob('engine*.log')]
    if len(files) > 2:
        problem(f'more than two engine logs: {files}')
    if (DATA / 'Selective' / 'ConnectionDiagnostics').exists():
        problem('the Windows engine wrote the macOS per-connection trace files')


def type_login(login):
    front(MAIN)
    boxes = edit_boxes(MAIN, secret=False)
    if not boxes:
        problem('no login field in the main window')
        return
    boxes[0].click_input()
    press('^a{BACKSPACE}')
    type_text(login)


def real_engine():
    type_login('ivanov')
    shot('login-typed')
    check_main('login typed')
    click(MAIN, 'Подключить')
    started = time.time()
    seen = []
    for at in (2, 6, 15, 30, 60, 100):
        while time.time() - started < at:
            time.sleep(0.3)
        shot(f'real-engine-{at}s')
        check_main(f'real engine {at} s')
        texts = main_texts()
        seen.append(texts)
        if primary() == 'Подключить':
            break
    if primary() != 'Подключить':
        click(MAIN, 'Отменить вход')
        until(lambda: primary() == 'Подключить', '«Подключить» after cancel', 15)
        shot('real-engine-cancelled')
    note('real engine ended with: ' + json.dumps(main_texts()[:8], ensure_ascii=False))
    check_engine_log()


def use_fake_engine(mode):
    real = ENGINE / 'session.real.py'
    if not real.exists():
        shutil.copy2(ENGINE / 'session.py', real)
    shutil.copy2(Path(__file__).with_name('fake_gateway_engine.py'), ENGINE / 'session.py')
    (ENGINE / 'fake-mode.txt').write_text(mode, encoding='utf-8')
    (ENGINE / 'fake-replies.txt').unlink(missing_ok=True)


def silent_gateway():
    use_fake_engine('silent')
    click(MAIN, 'Подключить')
    time.sleep(8)
    shot('silent-gateway-8s')
    time.sleep(20)
    shot('silent-gateway-28s')
    check_main('silent gateway')
    if not has_text(MAIN, 'Шлюз не отвечает'):
        problem('a silent gateway is not shown as «Шлюз не отвечает»')
    click(MAIN, 'Отменить вход')
    until(lambda: primary() == 'Подключить', '«Подключить» after cancelling a silent gateway', 15)
    shot('silent-gateway-cancelled')


def sign_in():
    use_fake_engine('signin')
    type_login('ivanov')
    click(MAIN, 'Подключить')
    until(lambda: has_text(MAIN, 'Шлюз ждёт вашего ответа') and edit_boxes(MAIN, secret=True), 'the code question with a field', 30)
    shot('signin-code-asked')
    check_main('code asked')
    front(MAIN)
    boxes = edit_boxes(MAIN, secret=True)
    if not boxes:
        problem('no hidden-text field for the answer')
    else:
        boxes[0].click_input()
    type_text('123456')
    shot('signin-code-typed')
    check_main('code typed')
    press('{ENTER}')
    until(lambda: has_text(MAIN, 'Рабочий пароль'), 'the password question', 30)
    shot('signin-password-asked')
    check_main('password asked')
    front(MAIN)
    boxes = edit_boxes(MAIN, secret=True)
    if not boxes:
        problem('no hidden-text field for the answer')
    else:
        boxes[0].click_input()
    type_text('Pa ss"1')
    # Saved for the next sign-in, as most people do.
    click(MAIN, 'Сохранить пароль в диспетчере учётных данных Windows', 'CheckBox')
    shot('signin-password-typed')
    check_main('password typed')
    click(MAIN, 'Продолжить')
    until(lambda: primary() == 'Отключить рабочий туннель', 'the connected state', 40)
    time.sleep(2)
    shot('signin-connected')
    check_main('connected')
    replies = (ENGINE / 'fake-replies.txt').read_text(encoding='utf-8').splitlines() if (ENGINE / 'fake-replies.txt').exists() else []
    got = [json.loads(line) for line in replies]
    note(f'the gateway got {len(got)} answers')
    if got != ['ivanov', '123456', 'Pa ss"1']:
        problem('the gateway did not get exactly what was typed: ' + json.dumps(['*' if i else v for i, v in enumerate(got)], ensure_ascii=False) + f' ({len(got)} answers)')
    browser_through_tunnel('signin')
    disconnect('signin')
    check_main('disconnected')


def reopen_and_tray():
    close(MAIN)
    shot('window-closed-router-in-tray')
    os.startfile(str(START_MENU))
    window(MAIN, timeout=20)
    time.sleep(1.5)
    shot('reopened-from-start-menu')
    check_main('reopened')
    try:
        tray = desktop.window(class_name='Shell_TrayWnd')
        icons = [b for b in tray.wrapper_object().descendants(control_type='Button') if 'Router' in b.window_text() or 'Подключ' in b.window_text()]
        if not icons:
            overflow = [b for b in tray.wrapper_object().descendants(control_type='Button') if 'hidden' in b.window_text().lower() or 'скрыт' in b.window_text().lower()]
            if overflow:
                overflow[0].click_input()
                time.sleep(1.5)
                icons = [button for top in desktop.windows() for button in top.descendants(control_type='Button') if 'Router' in button.window_text()]
        if icons:
            note('tray icon: ' + icons[0].window_text())
            icons[0].click_input(button='right')
            time.sleep(1.5)
            shot('tray-menu')
            press('{ESC}')
        else:
            note('tray icon not found by UI Automation; see the pictures')
            shot('taskbar')
    except Exception as error:
        note('tray: ' + repr(error))


# --- What a person checks besides the windows: the browser, the tray, updates ---------

def registry(key, name):
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as opened:
            return winreg.QueryValueEx(opened, name)[0]
    except FileNotFoundError:
        return None


ORIGINAL_PROXY = registry(INTERNET, 'AutoConfigURL')


def router_running():
    out = subprocess.run(['tasklist', '/FI', 'IMAGENAME eq Router.exe', '/FO', 'CSV', '/NH'], capture_output=True, text=True, errors='replace').stdout
    return 'Router.exe' in out


def check_proxy_restored(step):
    until(lambda: registry(INTERNET, 'AutoConfigURL') == ORIGINAL_PROXY, f'the browser proxy setting put back ({step})', 15)
    current = registry(INTERNET, 'AutoConfigURL')
    note(f'{step}: browser proxy setting {current!r}')


def direct_opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def browser_through_tunnel(step):
    """While connected: Windows sends the work sites to Router, and a real browser opens one."""
    pac_url = registry(INTERNET, 'AutoConfigURL')
    note(f'{step}: browser proxy setting {pac_url!r}')
    if not pac_url or '127.0.0.1' not in pac_url:
        problem(f'{step}: Windows does not send browsers to Router while connected')
        return
    try:
        pac = direct_opener().open(pac_url, timeout=10).read().decode('utf-8', 'replace')
    except Exception as error:
        problem(f'{step}: the proxy script does not open: {error!r}')
        return
    match = re.search(r'PROXY 127\.0\.0\.1:(\d+)', pac)
    if not match or 'grafana.corp.example' not in pac and 'corp.example' not in pac:
        problem(f'{step}: the proxy script has no work sites')
        return
    proxy = urllib.request.build_opener(urllib.request.ProxyHandler({'http': f'http://127.0.0.1:{match.group(1)}'}))
    body = ''
    deadline = time.time() + 20
    while time.time() < deadline and 'Router tunnel OK' not in body:
        try:
            body = proxy.open('http://grafana.corp.example/', timeout=10).read().decode('utf-8', 'replace')
        except Exception as error:
            body = repr(error)
            time.sleep(1)
    note(f'{step}: grafana.corp.example through Router: {body[:120]!r}')
    if 'Router tunnel OK' not in body:
        problem(f'{step}: a work site does not open through the tunnel: {body[:200]}')
    if not EDGE.exists():
        note('Edge is not installed here')
        return
    profile = OUT / f'edge-profile-{step}'
    edge = subprocess.Popen([str(EDGE), '--no-first-run', '--no-default-browser-check', '--disable-sync',
                             f'--user-data-dir={profile}', '--new-window', 'http://grafana.corp.example/'])
    try:
        seen = until(lambda: any('Router tunnel OK' in w.window_text() for w in desktop.windows()),
                     'the work site in Edge', 40)
        time.sleep(2)
        shot(f'{step}-edge-work-site')
        if seen:
            note(f'{step}: Edge opened grafana.corp.example through the tunnel')
    finally:
        subprocess.run(['taskkill', '/PID', str(edge.pid), '/T', '/F'], capture_output=True)
        time.sleep(1)


def router_stopped_serving(step):
    try:
        urllib.request.build_opener(urllib.request.ProxyHandler({'http': 'http://127.0.0.1:1091'})).open('http://grafana.corp.example/', timeout=5)
        problem(f'{step}: Router still carries work traffic after disconnect')
    except Exception:
        pass


def code_then(password=None, remember=False):
    """Answers the code question and, when given, the password question."""
    until(lambda: has_text(MAIN, 'Шлюз ждёт вашего ответа') and edit_boxes(MAIN, secret=True), 'the code question with a field', 30)
    shot('code-asked')
    check_main('code asked')
    front(MAIN)
    boxes = edit_boxes(MAIN, secret=True)
    if boxes:
        boxes[0].click_input()
    type_text('123456')
    press('{ENTER}')
    if password is None:
        return
    until(lambda: has_text(MAIN, 'Рабочий пароль'), 'the password question', 30)
    front(MAIN)
    boxes = edit_boxes(MAIN, secret=True)
    if boxes:
        boxes[0].click_input()
    type_text(password)
    if remember:
        click(MAIN, 'Сохранить пароль в диспетчере учётных данных Windows', 'CheckBox')
    shot('password-typed')
    check_main('password typed')
    click(MAIN, 'Продолжить')


def replies():
    path = ENGINE / 'fake-replies.txt'
    return [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines()] if path.exists() else []


def connected(step):
    ok = until(lambda: primary() == 'Отключить рабочий туннель', f'the connected state ({step})', 40)
    time.sleep(2)
    shot(f'{step}-connected')
    check_main(step)
    return ok


def disconnect(step):
    click(MAIN, 'Отключить рабочий туннель')
    until(lambda: primary() == 'Подключить', f'«Подключить» after disconnect ({step})', 20)
    shot(f'{step}-disconnected')
    check_proxy_restored(step)
    router_stopped_serving(step)


def version_shown():
    return next((text for text in main_texts() if text.startswith('· v')), '?')


# --- Steps added after a person found what the first walkthrough missed ---------------

def sign_in_methods():
    """Both ways to sign in can be chosen, and the window keeps its buttons."""
    click(MAIN, 'Ключ доступа в браузере', 'RadioButton')
    time.sleep(1)
    shot('method-browser-key')
    check_main('browser key chosen')
    if not has_text(MAIN, 'Войти с кодом и паролем'):
        problem('the browser-key method does not offer «Войти с кодом и паролем»')
    click(MAIN, 'Код + пароль', 'RadioButton')
    time.sleep(1)
    shot('method-code-password')
    check_main('code and password chosen')
    if not edit_boxes(MAIN, secret=False):
        problem('no login field after going back to «Код + пароль»')


def gateway_refuses():
    """The gateway refuses the login and code: its reason is in the window and in the log."""
    use_fake_engine('rejected')
    click(MAIN, 'Подключить')
    code_then()
    until(lambda: has_text(MAIN, 'Шлюз отклонил вход'), 'the refusal', 20)
    time.sleep(1)
    shot('gateway-refused')
    check_main('gateway refused')
    if not has_text(MAIN, 'Ответ шлюза (код 101): «access denied wrong user name or password».'):
        problem('the window does not show what the gateway said')
    log = (DATA / 'router.log').read_text(encoding='utf-8', errors='replace')
    if 'Ответ шлюза (код 101)' not in log:
        problem('router.log does not have what the gateway said')
    if 'вопрос: Одноразовый код' not in log:
        problem('router.log does not say which question was on screen')
    if '123456' in log:
        problem('router.log has the typed code')


def gateway_wants_ipsec():
    """The gateway accepts only IPsec: said at once, before the login or the code is asked."""
    use_fake_engine('ipsec')
    click(MAIN, 'Подключить')
    until(lambda: has_text(MAIN, 'только через IPsec'), 'the IPsec notice', 20)
    time.sleep(1)
    shot('gateway-wants-ipsec')
    check_main('gateway wants IPsec')
    if edit_boxes(MAIN, secret=True):
        problem('a code field is shown although the gateway accepts only IPsec')
    replies = (ENGINE / 'fake-replies.txt')
    if replies.exists() and replies.read_text(encoding='utf-8').strip():
        problem('Router sent answers although the gateway accepts only IPsec')


def sign_in_over_ipsec():
    """The gateway accepts only IPsec and the module is installed: the same questions, then the tunnel.
    As on macOS (Sources/MenuComponents.swift), a password saved for SSL does not answer an
    IPsec question, so it is typed here."""
    use_fake_engine('ipsec_signin')
    click(MAIN, 'Подключить')
    if until(lambda: has_text(MAIN, 'Шлюз IPsec проверен'), 'the IPsec gateway check', 30):
        shot('ipsec-gateway-verified')
        check_main('IPsec gateway verified')
    code_then('Pa ss"1')
    if connected('ipsec'):
        got = replies()
        note(f'the gateway got {len(got)} answers over IPsec')
        if got != ['ivanov', '123456', 'Pa ss"1']:
            problem('over IPsec the gateway did not get exactly what was typed: '
                    + json.dumps(['*' if i else v for i, v in enumerate(got)], ensure_ascii=False))
    browser_through_tunnel('ipsec')
    disconnect('ipsec')


def sign_in_saved_password():
    """The password saved last time answers the gateway; only the code is typed."""
    use_fake_engine('signin')
    click(MAIN, 'Подключить')
    code_then()
    if connected('saved-password'):
        got = replies()
        note(f'the gateway got {len(got)} answers with the saved password')
        if got != ['ivanov', '123456', 'Pa ss"1']:
            problem('the saved password was not sent as saved: ' + json.dumps(['*' if i else v for i, v in enumerate(got)], ensure_ascii=False))
    browser_through_tunnel('saved-password')
    # Closing the window leaves the tunnel up; opening Router again shows it.
    close(MAIN)
    time.sleep(2)
    shot('connected-window-closed')
    if not router_running():
        problem('Router quit when its window was closed while connected')
    os.startfile(str(START_MENU))
    window(MAIN, timeout=20)
    time.sleep(1.5)
    shot('connected-reopened')
    if primary() != 'Отключить рабочий туннель':
        problem('the reopened window does not show the running tunnel')
    disconnect('saved-password')


def change_login():
    click(MAIN, 'Изменить')
    time.sleep(1)
    shot('login-change')
    boxes = edit_boxes(MAIN, secret=False)
    if not boxes:
        problem('«Изменить» shows no login field')
        return
    boxes[0].click_input()
    press('^a{BACKSPACE}')
    type_text('petrov')
    use_fake_engine('signin')
    click(MAIN, 'Подключить')
    until(lambda: has_text(MAIN, 'Шлюз ждёт вашего ответа'), 'the code question for the new login', 30)
    shot('login-changed-code-asked')
    got = replies()
    if got[:1] != ['petrov']:
        problem('the gateway did not get the changed login: ' + json.dumps(got[:1], ensure_ascii=False))
    click(MAIN, 'Отменить вход')
    until(lambda: primary() == 'Подключить', '«Подключить» after cancelling', 15)
    shot('login-change-cancelled')
    check_main('login change cancelled')


def forget_password():
    click(MAIN, 'Забыть пароль')
    time.sleep(1)
    shot('password-forgotten')
    note('after «Забыть пароль»: ' + json.dumps(main_texts()[:12], ensure_ascii=False))
    use_fake_engine('signin')
    if edit_boxes(MAIN, secret=False):
        type_login('ivanov')
    click(MAIN, 'Подключить')
    code_then('Pa ss"1')
    if connected('after-forget'):
        if len(replies()) != 3:
            problem('the gateway answers after «Забыть пароль» are wrong')
    disconnect('after-forget')


def tray_icon():
    """Router's icon next to the clock, as a person finds it (under ^ if Windows hid it)."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Control Panel\NotifyIconSettings') as root:
            for index in range(winreg.QueryInfoKey(root)[0]):
                name = winreg.EnumKey(root, index)
                with winreg.OpenKey(root, name, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as item:
                    try:
                        path = winreg.QueryValueEx(item, 'ExecutablePath')[0]
                    except FileNotFoundError:
                        continue
                    if path.lower().endswith('router.exe'):
                        winreg.SetValueEx(item, 'IsPromoted', 0, winreg.REG_DWORD, 1)
    except OSError:
        pass
    time.sleep(1)

    def router_buttons(top):
        return [b for b in top.descendants(control_type='Button') if shown(b) and ('Router' in b.window_text() or 'Подключ' in b.window_text() or 'Отключ' in b.window_text())]

    for top in desktop.windows(class_name='Shell_TrayWnd'):
        found = router_buttons(top)
        if found:
            return found[0]
    for top in desktop.windows(class_name='Shell_TrayWnd'):
        for button in top.descendants(control_type='Button'):
            label = button.window_text().lower()
            if 'hidden' in label or 'скрыт' in label or 'show more' in label:
                button.click_input()
                time.sleep(1.5)
                for popup in desktop.windows():
                    found = router_buttons(popup)
                    if found:
                        return found[0]
    return None


def menu_item(name, timeout=5):
    deadline = time.time() + timeout
    while time.time() < deadline:
        for top in desktop.windows():
            try:
                for item in top.descendants(control_type='MenuItem'):
                    if item.window_text() == name and shown(item):
                        return item
            except Exception:
                continue
        time.sleep(0.3)
    return None


def tray_menu(*path, picture=None):
    icon = tray_icon()
    if icon is None:
        shot('tray-icon-missing')
        problem('Router\'s icon is not next to the clock')
        return False
    icon.click_input(button='right')
    time.sleep(1.5)
    if picture:
        shot(picture)
    for name in path:
        item = menu_item(name)
        if item is None:
            shot('tray-menu-missing-' + name)
            problem(f'the tray menu has no «{name}»')
            press('{ESC}{ESC}')
            return False
        # The icon's tooltip can lie over the right part of the menu: click near the left edge.
        box = item.rectangle()
        item.click_input(coords=(24, box.height() // 2))
        note('tray menu: «' + name + '»')
        time.sleep(1.2)
    return True


def tray():
    close(MAIN)
    icon = tray_icon()
    if icon is None:
        shot('tray-icon-missing')
        problem('Router\'s icon is not next to the clock')
        return
    note('tray icon: ' + icon.window_text())
    icon.click_input()
    if until(lambda: app_window(MAIN).exists(timeout=0.2), 'the window after clicking the tray icon', 10):
        shot('tray-left-click-opens-window')
    close(MAIN)
    tray_menu(picture='tray-menu')
    for name in ('Открыть Router', 'Доступы…', 'Диагностика', 'Обслуживание', 'Завершить', 'Звук при подключении'):
        if menu_item(name, 1) is None:
            problem(f'the tray menu has no «{name}»')
    press('{ESC}')
    time.sleep(0.5)
    if tray_menu('Открыть Router'):
        window(MAIN)
        shot('tray-open-router')
        close(MAIN)
    if tray_menu('Доступы…'):
        window(ACCESS)
        time.sleep(1)
        shot('tray-access')
        close(ACCESS)
    if tray_menu('Диагностика', 'Окно диагностики…'):
        window(DIAGNOSTICS)
        time.sleep(1)
        shot('tray-diagnostics')
        close(DIAGNOSTICS)
    if tray_menu('Диагностика', 'Сохранить и открыть логи…'):
        save_report('tray')
        close(DIAGNOSTICS)
    if tray_menu('Звук при подключении'):
        tray_menu(picture='tray-sound-toggled')
        press('{ESC}')
        tray_menu('Звук при подключении')
    if tray_menu('Обслуживание', 'Запускать при входе в Windows'):
        value = registry(RUN, 'Corporate VPN Router')
        note(f'autostart value: {value!r}')
        if not value or 'Router.exe' not in value or '--login' not in value:
            problem('«Запускать при входе в Windows» did not turn autostart on')
        tray_menu('Обслуживание', picture='tray-autostart-on')
        press('{ESC}{ESC}')
        login_command = value
    else:
        login_command = None
    if tray_menu('Завершить'):
        confirm_dialog('Отключить и выйти', 3)
        if not until(lambda: not router_running(), 'Router to quit from the tray menu', 15):
            shot('tray-quit-failed')
        else:
            shot('tray-quit')
        check_proxy_restored('quit from tray')
    # What happens at the next Windows sign-in: Router starts quietly in the tray.
    if login_command:
        subprocess.Popen(login_command)
        until(router_running, 'Router started at sign-in', 20)
        time.sleep(5)
        shot('started-at-sign-in')
        if app_window(MAIN).exists(timeout=1):
            problem('Router started at sign-in shows its window instead of staying in the tray')
        if tray_icon() is None:
            problem('Router started at sign-in has no tray icon')
        if tray_menu('Обслуживание', 'Запускать при входе в Windows'):
            if registry(RUN, 'Corporate VPN Router'):
                problem('autostart stayed on after turning it off')
    else:
        subprocess.Popen([str(APP / 'Router.exe')])
    os.startfile(str(START_MENU))
    window(MAIN, timeout=20)
    time.sleep(1.5)
    shot('reopened-after-tray')
    check_main('reopened after tray')


def reinstall_over_connected():
    """The same Setup run again while Router is connected in the tray."""
    use_fake_engine('signin')
    click(MAIN, 'Подключить')
    code_then()
    connected('before-reinstall')
    close(MAIN)
    if run_setup(SETUP, 'reinstall'):
        window(MAIN, timeout=60)
        time.sleep(2)
        shot('reinstalled')
        check_main('reinstalled')
        check_proxy_restored('reinstall')
        log = (DATA / 'router.log').read_text(encoding='utf-8', errors='replace')
        if 'closed by Setup' not in log:
            problem('Setup did not ask the running Router to close')


def uninstall_dialogs(label, timeout=90):
    """Clicks through the uninstaller's questions; returns when it is done."""
    deadline = time.time() + timeout
    answered = set()
    while time.time() < deadline:
        time.sleep(1)
        error, texts = setup_problem_dialog()
        if error is not None:
            shot(f'{label}-error')
            problem(f'{label}: the uninstaller stopped with an error: {texts[:300]}')
            return False
        for top in desktop.windows():
            title = top.window_text()
            if not title.startswith(('Деинсталляция', 'Удаление')):
                continue
            for button in top.descendants(control_type='Button'):
                # Windows names these buttons in its own language: «Да» or «Yes».
                name = button.window_text()
                if name in ('Да', 'Yes', 'ОК', 'OK') and shown(button):
                    shot(f'{label}-{len(answered) + 1}')
                    button.click_input()
                    answered.add(name)
                    note(f'{label}: «{name}»')
                    time.sleep(1)
                    break
        if 'ОК' in answered or 'OK' in answered:
            return True
    problem(f'{label}: the uninstaller did not finish within {timeout} s')
    shot(f'{label}-stuck')
    return False


def check_uninstalled(label):
    until(lambda: not (APP / 'Router.exe').exists(), f'Router.exe removed ({label})', 30)
    if router_running():
        problem(f'{label}: Router is still running after removal')
    if START_MENU.exists():
        problem(f'{label}: the Start menu item is still there')
    if registry(RUN, 'Corporate VPN Router'):
        problem(f'{label}: autostart is still on')
    check_proxy_restored(label)
    if not (DATA / 'work-sites.json').exists():
        problem(f'{label}: the user\'s access list was deleted')


def uninstall_from_tray():
    close(MAIN)
    if not tray_menu('Обслуживание', 'Удалить Router…'):
        return
    for _ in range(20):
        buttons = [b for top in desktop.windows() for b in top.descendants(control_type='Button') if b.window_text() == 'Удалить' and shown(b)]
        if buttons:
            shot('uninstall-confirm')
            buttons[0].click_input()
            break
        time.sleep(0.5)
    else:
        problem('«Удалить Router…» asked nothing')
        return
    uninstall_dialogs('uninstall-from-tray')
    check_uninstalled('uninstall from tray')
    shot('uninstalled')


def previous_version_connected():
    """The release the user has now: installed, signed in and left connected in the tray."""
    if PREVIOUS is None:
        note('no previous release given')
        return
    if not run_setup(PREVIOUS, 'previous'):
        return
    window(MAIN, timeout=60)
    time.sleep(2)
    shot('previous-version')
    note('previous version shows ' + version_shown())
    use_fake_engine('signin')
    if edit_boxes(MAIN, secret=False):
        type_login('ivanov')
    click(MAIN, 'Подключить')
    code_then('Pa ss"1')
    connected('previous-version')
    close(MAIN)


def update_over_previous():
    """Setup of this build over the connected previous release, as the user ran it."""
    if PREVIOUS is None:
        return
    if not run_setup(SETUP, 'update'):
        return
    window(MAIN, timeout=60)
    time.sleep(2)
    in_front('after update')
    time.sleep(2)
    shot('updated')
    check_main('updated')
    shown_version = version_shown()
    note('after the update the window shows ' + shown_version)
    expected = re.search(r'CorporateVPNRouter-(.+)-Setup', SETUP.name)
    if expected and expected.group(1) not in shown_version:
        problem(f'after the update Router shows {shown_version}, not {expected.group(1)}')
    check_proxy_restored('update')
    click(MAIN, 'Доступы…')
    window(ACCESS)
    time.sleep(1.5)
    shot('updated-access')
    if not table_rows():
        problem('the access list is empty after the update')
    close(ACCESS)
    use_fake_engine('signin')
    click(MAIN, 'Подключить')
    code_then('Pa ss"1')
    connected('after-update')
    browser_through_tunnel('after-update')
    disconnect('after-update')


def uninstall_while_running():
    """«Параметры → Приложения → Удалить» while Router runs in the tray."""
    close(MAIN)
    uninstaller = APP / 'unins000.exe'
    if not uninstaller.exists():
        problem('unins000.exe is missing')
        return
    subprocess.Popen([str(uninstaller)])
    uninstall_dialogs('uninstall-running')
    check_uninstalled('uninstall while running')
    shot('uninstalled-while-running')


def confirm_dialog(button_name, timeout=5):
    """Router's own confirmation (TaskDialog): clicks the named button if it is shown."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        for top in desktop.windows(class_name='#32770'):
            for button in top.descendants(control_type='Button'):
                if button.window_text() == button_name and shown(button):
                    shot('confirm-' + button_name)
                    button.click_input()
                    note(f'confirmed «{button_name}»')
                    time.sleep(1)
                    return True
        time.sleep(0.3)
    return False


def recover():
    """After a failed step: back to a disconnected, visible Router so the next step is fair."""
    try:
        for top in desktop.windows(class_name='#32770'):
            if top.window_text() == MAIN:
                top.close()
        if not router_running() and (APP / 'Router.exe').exists():
            subprocess.Popen([str(APP / 'Router.exe')])
            time.sleep(3)
        if (APP / 'Router.exe').exists():
            os.startfile(str(START_MENU))
            window(MAIN, timeout=15)
            if primary() in ('Отменить вход', 'Отключить рабочий туннель'):
                click(MAIN, primary())
                until(lambda: primary() == 'Подключить', '«Подключить» while recovering', 20)
        note('recovered')
    except Exception as error:
        note('recover failed ' + repr(error))


def write_rules(path):
    def rule(domain, scope='exact', alias=None, tcp=None):
        item = {'domain': domain, 'scope': scope, 'tcp': tcp or '*'}
        if alias:
            item['alias'] = alias
        return item
    profile = {
        'version': 2,
        'sites': [
            rule('corp.example', 'tree'), rule('owa.example', 'tree'), rule('superset.corp.example'),
            rule('master1.corp.example', alias='master1'), rule('admin.testrwa.example', 'tree'),
            rule('testrwa.example'), rule('log1.corp.example', alias='log1'),
            rule('kafka.corp.example', tcp=[9092]), rule('pg.corp.example', tcp=[5432], alias='pg'),
            rule('git.corp.example', tcp=[22, 443], alias='git'), rule('grafana.corp.example'),
            rule('jira.example'), rule('wiki.example'), rule('k8s.corp.example', tcp=[6443]),
            rule('redis.corp.example', tcp=[6379]), rule('db2.corp.example', alias='db'),
        ],
        'beforeLogin': ['idp.example', 'mypc.example', 'my.example'],
        'ports': [443],
    }
    path.write_text(json.dumps(profile, ensure_ascii=False, indent=2), encoding='utf-8')
    return path


def main():
    # Where a file sent from the Mac lands, with a Cyrillic name as on the user's PC.
    downloads = Path(os.environ['USERPROFILE']) / 'Downloads'
    downloads.mkdir(exist_ok=True)
    rules = write_rules(downloads / 'Router-мой-набор.json')
    steps = [install, first_window, sign_in_methods, access_by_hand, lambda: access_import(rules),
             access_save_and_reopen, diagnostics, real_engine, silent_gateway, sign_in,
             gateway_refuses, gateway_wants_ipsec, sign_in_saved_password, sign_in_over_ipsec, change_login, tray, reinstall_over_connected, forget_password,
             uninstall_from_tray, previous_version_connected, update_over_previous, uninstall_while_running]
    for step in steps:
        name = getattr(step, '__name__', 'step')
        note('--- ' + name)
        try:
            step()
        except Exception:
            problem(name + ' crashed:\n' + traceback.format_exc())
            try:
                shot('crash-' + name)
            except Exception:
                pass
            recover()
    events = subprocess.run(
        ['powershell', '-NoProfile', '-Command',
         "Get-WinEvent -FilterHashtable @{LogName='Application'; StartTime=(Get-Date).AddHours(-1)} -ErrorAction SilentlyContinue | "
         "Where-Object { $_.ProviderName -in '.NET Runtime','Application Error','Windows Error Reporting' } | "
         "Format-List TimeCreated,ProviderName,Id,Message | Out-String -Width 400"],
        capture_output=True, text=True, encoding='utf-8', errors='replace')
    (OUT / 'windows-errors.txt').write_text(events.stdout + events.stderr, encoding='utf-8')
    if 'Router' in events.stdout:
        problem('Windows recorded a Router crash, see windows-errors.txt')
    log = Path(os.environ['LOCALAPPDATA']) / 'Corporate VPN Router' / 'router.log'
    if log.exists():
        shutil.copy2(log, OUT / 'router.log')
        for line in log.read_text(encoding='utf-8', errors='replace').splitlines():
            if ' crash: ' in line:
                problem('Router logged a crash: ' + line[:300])
    (OUT / 'problems.txt').write_text('\n'.join(problems) + '\n', encoding='utf-8')
    note(f'{len(problems)} problems')
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
