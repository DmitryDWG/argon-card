"""Диагностика Argon по USB CDC; Python 3, Windows/Linux."""
import argparse
from pathlib import Path
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import serialport


def command(port, line, timeout=5):
    port.write(line.encode('ascii') + b'\n')
    end = time.monotonic() + timeout
    buf = b''
    while time.monotonic() < end:
        buf += port.read(4096, 0.05)
        while b'\n' in buf:
            row, buf = buf.split(b'\n', 1)
            row = row.decode('utf-8', 'replace').strip()
            if row.startswith('OK'):
                return row[2:].strip()
            if row.startswith('ERR'):
                raise RuntimeError(row)
    raise RuntimeError('Нет ответа карты; проверьте порт и подключение')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--port', help='COM7 или /dev/ttyACM0; иначе поиск USB 2E8A:0009')
    ap.add_argument('command', choices=('ver', 'status', 'regs', 'ym', 'pcm', 'rply', 'ior', 'net', 'netstat', 'reset', 'bootsel'))
    ap.add_argument('args', nargs='*', help='net: dhcp | save | ip IP MASK GW DNS; netstat: сокет 0..3')
    a = ap.parse_args()
    if a.args and not (
            a.command == 'net' and (a.args in (['dhcp'], ['save']) or len(a.args) == 5 and a.args[0] == 'ip') or
            a.command == 'netstat' and len(a.args) == 1 and a.args[0] in ('0', '1', '2', '3')):
        ap.error('Допустимо: net, net dhcp, net save, net ip IP MASK GW DNS, netstat [0..3]')
    if a.args and a.args[0] == 'ip':
        from ipaddress import IPv4Address
        for value in a.args[1:]:
            IPv4Address(value)
    name = a.port
    if not name:
        ports = [p.port for p in serialport.list_ports()
                 if p.active and (p.vid, p.pid) == (0x2E8A, 0x0009)]
        if len(ports) != 1:
            ap.error('Нужна одна подключённая Argon либо явный --port')
        name = ports[0]
    port = serialport.open_port(name)
    try:
        port.write(b'\x03\n')
        time.sleep(0.1)
        port.flush_input()
        if a.command == 'bootsel':
            # Загрузчик отключает CDC сразу, текстового ответа прошивка не выдаёт.
            port.write(b'bootsel\n')
            print('Команда BOOTSEL отправлена; дождитесь диска загрузчика RP2350.')
            return
        print(command(port, ' '.join([a.command] + a.args)))
    finally:
        try:
            port.close()
        except OSError:
            if a.command != 'bootsel':
                raise


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError) as exc:
        sys.exit(str(exc))
