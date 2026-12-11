"""Один файл по TCP между ПК и NC в RT-11 / nc в FUZIX. Без внешних пакетов Python."""
import argparse
import hashlib
from pathlib import Path
import socket
import sys


def transfer(args):
    path = args.file.resolve()
    if args.mode == 'send' and not path.is_file():
        raise ValueError('Файл для отправки не найден')
    partial = path.with_name(path.name + '.part')
    if args.mode == 'receive' and (path.exists() or partial.exists()):
        raise ValueError('Файл или .part уже существует; выберите новое имя')
    with socket.socket() as server:
        server.bind((args.bind, args.port))
        server.listen(1)
        server.settimeout(args.timeout)
        print('Ожидание %s:%d' % server.getsockname(), flush=True)
        conn, peer = server.accept()
        with conn:
            conn.settimeout(args.timeout)
            sha = hashlib.sha256()
            count = 0
            if args.mode == 'send':
                if sys.platform == 'win32':
                    # Windows: sendall должен дождаться ACK, прежде чем SHUT_WR
                    # добавит FIN. Иначе FIN+1 байт в zero-window probe W5500
                    # подтверждает без помещения байта в RX (живой тест 65537).
                    # SO_SNDBUF=0 отключает раннее завершение send через буфер ОС.
                    # Winsock требует также свой таймаут для такого send.
                    conn.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, max(1, int(args.timeout * 1000)))
                    conn.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 0)
                with path.open('rb') as src:
                    while block := src.read(16384):
                        conn.sendall(block)
                        sha.update(block)
                        count += len(block)
                conn.shutdown(socket.SHUT_WR)
                # Даём клиенту дочитать поток и закрыть соединение.
                while conn.recv(1024):
                    pass
            else:
                with partial.open('xb') as dst:
                    while count < args.size:
                        block = conn.recv(min(16384, args.size - count))
                        if not block:
                            break
                        count += len(block)
                        dst.write(block)
                        sha.update(block)
                if count != args.size:
                    raise ValueError('Получено %d из %d байт; сохранён .part' % (count, args.size))
                if args.sha256 and sha.hexdigest() != args.sha256.lower():
                    raise ValueError('SHA-256 не совпал; сохранён .part')
                # Создаём конечное имя без перезаписи уже существующего файла.
                import os
                if os.name == 'nt':
                    os.rename(partial, path)
                else:
                    os.link(partial, path)
                    partial.unlink()
            print('%s: %d байт; SHA-256 %s' % (args.mode, count, sha.hexdigest()))
            if args.mode == 'send':
                print('На принимающей машине проверьте размер сохранённого файла.')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('mode', choices=('send', 'receive'))
    ap.add_argument('file', type=Path)
    ap.add_argument('--bind', default='127.0.0.1', help='IPv4 интерфейса ПК; по умолчанию только localhost')
    ap.add_argument('--port', type=int, default=8000)
    ap.add_argument('--timeout', type=float, default=120, help='таймаут ожидания и простоя, секунды')
    ap.add_argument('--size', type=int, help='точный размер принимаемого файла, байты')
    ap.add_argument('--sha256', help='ожидаемый SHA-256 принимаемого файла, если известен')
    args = ap.parse_args()
    if args.mode == 'receive' and (args.size is None or args.size < 0):
        ap.error('Для receive нужен --size с точным размером файла')
    if args.mode == 'send' and (args.size is not None or args.sha256):
        ap.error('--size и --sha256 применяются к receive')
    if not 0 < args.port < 65536 or args.timeout <= 0:
        ap.error('Некорректный порт или таймаут')
    if args.sha256 and (len(args.sha256) != 64 or any(c not in '0123456789abcdefABCDEF' for c in args.sha256)):
        ap.error('SHA-256: 64 шестнадцатеричных цифры')
    transfer(args)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
