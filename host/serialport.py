"""Последовательный порт: pyserial, Win32 ctypes или termios; без обязательных внешних пакетов."""
import os
import sys
import time



class PortInfo:
    def __init__(self, port, vid=None, pid=None, desc='', active=True):
        self.port, self.vid, self.pid, self.desc, self.active = port, vid, pid, desc, active

    def __repr__(self):
        v = '%04X:%04X' % (self.vid, self.pid) if self.vid is not None else '----:----'
        return '%-7s %s %s%s' % (self.port, v, self.desc, '' if self.active else ' (нет в системе)')


# ---------------------------------------------------------------- перечисление портов
def _list_ports_winreg():
    import winreg
    active = set()
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'HARDWARE\DEVICEMAP\SERIALCOMM') as k:
            i = 0
            while True:
                try:
                    _, val, _ = winreg.EnumValue(k, i)
                except OSError:
                    break
                active.add(str(val).upper())
                i += 1
    except OSError:
        pass
    found = {}
    try:
        usb = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Enum\USB')
    except OSError:
        usb = None
    if usb:
        with usb:
            i = 0
            while True:
                try:
                    dev = winreg.EnumKey(usb, i)
                except OSError:
                    break
                i += 1
                u = dev.upper()
                if not u.startswith('VID_') or '&PID_' not in u:
                    continue
                try:
                    vid = int(u[4:8], 16)
                    pid = int(u[u.index('&PID_') + 5:u.index('&PID_') + 9], 16)
                except ValueError:
                    continue
                with winreg.OpenKey(usb, dev) as dk:
                    j = 0
                    while True:
                        try:
                            inst = winreg.EnumKey(dk, j)
                        except OSError:
                            break
                        j += 1
                        try:
                            with winreg.OpenKey(dk, inst + r'\Device Parameters') as pk:
                                port = str(winreg.QueryValueEx(pk, 'PortName')[0]).upper()
                        except OSError:
                            continue
                        desc = ''
                        try:
                            with winreg.OpenKey(dk, inst) as ik:
                                desc = str(winreg.QueryValueEx(ik, 'FriendlyName')[0])
                        except OSError:
                            pass
                        if port.startswith('COM'):
                            pi = PortInfo(port, vid, pid, desc, port in active)
                            if port not in found or pi.active:
                                found[port] = pi
    for p in active:
        if p not in found:
            found[p] = PortInfo(p, None, None, '', True)
    return sorted(found.values(), key=lambda p: (not p.active, int(p.port[3:]) if p.port[3:].isdigit() else 999))


def _list_ports_sysfs():
    res = []
    base = '/sys/class/tty'
    if not os.path.isdir(base):
        return res
    for n in sorted(os.listdir(base)):
        if not (n.startswith('ttyACM') or n.startswith('ttyUSB')):
            continue
        d = os.path.realpath(os.path.join(base, n, 'device'))
        vid = pid = None
        for up in (d, os.path.dirname(d)):
            try:
                vid = int(open(os.path.join(up, 'idVendor')).read(), 16)
                pid = int(open(os.path.join(up, 'idProduct')).read(), 16)
                break
            except OSError:
                continue
        res.append(PortInfo('/dev/' + n, vid, pid, ''))
    return res


def list_ports():
    try:
        from serial.tools import list_ports as lp   # pyserial, если установлен
        return [PortInfo(p.device, p.vid, p.pid, p.description or '') for p in lp.comports()]
    except ImportError:
        pass
    if sys.platform == 'win32':
        return _list_ports_winreg()
    return _list_ports_sysfs()


# ---------------------------------------------------------------- открытие порта
class _PySerial:
    def __init__(self, name, baud):
        import serial
        self.s = serial.Serial(name, baud, timeout=0, dsrdtr=False, rtscts=False)
        self.s.dtr = True
        self.s.rts = True

    def write(self, b):
        self.s.write(b)
        self.s.flush()

    def read(self, n=4096, timeout=0.1):
        self.s.timeout = timeout
        b = self.s.read(1)
        if b:
            self.s.timeout = 0
            b += self.s.read(n - 1)
        return b

    def flush_input(self):
        self.s.reset_input_buffer()

    def close(self):
        self.s.close()


class _Win32:
    def __init__(self, name, baud):
        import ctypes
        from ctypes import wintypes as W
        self.ct, self.W = ctypes, W
        k = ctypes.WinDLL('kernel32', use_last_error=True)
        self.k = k
        k.CreateFileW.restype = W.HANDLE
        k.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, W.LPVOID, W.DWORD, W.DWORD, W.HANDLE]
        k.ReadFile.argtypes = [W.HANDLE, W.LPVOID, W.DWORD, ctypes.POINTER(W.DWORD), W.LPVOID]
        k.WriteFile.argtypes = [W.HANDLE, W.LPCVOID, W.DWORD, ctypes.POINTER(W.DWORD), W.LPVOID]
        k.CloseHandle.argtypes = [W.HANDLE]
        k.GetCommState.argtypes = [W.HANDLE, ctypes.c_void_p]
        k.SetCommState.argtypes = [W.HANDLE, ctypes.c_void_p]
        k.SetCommTimeouts.argtypes = [W.HANDLE, ctypes.c_void_p]
        k.PurgeComm.argtypes = [W.HANDLE, W.DWORD]
        path = name if name.startswith('\\\\.\\') else '\\\\.\\' + name
        h = k.CreateFileW(path, 0xC0000000, 0, None, 3, 0, None)   # GENERIC_READ|WRITE, OPEN_EXISTING
        if h in (None, W.HANDLE(-1).value):
            raise OSError('не открыть %s: ошибка Win32 %d' % (name, ctypes.get_last_error()))
        self.h = h
        dcb = _dcb_type(ctypes, W)()
        dcb.DCBlength = ctypes.sizeof(dcb)
        if not k.GetCommState(h, ctypes.byref(dcb)):
            self.close()
            raise OSError('GetCommState %s: %d' % (name, ctypes.get_last_error()))
        dcb.BaudRate = baud
        dcb.flags = 1 | (1 << 4) | (1 << 12)       # fBinary, DTR_CONTROL_ENABLE, RTS_CONTROL_ENABLE
        dcb.ByteSize, dcb.Parity, dcb.StopBits = 8, 0, 0
        if not k.SetCommState(h, ctypes.byref(dcb)):
            self.close()
            raise OSError('SetCommState %s: %d' % (name, ctypes.get_last_error()))
        self._timeouts = None
        self._set_timeout(100)

    def _set_timeout(self, ms):
        if self._timeouts == ms:
            return
        ct, W = self.ct, self.W

        class CT(ct.Structure):
            _fields_ = [('a', W.DWORD), ('b', W.DWORD), ('c', W.DWORD), ('d', W.DWORD), ('e', W.DWORD)]
        t = CT(0xFFFFFFFF, 0xFFFFFFFF, max(1, ms), 0, 2000)     # вернуть сразу, если есть байты; иначе ждать ms
        self.k.SetCommTimeouts(self.h, ct.byref(t))
        self._timeouts = ms

    def write(self, b):
        ct, W = self.ct, self.W
        n = W.DWORD(0)
        buf = ct.create_string_buffer(bytes(b), len(b))
        if not self.k.WriteFile(self.h, buf, len(b), ct.byref(n), None) or n.value != len(b):
            raise OSError('WriteFile: %d' % ct.get_last_error())

    def read(self, n=4096, timeout=0.1):
        ct, W = self.ct, self.W
        self._set_timeout(int(timeout * 1000))
        buf = ct.create_string_buffer(n)
        got = W.DWORD(0)
        if not self.k.ReadFile(self.h, buf, n, ct.byref(got), None):
            raise OSError('ReadFile: %d' % ct.get_last_error())
        return buf.raw[:got.value]

    def flush_input(self):
        self.k.PurgeComm(self.h, 0x0008 | 0x0002)          # PURGE_RXCLEAR | PURGE_RXABORT

    def close(self):
        if getattr(self, 'h', None):
            self.k.CloseHandle(self.h)
            self.h = None


def _dcb_type(ctypes, W):
    class DCB(ctypes.Structure):
        _fields_ = [('DCBlength', W.DWORD), ('BaudRate', W.DWORD), ('flags', W.DWORD), ('wReserved', W.WORD),
                    ('XonLim', W.WORD), ('XoffLim', W.WORD), ('ByteSize', ctypes.c_ubyte), ('Parity', ctypes.c_ubyte),
                    ('StopBits', ctypes.c_ubyte), ('XonChar', ctypes.c_char), ('XoffChar', ctypes.c_char),
                    ('ErrorChar', ctypes.c_char), ('EofChar', ctypes.c_char), ('EvtChar', ctypes.c_char),
                    ('wReserved1', W.WORD)]
    return DCB


class _Posix:
    def __init__(self, name, baud):
        import termios
        import tty
        self.fd = os.open(name, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        tty.setraw(self.fd)
        a = termios.tcgetattr(self.fd)
        sp = getattr(termios, 'B%d' % baud, termios.B115200)
        a[4] = a[5] = sp
        termios.tcsetattr(self.fd, termios.TCSANOW, a)

    def write(self, b):
        import select
        view = memoryview(bytes(b))
        while view:
            select.select([], [self.fd], [], 2)
            n = os.write(self.fd, view)
            view = view[n:]

    def read(self, n=4096, timeout=0.1):
        import select
        r, _, _ = select.select([self.fd], [], [], timeout)
        if not r:
            return b''
        try:
            return os.read(self.fd, n)
        except BlockingIOError:
            return b''

    def flush_input(self):
        import termios
        termios.tcflush(self.fd, termios.TCIFLUSH)

    def close(self):
        os.close(self.fd)


def backend_name():
    try:
        import serial  # noqa: F401
        return 'pyserial'
    except ImportError:
        return 'win32-ctypes' if sys.platform == 'win32' else 'termios'


def open_port(name, baud=115200):
    try:
        import serial  # noqa: F401
        return _PySerial(name, baud)
    except ImportError:
        pass
    if sys.platform == 'win32':
        return _Win32(name, baud)
    return _Posix(name, baud)
