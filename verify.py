"""Проверка автономного комплекта Argon: SHA-256, UF2 и CRC банков. Без внешних пакетов."""
import hashlib
from pathlib import Path
import struct
import sys
import zlib


def uf2(path, family, base, limit):
    raw = path.read_bytes()
    if not raw or len(raw) % 512:
        raise ValueError(f'{path.name}: неверный размер UF2')
    count = len(raw) // 512
    payload = bytearray()
    for i in range(count):
        b = raw[i * 512:(i + 1) * 512]
        magic0, magic1, flags, addr, size, no, total, fam = struct.unpack_from('<8I', b)
        end, = struct.unpack_from('<I', b, 508)
        if (magic0, magic1, flags, size, no, total, fam, end) != (
                0x0A324655, 0x9E5D5157, 0x2000, 256, i, count, family, 0x0AB16F30):
            raise ValueError(f'{path.name}: неверные поля блока {i}')
        if addr != base + i * 256 or addr + size > limit:
            raise ValueError(f'{path.name}: неверный адрес блока {i}: {addr:#x}')
        payload.extend(b[32:32 + size])
    return bytes(payload)


def check_firmware(root):
    checks = []
    fw = uf2(root / 'firmware/argon.uf2', 0xE48BFF59, 0x10000000, 0x10400000)
    if b'ARGON 0.6 (2026-12-10)' not in fw:
        raise ValueError('В UF2 нет ожидаемой версии ARGON 0.6')
    checks.append('UF2 Argon 0.6: заголовки, семейство Arm Secure, непрерывные адреса до области банка — OK')
    for name in ('bank_gus.uf2', 'bank_timgm6mb.uf2'):
        bank = uf2(root / 'firmware' / name, 0xE48BFF58, 0x10400000, 0x10FFF000)
        if bank[:8] != b'T16BANK1':
            raise ValueError(f'{name}: нет заголовка банка')
        n, crc = struct.unpack_from('<II', bank, 8)
        sf2 = bank[256:256 + n]
        if len(sf2) != n or zlib.crc32(sf2) != crc or sf2[:4] != b'RIFF' or sf2[8:12] != b'sfbk':
            raise ValueError(f'{name}: размер/SF2/CRC не совпадают')
        title = bank[16:64].split(b'\0')[0].decode('latin-1')
        checks.append(f'{name}: UF2 data, SF2 {n} байт, CRC {crc:08X}, имя {title} — OK')
    return checks


def verify(root):
    rows = (root / 'MANIFEST.tsv').read_text(encoding='utf-8').splitlines()
    seen = set()
    for line in rows[1:]:
        sha, size, name, origin = line.split('\t')
        p = (root / name).resolve()
        if not p.is_relative_to(root.resolve()) or name in seen:
            raise ValueError(f'Неверный путь/дубликат: {name}')
        seen.add(name)
        raw = p.read_bytes()
        if len(raw) != int(size) or hashlib.sha256(raw).hexdigest() != sha:
            raise ValueError(f'Контрольная сумма/размер не совпадают: {name}')
    extra = {p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file() and '.git' not in p.relative_to(root).parts} - seen - {'MANIFEST.tsv'}
    if extra:
        raise ValueError('Файлы вне манифеста: ' + ', '.join(sorted(extra)))
    return [f'SHA-256 и размеры: {len(seen)} файлов — OK'] + check_firmware(root)


if __name__ == '__main__':
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8')
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent
    try:
        print('\n'.join(verify(root)))
    except (OSError, ValueError) as e:
        print(f'ОШИБКА: {e}', file=sys.stderr)
        sys.exit(1)
