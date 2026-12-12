import sys

ALGORITHMS = {0: 'reserved', 1: 'RSAMD5', 2: 'DH', 3: 'DSA', 4: 'ECC', 5: 'RSASHA1', 7: 'RSASHA1-NSEC3-SHA1', 252: 'INDIRECT', 253: 'PRIVATEDNS', 254: 'PRIVATEOID', 255: 'reserved'}
MNEMONICS = {name: number for number, name in ALGORITHMS.items() if name != 'reserved'}
DIGESTS = {1: 'SHA-1', 2: 'SHA-256', 3: 'GOST-R-34.11-94', 4: 'SHA-384', 5: 'GOST-R-34.11-2012', 6: 'SM3'}


def number(token, limit, width):
    if not 1 <= len(token) <= width or any(c not in '0123456789' for c in token):
        return None
    value = int(token)
    return value if value <= limit else None


def ascii_upper(token):
    return ''.join(chr(ord(c) - 32) if 'a' <= c <= 'z' else c for c in token)


def take_token(line):
    line = line.lstrip(' \t')
    end = 0
    while end < len(line) and line[end] not in ' \t':
        end += 1
    return line[:end], line[end:]


def error(code):
    return (1, 'error ' + code + '\n', '')


def evaluate_bytes(data):
    if len(data) > 2048:
        return error('too-large')
    if b'\0' in data:
        return error('bad-encoding')
    try:
        line = data.decode('utf-8')
    except UnicodeDecodeError:
        return error('bad-encoding')
    if line.endswith('\r\n'):
        line = line[:-2]
    elif line.endswith(('\r', '\n')):
        line = line[:-1]
    if '\r' in line or '\n' in line:
        return error('extra-line')
    token, line = take_token(line)
    if ascii_upper(token) == 'DS':
        token, line = take_token(line)
    key = number(token, 65535, 5)
    if key is None:
        return error('bad-key-tag')
    token, line = take_token(line)
    algorithm = number(token, 255, 3)
    if algorithm is None:
        algorithm = MNEMONICS.get(ascii_upper(token))
    if algorithm is None:
        return error('unknown-mnemonic')
    token, line = take_token(line)
    digest = number(token, 255, 3)
    if digest is None:
        return error('bad-digest-type')
    hex_field = line.strip(' \t')
    if (hex_field.startswith('(') and hex_field.endswith(')')
            and hex_field.count('(') == 1 and hex_field.count(')') == 1):
        hex_field = hex_field[1:-1].strip(' \t')
    hex_field = hex_field.replace(' ', '').replace('\t', '')
    if not hex_field or any(c not in '0123456789abcdefABCDEF' for c in hex_field):
        return error('bad-hex')
    count = len(hex_field)
    if count > 512:
        return error('too-large')
    digest_name = DIGESTS.get(digest)
    if digest_name is None:
        digest_name = 'reserved' if digest == 0 or 128 <= digest <= 252 else 'private' if digest in (253, 254) else 'unassigned'
    lines = ['key-tag ' + str(key), 'algorithm ' + str(algorithm) + ' ' + ALGORITHMS.get(algorithm, 'unlisted'), 'digest-type ' + str(digest) + ' ' + digest_name, 'hex-digits ' + str(count)]
    if algorithm in (0, 255):
        lines.append('error reserved-algorithm')
    elif algorithm in (5, 7):
        lines.append('error sha1-algorithm')
    elif algorithm not in (1, 2, 3, 4, 252, 253, 254):
        lines.append('info unknown-algorithm')
    if digest == 0 or 128 <= digest <= 252:
        lines.append('error reserved-digest')
    elif digest == 3:
        lines.append('error deprecated-digest')
    elif digest == 1:
        lines.append('error sha1-digest')
    elif digest in (253, 254):
        lines.append('info private-digest')
    elif digest not in (2, 4):
        lines.append('info unknown-digest')
    if digest in (1, 2, 4) and count != {1: 40, 2: 64, 4: 96}[digest]:
        lines.append('error bad-length')
    return (int(any(line.startswith('error ') for line in lines)), '\n'.join(lines) + '\n', '')


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if len(argv) == 1 and argv[0] in ('-h', '--help'):
        sys.stdout.write('usage: ds-rr-check <file>\n')
        return 0
    if len(argv) != 1 or not argv[0] or argv[0].startswith('-') or any(c in argv[0] for c in '\n\r\0'):
        sys.stderr.write('ds-rr-check: usage error')
        return 2
    try:
        with open(argv[0], 'rb') as source:
            data = source.read(2049)
    except (OSError, ValueError):
        sys.stderr.write('ds-rr-check: unreadable')
        return 2
    code, out, err = evaluate_bytes(data)
    sys.stdout.write(out)
    sys.stderr.write(err)
    return code


if __name__ == '__main__':
    sys.exit(main())
