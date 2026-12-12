import contextlib
import importlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from ds_rr_check.cli import evaluate_bytes, main
from ds_rr_check.hygiene import project_tree_problem

CLEAN = 'key-tag 12345\nalgorithm 3 DSA\ndigest-type 2 SHA-256\nhex-digits 64\n'
BAD = 'key-tag 12345\nalgorithm 3 DSA\ndigest-type 2 SHA-256\nhex-digits 2\nerror bad-length\n'


def fields(alg, aname, digest, dname, count, *findings, key=12345):
    return ('key-tag %s\nalgorithm %s %s\ndigest-type %s %s\nhex-digits %s\n' % (key, alg, aname, digest, dname, count)) + ''.join(x + '\n' for x in findings)


class Tests(unittest.TestCase):
    def check_line(self, line, output, code=None):
        if code is None:
            code = int('error ' in output)
        self.assertEqual(evaluate_bytes(line.encode('utf-8')), (code, output, ''))

    def test_clean_sample(self):
        self.assertEqual(evaluate_bytes(Path('samples/clean-ds.txt').read_bytes()), (0, CLEAN, ''))

    def test_bad_sample(self):
        self.assertEqual(evaluate_bytes(Path('samples/bad-ds.txt').read_bytes()), (1, BAD, ''))

    def test_clean_crlf_and_ds_case(self):
        for prefix in ('DS', 'ds', 'Ds'):
            self.check_line(prefix + ' 12345 3 2 ' + 'ab' * 32 + '\r\n', CLEAN)

    def test_parentheses_and_spaces(self):
        self.check_line('DS 12345 3 2 ( ' + ' '.join('ab' for _ in range(32)) + ' )', CLEAN)

    def test_bad_hex_shapes(self):
        for value in ('()', 'zz', 'ab;', '(ab) cd', 'ab\v', 'ab\u2028', '', 'a' * 513 + 'z'):
            self.check_line('12345 3 2 ' + value, 'error bad-hex\n')

    def test_bad_key_tag_shapes(self):
        owner = '.'.join(('example', 'test', ''))
        for value in ('', '   ', 'DS', 'DS DS 3 2 aa', 'RSAMD5 3 2 aa', owner + ' 3600 IN DS 1 3 2 aa', '65536 3 2 aa', '100000 3 2 aa', ' ' * 2048, '+1 3 2 aa', '٣ 3 2 aa'):
            self.check_line(value, 'error bad-key-tag\n')
        self.check_line('65535 3 2 ' + 'ab' * 32, fields(3, 'DSA', 2, 'SHA-256', 64, key=65535))

    def test_unknown_mnemonic_shapes(self):
        for value in ('', '+1', '256', '0008', '٣', 'ECDSAP256SHA256'):
            self.check_line('12345 ' + value, 'error unknown-mnemonic\n')

    def test_bad_digest_type_shapes(self):
        for value in ('', 'SHA-256', '256', '2(ab)'):
            self.check_line('12345 3 ' + value, 'error bad-digest-type\n')

    def test_stdout_omits_hex(self):
        result = evaluate_bytes(('12345 3 2 c0ffee' + 'a' * 58).encode())
        self.assertEqual(result, (0, CLEAN, ''))
        self.assertNotIn('c0ffee', result[1])

    def test_file_2049_too_large(self):
        self.assertEqual(evaluate_bytes(b'\0\xff' + b'a' * 2047), (1, 'error too-large\n', ''))

    def test_nul_bad_encoding(self):
        self.assertEqual(evaluate_bytes(b'\0'), (1, 'error bad-encoding\n', ''))

    def test_non_utf8(self):
        self.assertEqual(evaluate_bytes(b'\xff'), (1, 'error bad-encoding\n', ''))

    def test_extra_line(self):
        for data in (b'12345 3 2 aa\nmore', b'12345 3 2 aa\r\nmore\r\n', b'12345\r3'):
            self.assertEqual(evaluate_bytes(data), (1, 'error extra-line\n', ''))

    def test_form_feed_is_bad_hex(self):
        self.check_line('12345 3 2 a\fb', 'error bad-hex\n')

    def test_closed_mnemonic_map(self):
        for name, num in [('RSAMD5', 1), ('DH', 2), ('DSA', 3), ('ECC', 4), ('RSASHA1', 5), ('RSASHA1-NSEC3-SHA1', 7), ('INDIRECT', 252), ('PRIVATEDNS', 253), ('PRIVATEOID', 254)]:
            for spelling in (name, name.lower()):
                code, out, err = evaluate_bytes(('1 ' + spelling + ' 2 ' + 'a' * 64).encode())
                self.assertIn('algorithm %s %s\n' % (num, name), out)
                self.assertEqual(code, int(num in (5, 7)))
                self.assertEqual(err, '')

    def run_main(self, args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def test_help(self):
        for arg in ('-h', '--help'):
            self.assertEqual(self.run_main([arg]), (0, 'usage: ds-rr-check <file>\n', ''))

    def test_usage_error_includes_newline_argument(self):
        for args in ([], ['a', 'b'], ['--unknown'], [''], ['-path'], ['a\nb'], ['a\rb'], ['a\0b']):
            self.assertEqual(self.run_main(args), (2, '', 'ds-rr-check: usage error'))

    def test_unreadable_missing_and_directory(self):
        for path in ('nonexistent-file', '.'):
            self.assertEqual(self.run_main([path]), (2, '', 'ds-rr-check: unreadable'))

    def test_both_module_entry_points(self):
        for module in ('ds_rr_check', 'ds_rr_check.cli'):
            for sample, expected, code in (('clean', CLEAN, 0), ('bad', BAD, 1)):
                result = subprocess.run([sys.executable, '-B', '-m', module, 'samples/' + sample + '-ds.txt'], capture_output=True)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (code, expected.encode(), b''))

    def test_import_does_not_call_main(self):
        for module in ('ds_rr_check', 'ds_rr_check.cli'):
            result = subprocess.run([sys.executable, '-B', '-c', 'import ' + module], capture_output=True)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b'', b''))


# Each row describes a complete output transcript for one named case.
CASES = [
('sha384_ok', '3 4 ' + 'cd'*48, fields(3,'DSA',4,'SHA-384',96)),
('sha384_short', '3 4 ' + 'ab'*32, fields(3,'DSA',4,'SHA-384',64,'error bad-length')),
('sha256_long', '3 2 ' + 'cd'*48, fields(3,'DSA',2,'SHA-256',96,'error bad-length')),
('sha1_algorithm_and_digest', '5 1 ' + 'ab'*20, fields(5,'RSASHA1',1,'SHA-1',40,'error sha1-algorithm','error sha1-digest')),
('sha1_short_adds_bad_length', '5 1 ab', fields(5,'RSASHA1',1,'SHA-1',2,'error sha1-algorithm','error sha1-digest','error bad-length')),
('sha1_algorithm_only', '5 2 ' + 'ab'*32, fields(5,'RSASHA1',2,'SHA-256',64,'error sha1-algorithm')),
('rsasha1_mnemonic', 'RSASHA1 1 ' + 'ab'*20, fields(5,'RSASHA1',1,'SHA-1',40,'error sha1-algorithm','error sha1-digest')),
('nsec3_mnemonic_case', 'rsasha1-nsec3-sha1 2 ' + 'ab'*32, fields(7,'RSASHA1-NSEC3-SHA1',2,'SHA-256',64,'error sha1-algorithm')),
('ecc_mnemonic', 'ECC 2 ' + 'ab'*32, fields(4,'ECC',2,'SHA-256',64)),
('ecc_number', '4 2 ' + 'ab'*32, fields(4,'ECC',2,'SHA-256',64)),
('unlisted_info_exit_0', '13 2 ' + 'ab'*32, fields(13,'unlisted',2,'SHA-256',64,'info unknown-algorithm')),
('unknown_mnemonic_word', 'ECDSAP256SHA256 2 aa', 'error unknown-mnemonic\n'),
('sha1_digest_only', '3 1 ' + 'ab'*20, fields(3,'DSA',1,'SHA-1',40,'error sha1-digest')),
('sha1_digest_short', '3 1 ' + 'ab'*19, fields(3,'DSA',1,'SHA-1',38,'error sha1-digest','error bad-length')),
('reserved_algorithm_0', '0 2 ' + 'ab'*32, fields(0,'reserved',2,'SHA-256',64,'error reserved-algorithm')),
('reserved_algorithm_255', '255 2 ' + 'ab'*32, fields(255,'reserved',2,'SHA-256',64,'error reserved-algorithm')),
('reserved_sha1_and_length', '0 1 ab', fields(0,'reserved',1,'SHA-1',2,'error reserved-algorithm','error sha1-digest','error bad-length')),
('both_reserved', '0 0 aa', fields(0,'reserved',0,'reserved',2,'error reserved-algorithm','error reserved-digest')),
('unknown_algorithm_and_sha1_digest', '8 1 ' + 'ab'*20, fields(8,'unlisted',1,'SHA-1',40,'info unknown-algorithm','error sha1-digest')),
('unknown_algorithm_and_bad_length', '8 2 abcd', fields(8,'unlisted',2,'SHA-256',4,'info unknown-algorithm','error bad-length')),
('algorithm_006', '006 2 ' + 'ab'*32, fields(6,'unlisted',2,'SHA-256',64,'info unknown-algorithm')),
('indirect', '252 2 ' + 'ab'*32, fields(252,'INDIRECT',2,'SHA-256',64)),
('privatedns', '253 2 ' + 'ab'*32, fields(253,'PRIVATEDNS',2,'SHA-256',64)),
('privateoid_sha384', '254 4 ' + 'cd'*48, fields(254,'PRIVATEOID',4,'SHA-384',96)),
('deprecated_digest', '3 3 ab', fields(3,'DSA',3,'GOST-R-34.11-94',2,'error deprecated-digest')),
('reserved_digest_0', '3 0 ab', fields(3,'DSA',0,'reserved',2,'error reserved-digest')),
('reserved_digest_128', '3 128 aa', fields(3,'DSA',128,'reserved',2,'error reserved-digest')),
('reserved_digest_252', '3 252 aa', fields(3,'DSA',252,'reserved',2,'error reserved-digest')),
('unknown_digest_5_odd', '3 5 ' + 'a'*10, fields(3,'DSA',5,'GOST-R-34.11-2012',10,'info unknown-digest')),
('unknown_digest_6', '3 6 ab', fields(3,'DSA',6,'SM3',2,'info unknown-digest')),
('unassigned_digest_7_odd', '3 7 abc', fields(3,'DSA',7,'unassigned',3,'info unknown-digest')),
('unassigned_digest_255', '3 255 ab', fields(3,'DSA',255,'unassigned',2,'info unknown-digest')),
('private_digest_253', '3 253 ab', fields(3,'DSA',253,'private',2,'info private-digest')),
('private_digest_254', '3 254 ab', fields(3,'DSA',254,'private',2,'info private-digest')),
('hex_512_no_length', '3 5 ' + 'a'*512, fields(3,'DSA',5,'GOST-R-34.11-2012',512,'info unknown-digest')),
('hex_513_too_large', '3 5 ' + 'a'*513, 'error too-large\n'),
('type2_512_bad_length', '3 2 ' + 'a'*512, fields(3,'DSA',2,'SHA-256',512,'error bad-length')),
]


def make_test(line, expected):
    def test(self):
        self.check_line('12345 ' + line, expected)
    return test


for name, line, expected in CASES:
    setattr(Tests, 'test_' + name, make_test(line, expected))


def test_leading_zeros(self):
    self.check_line('00000 003 002 ' + 'ab'*32, fields(3, 'DSA', 2, 'SHA-256', 64, key=0))


Tests.test_leading_zeros = test_leading_zeros


def test_project_tree_is_clean(self):
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    self.assertIsNone(project_tree_problem(root))


def test_git_directory_nul_is_ignored(self):
    with tempfile.TemporaryDirectory() as tmp:
        git_dir = os.path.join(tmp, '.git')
        os.mkdir(git_dir)
        with open(os.path.join(git_dir, 'index'), 'wb') as index:
            index.write(b'\0')
        with open(os.path.join(tmp, 'README.md'), 'w', encoding='utf-8') as readme:
            readme.write('ok\n')
        self.assertIsNone(project_tree_problem(tmp))


def test_git_file_is_ignored(self):
    with tempfile.TemporaryDirectory() as tmp:
        with open(os.path.join(tmp, '.git'), 'w', encoding='utf-8') as gitfile:
            gitfile.write('gitdir: ../other\n')
        with open(os.path.join(tmp, 'README.md'), 'w', encoding='utf-8') as readme:
            readme.write('ok\n')
        self.assertIsNone(project_tree_problem(tmp))


def test_project_file_nul_fails(self):
    with tempfile.TemporaryDirectory() as tmp:
        with open(os.path.join(tmp, 'bad.txt'), 'wb') as bad:
            bad.write(b'a\0b')
        self.assertEqual(project_tree_problem(tmp), 'NUL in: bad.txt')


def test_git_symlink_is_rejected(self):
    with tempfile.TemporaryDirectory() as tmp:
        target = os.path.join(tmp, 'outside')
        os.mkdir(target)
        os.symlink(target, os.path.join(tmp, '.git'), target_is_directory=True)
        self.assertEqual(project_tree_problem(tmp), 'forbidden artifact: .git')


Tests.test_project_tree_is_clean = test_project_tree_is_clean
Tests.test_git_directory_nul_is_ignored = test_git_directory_nul_is_ignored
Tests.test_git_file_is_ignored = test_git_file_is_ignored
Tests.test_project_file_nul_fails = test_project_file_nul_fails
Tests.test_git_symlink_is_rejected = test_git_symlink_is_rejected
