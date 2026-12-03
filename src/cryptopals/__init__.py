import contextlib
import io
import os
import runpy
import sys
import time
import traceback

# ordered title lsit for challengeN.py files
TITLES = [
    'Convert hex to base64',
    'Fixed XOR',
    'Single-byte XOR cipher',
    'Detect single-character XOR',
    'Implement repeating-key XOR',
    'Break repeating-key XOR',
    'AES in ECB mode',
    'Detect AES in ECB mode',
    'Implement PKCS#7 padding',
    'Implement CBC mode',
    'An ECB/CBC detection oracle',
    'Byte-at-a-time ECB decryption (Simple)',
    'ECB cut-and-paste',
    'Byte-at-a-time ECB decryption (Harder)',
    'PKCS#7 padding validation',
    'CBC bitflipping attacks',
    'The CBC padding oracle',
    'Implement CTR, the stream cipher mode',
    'Break fixed-nonce CTR mode using substitutions',
    'Break fixed-nonce CTR statistically',
    'Implement the MT19937 Mersenne Twister RNG',
    'Crack an MT19937 seed',
    'Clone an MT19937 RNG from its output',
    'Create the MT19937 stream cipher and break it',
]

COLOR = sys.stdout.isatty() and 'NO_COLOR' not in os.environ

def style(text, code):
    return f'\033[{code}m{text}\033[0m' if COLOR else text

def gutter(text, code = '0'):
    return '\n'.join(style('  │ ', '2') + style(line, code) for line in text.splitlines())

def run_challenge(number):
    output = io.StringIO()
    error = None
    start = time.perf_counter()

    # runs the module's `if __name__ == '__main__'` block, as python -m would
    with contextlib.redirect_stdout(output):
        try:
            runpy.run_module(f'{__name__}.challenge{number}', run_name='__main__')
        except Exception:
            error = traceback.format_exc()

    return (output.getvalue(), error, time.perf_counter() - start)

def main() -> None:
    failed = []
    start = time.perf_counter()

    for number, title in enumerate(TITLES, 1):
        if number % 8 == 1:
            print(style(f'\n━━━ Set {(number - 1) // 8 + 1} ━━━', '1;35'))

        print(style(f'\nChallenge {number}', '1') + style(f' · {title}', '36'), flush=True)

        (output, error, elapsed) = run_challenge(number)

        if output.strip():
            print(gutter(output))
        elif not error:
            print(gutter('(no output)', '2'))

        if error:
            failed.append(number)
            print(gutter(error, '31'))
            print(style(f'  ✗ failed after {elapsed:.2f}s', '1;31'))
        else:
            print(style(f'  ✓ done in {elapsed:.2f}s', '32'))

    total = time.perf_counter() - start
    ok = len(TITLES) - len(failed)

    print(style(f'\n━━━ {ok}/{len(TITLES)} challenges ran without errors in {total:.1f}s ━━━', '1;31' if failed else '1;32'))

    if failed:
        print(style('failed: ' + ', '.join(map(str, failed)), '31'))
        sys.exit(1)
