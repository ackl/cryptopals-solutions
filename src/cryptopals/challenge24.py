import random
import time
from .challenge21 import MT19937
from .challenge14 import get_random_prefix
from .challenge11 import get_rand_bytes
from .challenge2 import byte_xor

# like aes_ctr, xor with a keystream, so the same call also decrypts
def mt19937_stream(text, seed):
    rng = MT19937(seed)
    keystream = bytes([rng.extract_number() & 0xff for _ in text])

    return byte_xor(text, keystream)

def recover_seed(ciphertext, known_plaintext):
    # the seed is only 16 bits, so try them all
    for seed in range(2 ** 16):
        if mt19937_stream(ciphertext, seed).endswith(known_plaintext):
            return seed

def generate_token():
    # encrypting zeros gives back the raw keystream
    return mt19937_stream(bytes(16), int(time.time()))

def is_time_seeded_token(token):
    now = int(time.time())

    for seed in range(now, now - 1001, -1):
        if mt19937_stream(bytes(len(token)), seed) == token:
            return True

    return False


if __name__ == '__main__':
    seed = random.randint(0, 2 ** 16 - 1)
    known_plaintext = b'A' * 14

    print(mt19937_stream(mt19937_stream(known_plaintext, seed), seed) == known_plaintext)

    ciphertext = mt19937_stream(get_random_prefix() + known_plaintext, seed)
    print(seed, recover_seed(ciphertext, known_plaintext))

    print(is_time_seeded_token(generate_token()))
    print(is_time_seeded_token(get_rand_bytes(16)))
