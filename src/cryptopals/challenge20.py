from .challenge19 import encrypt_lines, guess_keystream
from .challenge2 import byte_xor

def break_fixed_nonce_ctr(ciphertexts):
    # truncated to a common length the ciphertexts are one repeating key xor
    # message with key size = that length, so solve it like challenge 6
    key_size = min(map(len, ciphertexts))
    truncated = [c[:key_size] for c in ciphertexts]

    keystream = guess_keystream(truncated)

    return [byte_xor(c, keystream) for c in truncated]


if __name__ == '__main__':
    with open('./data/c20.txt') as file:
        ciphertexts = encrypt_lines(file)

    for plaintext in break_fixed_nonce_ctr(ciphertexts):
        print(plaintext)
