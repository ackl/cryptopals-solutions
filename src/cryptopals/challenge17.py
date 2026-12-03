import base64
import random
from .challenge15 import strip_pkcs_padding
from .challenge11 import generate_key
from .challenge10 import aes_cbc_encrypt, aes_cbc_decrypt
from .challenge6 import chunk
from .challenge2 import byte_xor

global_key = generate_key()

strings = [base64.b64decode(s) for s in [
    'MDAwMDAwTm93IHRoYXQgdGhlIHBhcnR5IGlzIGp1bXBpbmc=',
    'MDAwMDAxV2l0aCB0aGUgYmFzcyBraWNrZWQgaW4gYW5kIHRoZSBWZWdhJ3MgYXJlIHB1bXBpbic=',
    'MDAwMDAyUXVpY2sgdG8gdGhlIHBvaW50LCB0byB0aGUgcG9pbnQsIG5vIGZha2luZw==',
    'MDAwMDAzQ29va2luZyBNQydzIGxpa2UgYSBwb3VuZCBvZiBiYWNvbg==',
    'MDAwMDA0QnVybmluZyAnZW0sIGlmIHlvdSBhaW4ndCBxdWljayBhbmQgbmltYmxl',
    'MDAwMDA1SSBnbyBjcmF6eSB3aGVuIEkgaGVhciBhIGN5bWJhbA==',
    'MDAwMDA2QW5kIGEgaGlnaCBoYXQgd2l0aCBhIHNvdXBlZCB1cCB0ZW1wbw==',
    'MDAwMDA3SSdtIG9uIGEgcm9sbCwgaXQncyB0aW1lIHRvIGdvIHNvbG8=',
    'MDAwMDA4b2xsaW4nIGluIG15IGZpdmUgcG9pbnQgb2g=',
    'MDAwMDA5aXRoIG15IHJhZy10b3AgZG93biBzbyBteSBoYWlyIGNhbiBibG93',
]]

def encrypt_random_string():
    iv = generate_key()
    return (aes_cbc_encrypt(random.choice(strings), global_key, iv), iv)

def padding_oracle(ciphertext, iv):
    try:
        strip_pkcs_padding(aes_cbc_decrypt(ciphertext, global_key, iv))
        return True
    except Exception:
        return False

def decrypt_block(prev_block, block):
    # intermediate = AES decryption of block, before the CBC xor
    intermediate = bytearray(16)

    for padding_length in range(1, 17):
        idx = 16 - padding_length

        # a forged iv that makes the known tail decrypt to padding_length
        forged_iv = bytearray(16)
        for j in range(idx + 1, 16):
            forged_iv[j] = intermediate[j] ^ padding_length

        for i in range(256):
            forged_iv[idx] = i

            if not padding_oracle(block, bytes(forged_iv)):
                continue

            # for the last byte a hit can also be ..\x02\x02 etc,
            # changing the byte before it rules that out
            if padding_length == 1:
                forged_iv[idx - 1] ^= 1
                still_valid = padding_oracle(block, bytes(forged_iv))
                forged_iv[idx - 1] ^= 1

                if not still_valid:
                    continue

            intermediate[idx] = i ^ padding_length
            break

    return byte_xor(prev_block, intermediate)

def padding_oracle_attack(ciphertext, iv):
    blocks = list(chunk(ciphertext, 16))
    prev_blocks = [iv] + blocks[:-1]

    plaintext = b''.join(decrypt_block(p, b) for p, b in zip(prev_blocks, blocks))

    return strip_pkcs_padding(plaintext)


if __name__ == '__main__':
    for _ in range(10):
        (ciphertext, iv) = encrypt_random_string()
        plaintext = padding_oracle_attack(ciphertext, iv)

        print(plaintext, plaintext in strings)
