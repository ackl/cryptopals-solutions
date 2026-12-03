import base64
from .challenge10 import aes_ecb_encrypt
from .challenge6 import chunk
from .challenge2 import byte_xor

# encryption and decryption are the same operation in ctr mode
def aes_ctr(text, key, nonce = 0):
    result = b''

    for counter, block in enumerate(chunk(text, 16)):
        keystream = aes_ecb_encrypt(nonce.to_bytes(8, 'little') + counter.to_bytes(8, 'little'), key)
        # byte_xor zips, so a short final block uses only part of the keystream
        result += byte_xor(block, keystream)

    return result


if __name__ == '__main__':
    s = base64.b64decode('L77na/nrFsKvynd6HzOoG7GHTLXsTVu9qvY/2syLXzhPweyyMTJULu/6/kXX0KSvoOLSFQ==')
    key = b'YELLOW SUBMARINE'

    print(aes_ctr(s, key))

    s = b'the industrial revolution and its consequences have been a disaster for the human race'
    print(aes_ctr(aes_ctr(s, key, 1234), key, 1234) == s)
