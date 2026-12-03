from .challenge21 import MT19937

# invert y = x ^ (x >> shift): the top shift bits of y are already x,
# and each pass recovers the next shift bits
def undo_right_shift_xor(y, shift):
    x = y

    for _ in range(32 // shift):
        x = y ^ (x >> shift)

    return x

# same idea from the bottom up for y = x ^ ((x << shift) & mask)
def undo_left_shift_xor_and(y, shift, mask):
    x = y

    for _ in range(32 // shift):
        x = y ^ ((x << shift) & mask)

    return x

def untemper(y):
    y = undo_right_shift_xor(y, 18)
    y = undo_left_shift_xor_and(y, 15, 0xefc60000)
    y = undo_left_shift_xor_and(y, 7, 0x9d2c5680)
    y = undo_right_shift_xor(y, 11)

    return y

def clone_mt19937(rng):
    # 624 outputs from a freshly twisted state are that whole state, tempered
    clone = MT19937(0)
    clone.mt = [untemper(rng.extract_number()) for _ in range(624)]
    clone.index = 624

    return clone


if __name__ == '__main__':
    rng = MT19937(1234)
    clone = clone_mt19937(rng)

    predicted = [clone.extract_number() for _ in range(1000)]
    actual = [rng.extract_number() for _ in range(1000)]

    print(predicted[:5])
    print(actual[:5])
    print(predicted == actual)
