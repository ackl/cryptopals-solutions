import random
import time
from .challenge21 import MT19937

def seed_with_time_and_wait():
    # simulate waits
    now = int(time.time())
    now += random.randint(40, 1000)

    rng = MT19937(now)

    now += random.randint(40, 1000)

    return (rng.extract_number(), now)

def crack_seed(output, now):
    # the seed was a timestamp at most 1000 seconds before we got the output
    for seed in range(now, now - 1001, -1):
        if MT19937(seed).extract_number() == output:
            return seed


if __name__ == '__main__':
    print(MT19937(1234).extract_number() == MT19937(1234).extract_number())

    (output, now) = seed_with_time_and_wait()
    seed = crack_seed(output, now)

    print(output, now, seed, now - seed)
