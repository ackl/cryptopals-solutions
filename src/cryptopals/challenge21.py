# https://en.wikipedia.org/wiki/Mersenne_Twister

class MT19937:
    def __init__(self, seed):
        self.index = 624
        self.mt = [seed]

        for i in range(1, 624):
            prev = self.mt[-1]
            self.mt.append((1812433253 * (prev ^ (prev >> 30)) + i) & 0xffffffff)

    def twist(self):
        for i in range(624):
            x = (self.mt[i] & 0x80000000) + (self.mt[(i + 1) % 624] & 0x7fffffff)
            xA = x >> 1

            if x & 1:
                xA ^= 0x9908b0df

            self.mt[i] = self.mt[(i + 397) % 624] ^ xA

        self.index = 0

    def extract_number(self):
        if self.index >= 624:
            self.twist()

        # tempering
        y = self.mt[self.index]
        y ^= y >> 11
        y ^= (y << 7) & 0x9d2c5680
        y ^= (y << 15) & 0xefc60000
        y ^= y >> 18

        self.index += 1

        return y


if __name__ == '__main__':
    rng = MT19937(5489)
    outputs = [rng.extract_number() for _ in range(5)]

    print(outputs)
    # first output of C++ std::mt19937 with its default seed 5489
    print(outputs[0] == 3499211612)
