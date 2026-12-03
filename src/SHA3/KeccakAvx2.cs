#if NET8_0_OR_GREATER && EXPERIMENTAL_AVX2_PERMUTATION
using System;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

namespace DZen.Security.Cryptography
{
    internal static class KeccakAvx2
    {
        [ThreadStatic]
        internal static bool Enabled;

        private static readonly byte[] Rotations =
        {
            0, 1, 62, 28, 27,
            36, 44, 6, 55, 20,
            3, 10, 43, 25, 39,
            41, 45, 15, 21, 8,
            18, 2, 61, 56, 14
        };

        internal static void Permute(Span<ulong> state, ReadOnlySpan<ulong> roundConstants)
        {
            Span<ulong> parity = stackalloc ulong[5];
            Span<ulong> b = stackalloc ulong[25];
            ReadOnlySpan<byte> rotations = Rotations;

            for (int round = 0; round < 24; round++)
            {
                var c = Vector256.Create(state[0], state[1], state[2], state[3]);
                for (int y = 1; y < 5; y++)
                    c = Avx2.Xor(c, Vector256.Create(state[5 * y], state[5 * y + 1], state[5 * y + 2], state[5 * y + 3]));
                parity[0] = c.GetElement(0);
                parity[1] = c.GetElement(1);
                parity[2] = c.GetElement(2);
                parity[3] = c.GetElement(3);
                parity[4] = state[4] ^ state[9] ^ state[14] ^ state[19] ^ state[24];

                for (int y = 0; y < 5; y++)
                {
                    for (int x = 0; x < 5; x++)
                    {
                        ulong next = parity[(x + 1) % 5];
                        ulong value = state[5 * y + x] ^ parity[(x + 4) % 5] ^ ((next << 1) | (next >> 63));
                        int rotation = rotations[5 * y + x];
                        b[y + 5 * ((2 * x + 3 * y) % 5)] =
                            rotation == 0 ? value : (value << rotation) | (value >> (64 - rotation));
                    }
                }

                for (int y = 0; y < 5; y++)
                {
                    int row = 5 * y;
                    var current = Vector256.Create(b[row], b[row + 1], b[row + 2], b[row + 3]);
                    var next = Vector256.Create(b[row + 1], b[row + 2], b[row + 3], b[row + 4]);
                    var after = Vector256.Create(b[row + 2], b[row + 3], b[row + 4], b[row]);
                    var result = Avx2.Xor(current, Avx2.AndNot(next, after));
                    state[row] = result.GetElement(0);
                    state[row + 1] = result.GetElement(1);
                    state[row + 2] = result.GetElement(2);
                    state[row + 3] = result.GetElement(3);
                    state[row + 4] = b[row + 4] ^ (~b[row] & b[row + 1]);
                }
                state[0] ^= roundConstants[round];
            }
        }
    }
}
#endif
