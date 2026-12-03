#if NET8_0_OR_GREATER && EXPERIMENTAL_AVX2_PERMUTATION
using System;
using System.Runtime.Intrinsics.X86;
using Xunit;

namespace DZen.Security.Cryptography.Tests
{
    public class KeccakAvx2Tests
    {
        [Fact]
        public void RandomStatesMatchScalarPermutation()
        {
            if (!Avx2.IsSupported)
                return;
            var random = new Random(9174);
            byte[] bytes = new byte[200];
            for (int iteration = 0; iteration < 1000; iteration++)
            {
                random.NextBytes(bytes);
                ulong[] scalar = new ulong[25];
                Buffer.BlockCopy(bytes, 0, scalar, 0, bytes.Length);
                ulong[] vector = (ulong[])scalar.Clone();
                SHA3Managed.PermuteScalar(scalar);
                KeccakAvx2.Permute(vector, SHA3Managed.RoundConstants);
                Assert.Equal(scalar, vector);
            }
        }

        [Fact]
        public void HashesAndStreamingMatchScalarAcrossBoundaries()
        {
            if (!Avx2.IsSupported)
                return;
            var random = new Random(1203);
            try
            {
                foreach (int length in new[] { 0, 1, 71, 72, 103, 104, 135, 136, 143, 144, 167, 168, 169, 337 })
                {
                    byte[] data = new byte[length];
                    random.NextBytes(data);
                    foreach (int bits in new[] { 224, 256, 384, 512 })
                    {
                        foreach (bool keccak in new[] { false, true })
                        {
                            KeccakAvx2.Enabled = false;
                            byte[] expected = Hash(data, bits, keccak);
                            KeccakAvx2.Enabled = true;
                            Assert.Equal(expected, Hash(data, bits, keccak));
                        }
                    }

                    foreach (bool use128 in new[] { true, false })
                    {
                        KeccakAvx2.Enabled = false;
                        byte[] expected = Stream(data, use128);
                        KeccakAvx2.Enabled = true;
                        Assert.Equal(expected, Stream(data, use128));
                    }
                }
            }
            finally
            {
                KeccakAvx2.Enabled = false;
            }
        }

        [Fact]
        public void KnownAnswerAndStreamingTestsUseExperimentalPermutation()
        {
            if (!Avx2.IsSupported)
                return;
            try
            {
                KeccakAvx2.Enabled = true;
                var sha3 = new SHA3Tests();
                sha3.Short_224();
                sha3.Short_256();
                sha3.Short_384();
                sha3.Short_512();
                var keccak = new KeccakTests();
                keccak.Short_224();
                keccak.Short_256();
                keccak.Short_384();
                keccak.Short_512();
                var shake = new ShakeTests();
                shake.NistCavpVectors();
                shake.NistCavpVariableOutputCrossesRateBoundaries();
                shake.Shake128StreamingSupportsChunkedAbsorbAndSqueeze();
                shake.Shake256StreamingSupportsChunkedAbsorbAndSqueeze();
                shake.Shake128MatchesBclAcrossRandomizedLengths();
                shake.Shake256MatchesBclAcrossRandomizedLengths();
            }
            finally
            {
                KeccakAvx2.Enabled = false;
            }
        }

        [Fact]
        public void DispatchFallsBackWhenAvx2IsUnavailable()
        {
            if (Avx2.IsSupported)
                return;
            try
            {
                KeccakAvx2.Enabled = true;
                Assert.Equal(Convert.FromHexString("7f9c2ba4e88f827d616045507605853e"),
                    Shake128.HashData(Array.Empty<byte>(), 16));
            }
            finally
            {
                KeccakAvx2.Enabled = false;
            }
        }

        private static byte[] Hash(byte[] data, int bits, bool keccak)
        {
            using (SHA3 hash = SHA3.Create("SHA3-" + bits))
            {
                hash.UseKeccakPadding = keccak;
                return hash.ComputeHash(data);
            }
        }

        private static byte[] Stream(byte[] data, bool use128)
        {
            using (Shake shake = use128 ? (Shake)new Shake128() : new Shake256())
            {
                for (int i = 0; i < data.Length; i += 17)
                    shake.AppendData(data, i, Math.Min(17, data.Length - i));
                byte[] result = new byte[350];
                for (int i = 0; i < result.Length; i += 3)
                    shake.Squeeze(new Span<byte>(result, i, Math.Min(3, result.Length - i)));
                return result;
            }
        }
    }
}
#endif
