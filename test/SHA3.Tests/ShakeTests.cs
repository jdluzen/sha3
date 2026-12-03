using System;
using Xunit;
#if NET8_0_OR_GREATER
using BclShake128 = global::System.Security.Cryptography.Shake128;
using BclShake256 = global::System.Security.Cryptography.Shake256;
#endif

namespace DZen.Security.Cryptography.Tests
{
    public class ShakeTests
    {
        private const string Shake128LongMessage =
            "a6fe00064257aa318b621c5eb311d32bb8004c2fa1a969d205d71762cc5d2e63" +
            "3907992629d1b69d9557ff6d5e8deb454ab00f6e497c89a4fea09e257a6fa207" +
            "4bd818ceb5981b3e3faefd6e720f2d1edd9c5e4a5c51e5009abf636ed5bca53f" +
            "e159c8287014a1bd904f5c8a7501625f79ac81eb618f478ce21cae6664acffb3" +
            "0572f059e1ad0fc2912264e8f1ca52af26c8bf78e09d75f3dd9fc734afa8770a" +
            "be0bd78c90cc2ff448105fb16dd2c5b7edd8611a62e537db9331f5023e16d6ec" +
            "150cc6e706d7c7fcbfff930c7281831fd5c4aff86ece57ed0db882f59a5fe403" +
            "105d0592ca38a081fed84922873f538ee774f13b8cc09bd0521db4374aec69f4" +
            "bae6dcb66455822c0b84c91a3474ffac2ad06f0a4423cd2c6a49d4f0d6242d6a" +
            "1890937b5d9835a5f0ea5b1d01884d22a6c1718e1f60b3ab5e232947c76ef70b" +
            "344171083c688093b5f1475377e3069863";

        private const string Shake256LongMessage =
            "dc5a100fa16df1583c79722a0d72833d3bf22c109b8889dbd35213c6bfce2058" +
            "13edae3242695cfd9f59b9a1c203c1b72ef1a5423147cb990b5316a852666758" +
            "94e2644c3f9578cebe451a09e58c53788fe77a9e850943f8a275f830354b0593" +
            "a762bac55e984db3e0661eca3cb83f67a6fb348e6177f7dee2df40c4322602f0" +
            "94953905681be3954fe44c4c902c8f6bba565a788b38f13411ba76ce0f9f6756" +
            "a2a2687424c5435a51e62df7a8934b6e141f74c6ccf539e3782d22b5955d3baf" +
            "1ab2cf7b5c3f74ec2f9447344e937957fd7f0bdfec56d5d25f61cde18c0986e2" +
            "44ecf780d6307e313117256948d4230ebb9ea62bb302cfe80d7dfebabc4a51d7" +
            "687967ed5b416a139e974c005fff507a96";

        private const string Shake128VariableMessage = "41596867528dd839bde8312a35e35e8c";
        private const string Shake128VariableOutput =
            "f38215c898438138808a3c830b829ffb1ef6f261ce22311e2a5205278cfc56d1" +
            "5dce507ddc57b1fcaa19a76e390f8c7b938609233ae976301c86e89f12086bc1" +
            "91721241a814f773851be8aa903674d7d35a060ffdffbe7faec7513ea45cab2c" +
            "7cb35a544573285186fb579f95ee88819793a741f925c7462a58cda6d1ab840b" +
            "66698a6ce870878a4283c53ab103ccfd584cf4104f698b6c1e17801db1320701" +
            "ebfb2c9d1927aba82ac1";

        private const string Shake256VariableMessage = "5def25eec751615a62272f3d0f592cd3ee1b0816dc652ed83aa3a70ff1af3b70";
        private const string Shake256VariableOutput =
            "17bae3b29e2f2d252cf568047bf3dbdbf963d8e62a4b45a24b59044e9b01ee56" +
            "59f2db6acb9c54e6151a19fa716aa9e0106c338a3904ef4240691e15f7694d9f" +
            "fbef5d27b85b41b44839aed44472e8b6784bb942dc964697ca33aa126c22aa7c" +
            "69b43a37da83841918f51971e661cd3ace7741f897b0a09719a9c071ff1d2560" +
            "d3c1bd97b42b3d377a6f0ecdaf1e";

        [Fact]
        public void NistCavpVectors()
        {
            // CAVS 19.0 SHAKE byte-oriented ShortMsg and LongMsg vectors.
            Assert.Equal(
                Convert.FromHexString("7f9c2ba4e88f827d616045507605853e"),
                Shake128.HashData(Array.Empty<byte>(), 16));
            Assert.Equal(
                Convert.FromHexString("fa996dafaa208d72287c23bc4ed4bfd5"),
                Shake128.HashData(Convert.FromHexString("0e"), 16));
            Assert.Equal(
                Convert.FromHexString("3109d9472ca436e805c6b3db2251a9bc"),
                Shake128.HashData(Convert.FromHexString(Shake128LongMessage), 16));

            Assert.Equal(
                Convert.FromHexString("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"),
                Shake256.HashData(Array.Empty<byte>(), 32));
            Assert.Equal(
                Convert.FromHexString("aabb07488ff9edd05d6a603b7791b60a16d45093608f1badc0c9cc9a9154f215"),
                Shake256.HashData(Convert.FromHexString("0f"), 32));
            Assert.Equal(
                Convert.FromHexString("2bac5716803a9cda8f9e84365ab0a681327b5ba34fdedfb1c12e6e807f45284b"),
                Shake256.HashData(Convert.FromHexString(Shake256LongMessage), 32));
        }

        [Fact]
        public void NistCavpVariableOutputCrossesRateBoundaries()
        {
            // Byte-aligned records from the CAVS 19.0 SHAKE bit-oriented VariableOut files.
            Assert.Equal(
                Convert.FromHexString(Shake128VariableOutput),
                Shake128.HashData(Convert.FromHexString(Shake128VariableMessage), 170));
            Assert.Equal(
                Convert.FromHexString(Shake256VariableOutput),
                Shake256.HashData(Convert.FromHexString(Shake256VariableMessage), 142));
        }

        [Fact]
        public void HashDataArrayAndSpanOverloadsMatch()
        {
            byte[] input = Convert.FromHexString("00112233445566778899aabbccddeeff");
            byte[] expected128 = Shake128.HashData(input, 200);
            byte[] expected256 = Shake256.HashData(input, 200);
            byte[] actual128 = new byte[expected128.Length];
            byte[] actual256 = new byte[expected256.Length];

            Assert.Equal(actual128.Length, Shake128.HashData(new ReadOnlySpan<byte>(input), new Span<byte>(actual128)));
            Assert.Equal(actual256.Length, Shake256.HashData(input, actual256));
            Assert.Equal(expected128, actual128);
            Assert.Equal(expected256, actual256);
        }

        [Fact]
        public void Shake128StreamingSupportsChunkedAbsorbAndSqueeze()
        {
            AssertStreaming(
                () => new Shake128(),
                Shake128.HashData,
                168,
                128);
        }

        [Fact]
        public void Shake256StreamingSupportsChunkedAbsorbAndSqueeze()
        {
            AssertStreaming(
                () => new Shake256(),
                Shake256.HashData,
                136,
                256);
        }

        [Fact]
        public void SqueezeStartsTheOutputPhaseEvenForEmptyOutput()
        {
            using (var shake = new Shake128())
            {
                shake.Squeeze(Array.Empty<byte>());
                Assert.Throws<InvalidOperationException>(() => shake.AppendData(new byte[] { 1 }));
                Assert.Equal(Shake128.HashData(Array.Empty<byte>(), 16), shake.GetBytes(16));
            }

            using (var shake = new Shake256())
            {
                shake.Squeeze(Span<byte>.Empty);
                Assert.Throws<InvalidOperationException>(() => shake.Absorb(ReadOnlySpan<byte>.Empty));
                Assert.Equal(Shake256.HashData(Array.Empty<byte>(), 16), shake.GetBytes(16));
            }
        }

        [Fact]
        public void ResetAndClonePreserveIndependentSpongeStates()
        {
            byte[] input = Convert.FromHexString("010203040506070809");
            byte[] expected = Shake128.HashData(input, 200);
            using (var original = new Shake128())
            {
                original.AppendData(input, 0, 4);
                using (Shake128 absorbingClone = original.Clone())
                {
                    original.AppendData(input, 4, input.Length - 4);
                    absorbingClone.AppendData(input, 4, input.Length - 4);
                    Assert.Equal(expected, original.GetBytes(expected.Length));
                    Assert.Equal(expected, absorbingClone.GetBytes(expected.Length));
                }

                original.Reset();
                original.AppendData(input);
                Assert.Equal(expected, original.GetBytes(expected.Length));
            }

            using (var original = new Shake256())
            {
                byte[] expected256 = Shake256.HashData(input, 200);
                original.AppendData(input);
                byte[] firstPart = original.GetBytes(19);
                using (Shake256 squeezingClone = original.Clone())
                {
                    byte[] remaining = original.GetBytes(expected256.Length - firstPart.Length);
                    byte[] cloneRemaining = squeezingClone.GetBytes(expected256.Length - firstPart.Length);
                    Assert.Equal(expected256, Concat(firstPart, remaining));
                    Assert.Equal(expected256, Concat(firstPart, cloneRemaining));
                }

                original.Reset();
                original.AppendData(input);
                Assert.Equal(expected256, original.GetBytes(expected256.Length));
            }
        }

#if NET8_0_OR_GREATER
        [Fact]
        public void Shake128MatchesBclAcrossRandomizedLengths()
        {
            AssertMatchesBcl(
                168,
                2026,
                (input, output) => BclShake128.HashData(new ReadOnlySpan<byte>(input), new Span<byte>(output)),
                (input, output) => Shake128.HashData(input, output),
                () => new Shake128());
        }

        [Fact]
        public void Shake256MatchesBclAcrossRandomizedLengths()
        {
            AssertMatchesBcl(
                136,
                2027,
                (input, output) => BclShake256.HashData(new ReadOnlySpan<byte>(input), new Span<byte>(output)),
                (input, output) => Shake256.HashData(input, output),
                () => new Shake256());
        }
#endif

        private static void AssertStreaming(Func<Shake> create, Func<byte[], int, byte[]> hashData, int rateBytes, int seed)
        {
            byte[] input = new byte[rateBytes * 2 + 37];
            new Random(seed).NextBytes(input);
            int outputLength = rateBytes * 2 + 31;
            byte[] expected = hashData(input, outputLength);
            int[] absorbChunkSizes = { 1, 19, input.Length, 0 };
            int[] squeezeChunkSizes = { 1, 3, 17, rateBytes + 7 };

            for (int absorbMode = 0; absorbMode < absorbChunkSizes.Length; absorbMode++)
            {
                for (int squeezeMode = 0; squeezeMode < squeezeChunkSizes.Length; squeezeMode++)
                {
                    using (Shake shake = create())
                    {
                        int offset = 0;
                        var random = new Random(seed + absorbMode);
                        while (offset < input.Length)
                        {
                            int chunkSize = absorbChunkSizes[absorbMode] == 0
                                ? random.Next(1, 38)
                                : absorbChunkSizes[absorbMode];
                            int count = Math.Min(chunkSize, input.Length - offset);
                            shake.AppendData(input, offset, count);
                            offset += count;
                        }

                        byte[] actual = new byte[outputLength];
                        offset = 0;
                        while (offset < actual.Length)
                        {
                            int count = Math.Min(squeezeChunkSizes[squeezeMode], actual.Length - offset);
                            shake.Squeeze(new Span<byte>(actual, offset, count));
                            offset += count;
                        }

                        Assert.Equal(expected, actual);
                    }
                }
            }
        }

        private static byte[] Concat(byte[] first, byte[] second)
        {
            byte[] result = new byte[first.Length + second.Length];
            Buffer.BlockCopy(first, 0, result, 0, first.Length);
            Buffer.BlockCopy(second, 0, result, first.Length, second.Length);
            return result;
        }

#if NET8_0_OR_GREATER
        private static void AssertMatchesBcl(
            int rateBytes,
            int seed,
            Action<byte[], byte[]> bclHashData,
            Action<byte[], byte[]> sha3HashData,
            Func<Shake> create)
        {
            int[] inputLengths = { 0, 1, rateBytes - 1, rateBytes, rateBytes + 1, rateBytes * 2 + 9 };
            int[] outputLengths = { 1, 3, 17, rateBytes - 1, rateBytes, rateBytes + 1, rateBytes * 2 + 3 };
            var random = new Random(seed);

            foreach (int inputLength in inputLengths)
            {
                byte[] input = new byte[inputLength];
                random.NextBytes(input);
                foreach (int outputLength in outputLengths)
                {
                    byte[] expected = new byte[outputLength];
                    byte[] actual = new byte[outputLength];
                    bclHashData(input, expected);
                    sha3HashData(input, actual);
                    Assert.Equal(expected, actual);
                }
            }

            for (int iteration = 0; iteration < 100; iteration++)
            {
                byte[] input = new byte[random.Next(rateBytes * 4 + 1)];
                byte[] expected = new byte[random.Next(rateBytes * 4 + 1)];
                byte[] actual = new byte[expected.Length];
                random.NextBytes(input);
                bclHashData(input, expected);

                using (Shake shake = create())
                {
                    int offset = 0;
                    while (offset < input.Length)
                    {
                        int count = Math.Min(input.Length - offset, random.Next(1, rateBytes + 20));
                        shake.AppendData(input, offset, count);
                        offset += count;
                    }

                    offset = 0;
                    while (offset < actual.Length)
                    {
                        int count = Math.Min(actual.Length - offset, random.Next(1, rateBytes + 20));
                        shake.Squeeze(new Span<byte>(actual, offset, count));
                        offset += count;
                    }
                }

                Assert.Equal(expected, actual);
            }
        }
#endif
    }
}
