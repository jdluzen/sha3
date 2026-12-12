using System;
using System.Text;
using Xunit;

namespace DZen.Security.Cryptography.Tests
{
    public class SHA3Tests : Tests
    {
        [Theory]
        [InlineData(224, "E642824C3F8CF24AD09234EE7D3C766FC9A3A5168D0C94AD73B46FDF")]
        [InlineData(256, "3A985DA74FE225B2045C172D6BD390BD855F086E3E9D525B46BFE24511431532")]
        [InlineData(384, "EC01498288516FC926459F58E2C6AD8DF9B473CB0FC08C2596DA7CF0E49BE4B298D88CEA927AC7F539F1EDF228376D25")]
        [InlineData(512, "B751850B1A57168A5693CD924B6B096E08F621827444F70D884F5D0240D2712E10E116E9192AF3C91A7EC57647E3934057340B4CF408D5A56592F8274EEC53F0")]
        public void TryComputeHash_RespectsDestinationSize(int bits, string expected)
        {
            using (SHA3 sha3 = SHA3.Create("sha3" + bits))
            {
                byte[] input = Encoding.ASCII.GetBytes("abc");
                byte[] tooSmall = new byte[bits / 8 - 1];
                Assert.False(sha3.TryComputeHash(input, tooSmall, out int shortWritten));
                Assert.Equal(0, shortWritten);

                byte[] destination = new byte[bits / 8 + 16];
                Assert.True(sha3.TryComputeHash(input, destination, out int bytesWritten));
                Assert.Equal(bits / 8, bytesWritten);
                Assert.Equal(expected, Convert.ToHexString(destination.AsSpan(0, bytesWritten)));
            }
        }

        [Fact]
        public void Short_224()
        {
            RunTest(TestType.Short, 224, false);
        }

        [Fact]
        public void Short_256()
        {
            RunTest(TestType.Short, 256, false);
        }

        [Fact]
        public void Short_384()
        {
            RunTest(TestType.Short, 384, false);
        }

        [Fact]
        public void Short_512()
        {
            RunTest(TestType.Short, 512, false);
        }

        [Fact]
        public void CreateNamed()
        {
            foreach(string name in new string[]
            {
                "sha3",
                "sha3224managed",
                "sha3256managed",
                "sha3384managed",
                "sha3512managed",
                "sha3224",
                "sha3256",
                "sha3384",
                "sha3512",
            })
            {
                Assert.NotNull(SHA3.Create(name));
            }
        }
    }
}