using System;

namespace DZen.Security.Cryptography
{
    public sealed class Shake128 : Shake
    {
        public Shake128()
            : base(168, 0x1F)
        {
        }

        private Shake128(Shake128 source)
            : base(source)
        {
        }

        public Shake128 Clone()
        {
            return new Shake128(this);
        }

        public static int HashData(ReadOnlySpan<byte> source, Span<byte> destination)
        {
            return HashDataCore(new Shake128(), source, destination);
        }

        public static int HashData(byte[] source, byte[] destination)
        {
            if (source == null)
                throw new ArgumentNullException(nameof(source));
            if (destination == null)
                throw new ArgumentNullException(nameof(destination));
            return HashDataCore(new Shake128(), new ReadOnlySpan<byte>(source), new Span<byte>(destination));
        }

        public static byte[] HashData(ReadOnlySpan<byte> source, int outputLength)
        {
            ValidateOutputLength(outputLength);
            byte[] output = new byte[outputLength];
            HashDataCore(new Shake128(), source, new Span<byte>(output));
            return output;
        }

        public static byte[] HashData(byte[] source, int outputLength)
        {
            if (source == null)
                throw new ArgumentNullException(nameof(source));
            return HashData(new ReadOnlySpan<byte>(source), outputLength);
        }
    }
}
