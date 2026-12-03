using System;

namespace DZen.Security.Cryptography
{
    public sealed class Shake256 : Shake
    {
        public Shake256()
            : base(136, 0x1F)
        {
        }

        private Shake256(Shake256 source)
            : base(source)
        {
        }

        public Shake256 Clone()
        {
            return new Shake256(this);
        }

        public static int HashData(ReadOnlySpan<byte> source, Span<byte> destination)
        {
            return HashDataCore(new Shake256(), source, destination);
        }

        public static int HashData(byte[] source, byte[] destination)
        {
            if (source == null)
                throw new ArgumentNullException(nameof(source));
            if (destination == null)
                throw new ArgumentNullException(nameof(destination));
            return HashDataCore(new Shake256(), new ReadOnlySpan<byte>(source), new Span<byte>(destination));
        }

        public static byte[] HashData(ReadOnlySpan<byte> source, int outputLength)
        {
            ValidateOutputLength(outputLength);
            byte[] output = new byte[outputLength];
            HashDataCore(new Shake256(), source, new Span<byte>(output));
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
