using System;

namespace DZen.Security.Cryptography
{
    public abstract class Shake : IDisposable
    {
        private readonly int rateBytes;
        private readonly byte domainSuffix;
        private readonly ulong[] state;
        private int absorbOffset;
        private int squeezeOffset;
        private bool squeezing;
        private bool disposed;

        protected Shake(int rateBytes, byte domainSuffix)
        {
            if (rateBytes <= 0 || rateBytes >= 200 || rateBytes % 8 != 0)
                throw new ArgumentOutOfRangeException(nameof(rateBytes));

            this.rateBytes = rateBytes;
            this.domainSuffix = domainSuffix;
            state = new ulong[25];
        }

        protected Shake(Shake source)
        {
            source.ThrowIfDisposed();
            rateBytes = source.rateBytes;
            domainSuffix = source.domainSuffix;
            state = new ulong[25];
            Array.Copy(source.state, state, state.Length);
            absorbOffset = source.absorbOffset;
            squeezeOffset = source.squeezeOffset;
            squeezing = source.squeezing;
        }

        public void AppendData(byte[] data)
        {
            if (data == null)
                throw new ArgumentNullException(nameof(data));
            AppendData(new ReadOnlySpan<byte>(data));
        }

        public void AppendData(byte[] data, int offset, int count)
        {
            if (data == null)
                throw new ArgumentNullException(nameof(data));
            if (offset < 0 || offset > data.Length)
                throw new ArgumentOutOfRangeException(nameof(offset));
            if (count < 0 || count > data.Length - offset)
                throw new ArgumentOutOfRangeException(nameof(count));
            AppendData(new ReadOnlySpan<byte>(data, offset, count));
        }

        public void AppendData(ReadOnlySpan<byte> data)
        {
            ThrowIfDisposed();
            if (squeezing)
                throw new InvalidOperationException("Data cannot be absorbed after squeezing has started.");

            while (!data.IsEmpty)
            {
                int count = Math.Min(data.Length, rateBytes - absorbOffset);
                KeccakIO.XorBytes(state, absorbOffset, data.Slice(0, count));
                data = data.Slice(count);
                absorbOffset += count;
                if (absorbOffset == rateBytes)
                {
                    SHA3Managed.Permute(state);
                    absorbOffset = 0;
                }
            }
        }

        public void Absorb(byte[] data)
        {
            AppendData(data);
        }

        public void Absorb(byte[] data, int offset, int count)
        {
            AppendData(data, offset, count);
        }

        public void Absorb(ReadOnlySpan<byte> data)
        {
            AppendData(data);
        }

        public void Squeeze(byte[] output)
        {
            if (output == null)
                throw new ArgumentNullException(nameof(output));
            Squeeze(new Span<byte>(output));
        }

        public void Squeeze(Span<byte> output)
        {
            ThrowIfDisposed();
            if (!squeezing)
                BeginSqueezing();

            int written = 0;
            while (written < output.Length)
            {
                if (squeezeOffset == rateBytes)
                {
                    SHA3Managed.Permute(state);
                    squeezeOffset = 0;
                }

                int count = Math.Min(output.Length - written, rateBytes - squeezeOffset);
                KeccakIO.WriteBytes(state, squeezeOffset, output.Slice(written, count));

                squeezeOffset += count;
                written += count;
            }
        }

        public byte[] GetBytes(int outputLength)
        {
            if (outputLength < 0)
                throw new ArgumentOutOfRangeException(nameof(outputLength));
            byte[] output = new byte[outputLength];
            Squeeze(output);
            return output;
        }

        public void Reset()
        {
            ThrowIfDisposed();
            Array.Clear(state, 0, state.Length);
            absorbOffset = 0;
            squeezeOffset = 0;
            squeezing = false;
        }

        public void Dispose()
        {
            if (disposed)
                return;
            Array.Clear(state, 0, state.Length);
            absorbOffset = 0;
            squeezeOffset = 0;
            squeezing = false;
            disposed = true;
        }

        protected static int HashDataCore(Shake shake, ReadOnlySpan<byte> source, Span<byte> destination)
        {
            using (shake)
            {
                shake.AppendData(source);
                shake.Squeeze(destination);
                return destination.Length;
            }
        }

        protected static void ValidateOutputLength(int outputLength)
        {
            if (outputLength < 0)
                throw new ArgumentOutOfRangeException(nameof(outputLength));
        }

        private void BeginSqueezing()
        {
            state[absorbOffset >> 3] ^= (ulong)domainSuffix << ((absorbOffset & 7) * 8);
            int finalByte = rateBytes - 1;
            state[finalByte >> 3] ^= 0x80UL << ((finalByte & 7) * 8);
            SHA3Managed.Permute(state);
            absorbOffset = 0;
            squeezeOffset = 0;
            squeezing = true;
        }

        private void ThrowIfDisposed()
        {
            if (disposed)
                throw new ObjectDisposedException(GetType().FullName);
        }
    }
}
