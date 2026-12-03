using System;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
#if NET8_0_OR_GREATER
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
#endif

namespace DZen.Security.Cryptography
{
    internal static class KeccakIO
    {
        internal static void XorBytes(Span<ulong> state, int offset, ReadOnlySpan<byte> input)
        {
            int position = 0;
            while (position < input.Length && (offset & 7) != 0)
            {
                state[offset >> 3] ^= (ulong)input[position++] << ((offset & 7) * 8);
                offset++;
            }

            int laneBytes = (input.Length - position) & ~7;
#if NET8_0_OR_GREATER
            if (Sse2.IsSupported && laneBytes != 0)
            {
                ReadOnlySpan<ulong> lanes = MemoryMarshal.Cast<byte, ulong>(input.Slice(position, laneBytes));
                XorLanes(state.Slice(offset >> 3, lanes.Length), lanes);
                position += laneBytes;
                offset += laneBytes;
            }
            else
#endif
            {
                int end = position + laneBytes;
                while (position < end)
                {
                    state[offset >> 3] ^= BinaryPrimitives.ReadUInt64LittleEndian(input.Slice(position, 8));
                    position += 8;
                    offset += 8;
                }
            }

            while (position < input.Length)
            {
                state[offset >> 3] ^= (ulong)input[position++] << ((offset & 7) * 8);
                offset++;
            }
        }

        internal static void WriteBytes(ReadOnlySpan<ulong> state, int offset, Span<byte> output)
        {
            int position = 0;
            while (position < output.Length && (offset & 7) != 0)
            {
                output[position++] = (byte)(state[offset >> 3] >> ((offset & 7) * 8));
                offset++;
            }

            int laneBytes = (output.Length - position) & ~7;
#if NET8_0_OR_GREATER
            if (Sse2.IsSupported && laneBytes != 0)
            {
                ReadOnlySpan<ulong> lanes = state.Slice(offset >> 3, laneBytes >> 3);
                Span<ulong> destination = MemoryMarshal.Cast<byte, ulong>(output.Slice(position, laneBytes));
                lanes.CopyTo(destination);
                position += laneBytes;
                offset += laneBytes;
            }
            else
#endif
            {
                int end = position + laneBytes;
                while (position < end)
                {
                    BinaryPrimitives.WriteUInt64LittleEndian(output.Slice(position, 8), state[offset >> 3]);
                    position += 8;
                    offset += 8;
                }
            }

            while (position < output.Length)
            {
                output[position++] = (byte)(state[offset >> 3] >> ((offset & 7) * 8));
                offset++;
            }
        }

        internal static void XorLanes(Span<ulong> state, ReadOnlySpan<ulong> input)
        {
            int i = 0;
#if NET8_0_OR_GREATER
            ref ulong stateRef = ref MemoryMarshal.GetReference(state);
            ref ulong inputRef = ref MemoryMarshal.GetReference(input);
            if (Avx512F.IsSupported)
            {
                for (; i <= input.Length - Vector512<ulong>.Count; i += Vector512<ulong>.Count)
                    Avx512F.Xor(Vector512.LoadUnsafe(ref stateRef, (nuint)i),
                        Vector512.LoadUnsafe(ref inputRef, (nuint)i)).StoreUnsafe(ref stateRef, (nuint)i);
            }
            if (Avx2.IsSupported)
            {
                for (; i <= input.Length - Vector256<ulong>.Count; i += Vector256<ulong>.Count)
                    Avx2.Xor(Vector256.LoadUnsafe(ref stateRef, (nuint)i),
                        Vector256.LoadUnsafe(ref inputRef, (nuint)i)).StoreUnsafe(ref stateRef, (nuint)i);
            }
            else if (Avx.IsSupported)
            {
                for (; i <= input.Length - Vector256<ulong>.Count; i += Vector256<ulong>.Count)
                    Avx.Xor(Vector256.LoadUnsafe(ref stateRef, (nuint)i).AsDouble(),
                        Vector256.LoadUnsafe(ref inputRef, (nuint)i).AsDouble())
                        .AsUInt64().StoreUnsafe(ref stateRef, (nuint)i);
            }
            if (Sse2.IsSupported)
            {
                for (; i <= input.Length - Vector128<ulong>.Count; i += Vector128<ulong>.Count)
                    Sse2.Xor(Vector128.LoadUnsafe(ref stateRef, (nuint)i),
                        Vector128.LoadUnsafe(ref inputRef, (nuint)i)).StoreUnsafe(ref stateRef, (nuint)i);
            }
#endif
            for (; i < input.Length; i++)
                state[i] ^= input[i];
        }
    }
}
