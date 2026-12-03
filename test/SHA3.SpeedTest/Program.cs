using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics.X86;
using DZen.Security.Cryptography;

namespace DZen.Security.Cryptography.SpeedTest
{
    class Program
    {
        static void Main(string[] args)
        {
            Console.WriteLine("{0}; {1}; SSE2={2}, AVX={3}, AVX2={4}, AVX512F={5}",
                RuntimeInformation.FrameworkDescription, RuntimeInformation.ProcessArchitecture,
                Sse2.IsSupported, Avx.IsSupported, Avx2.IsSupported, Avx512F.IsSupported);

            if (args.Length == 1 && args[0] == "--features")
                return;

            bool longRun = Array.IndexOf(args, "--long") >= 0;
#if EXPERIMENTAL_AVX2_PERMUTATION
            KeccakAvx2.Enabled = Array.IndexOf(args, "--avx2-permutation") >= 0;
            KeccakSse2.Enabled = Array.IndexOf(args, "--sse2-permutation") >= 0;
            if (KeccakAvx2.Enabled && KeccakSse2.Enabled)
                throw new ArgumentException("Choose only one experimental permutation.");
            if (KeccakAvx2.Enabled && !Avx2.IsSupported)
                throw new PlatformNotSupportedException("The experimental permutation requires AVX2.");
            if (KeccakSse2.Enabled && !Sse2.IsSupported)
                throw new PlatformNotSupportedException("The experimental permutation requires SSE2.");
            Console.WriteLine("Permutation: {0}", KeccakAvx2.Enabled ? "experimental AVX2" :
                KeccakSse2.Enabled ? "experimental SSE2" : "scalar");
#else
            if (Array.IndexOf(args, "--avx2-permutation") >= 0 || Array.IndexOf(args, "--sse2-permutation") >= 0)
                throw new InvalidOperationException("Build with ExperimentalAvx2Permutation=true to benchmark this path.");
            Console.WriteLine("Permutation: scalar");
#endif

            if (Array.IndexOf(args, "--jit-probe") >= 0)
            {
                using (SHA3 sha3 = SHA3.Create("SHA3-256"))
                    sha3.ComputeHash(new byte[136]);
                return;
            }

            foreach (int length in new[] { 32, 4096, 1024 * 1024 })
            {
                byte[] input = new byte[length];
                new Random(42).NextBytes(input);
                int iterations = length == 32 ? 100000 : Math.Max(16, 8 * 1024 * 1024 / length);
                using (SHA3 sha3 = SHA3.Create("SHA3-256"))
                    Measure("SHA3-256", length, iterations, () => sha3.ComputeHash(input), longRun);

                byte[] output = new byte[length == 32 ? 32 : length];
                using (var shake = new Shake256())
                    Measure("SHAKE256", length, iterations, () =>
                    {
                        shake.Reset();
                        shake.AppendData(input);
                        shake.Squeeze(output);
                    }, longRun);
            }
        }

        static void Measure(string name, int length, int iterations, Action action, bool longRun)
        {
            if (longRun)
            {
                MeasureLong(name, length, action);
                return;
            }

            for (int i = 0; i < Math.Min(iterations, 1000); i++)
                action();

            double[] samples = new double[5];
            for (int sample = 0; sample < samples.Length; sample++)
            {
                var timer = Stopwatch.StartNew();
                for (int i = 0; i < iterations; i++)
                    action();
                timer.Stop();
                samples[sample] = timer.Elapsed.TotalNanoseconds / iterations;
            }
            Array.Sort(samples);
            Console.WriteLine("{0,-9} {1,8} bytes: {2,12:F1} ns/op (median of 5; {3} iterations)",
                name, length, samples[2], iterations);
        }

        static void MeasureLong(string name, int length, Action action)
        {
            RunFor(action, TimeSpan.FromSeconds(3), out _);
            double[] samples = new double[5];
            long[] counts = new long[samples.Length];
            double[] durations = new double[samples.Length];
            for (int i = 0; i < samples.Length; i++)
            {
                durations[i] = RunFor(action, TimeSpan.FromSeconds(2), out counts[i]);
                samples[i] = durations[i] * 1_000_000_000 / counts[i];
            }
            Console.WriteLine("{0} {1} bytes samples ns/op: {2}", name, length,
                string.Join(", ", Array.ConvertAll(samples, x => x.ToString("F1"))));
            Console.WriteLine("  operations: {0}; elapsed seconds: {1}", string.Join(", ", counts),
                string.Join(", ", Array.ConvertAll(durations, x => x.ToString("F3"))));
        }

        static double RunFor(Action action, TimeSpan duration, out long count)
        {
            count = 0;
            var timer = Stopwatch.StartNew();
            do
            {
                for (int i = 0; i < 16; i++)
                    action();
                count += 16;
            }
            while (timer.Elapsed < duration);
            return timer.Elapsed.TotalSeconds;
        }
    }
}
