using BenchmarkDotNet.Running;
using Beskar.Secrets.Benchmarks;

BenchmarkSwitcher.FromAssembly(typeof(CoreSecretsBenchmarks).Assembly).Run(args);
