using BenchmarkDotNet.Running;
using Beskar.Secrets.Synced.Benchmarks;

BenchmarkSwitcher.FromAssembly(typeof(SyncedClusterBenchmarks).Assembly).Run(args);
