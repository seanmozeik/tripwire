import process from 'node:process';

type CpuClock = (previous?: NodeJS.CpuUsage) => NodeJS.CpuUsage;

interface CpuClocks {
  readonly cpuUsage: CpuClock;
  readonly threadCpuUsage?: CpuClock;
}

// A cold Bun process can compile parser code on several worker threads at once.
// Bill only the inspector's thread. Keep both readings on the same clock, even
// on older runtimes that lack the thread clock or expose an unsupported stub.
const selectCpuClock = (clocks: CpuClocks): CpuClock => {
  if (clocks.threadCpuUsage !== undefined) {
    try {
      clocks.threadCpuUsage();

      return clocks.threadCpuUsage.bind(clocks);
    } catch {
      return clocks.cpuUsage.bind(clocks);
    }
  }

  return clocks.cpuUsage.bind(clocks);
};

const inspectionCpuUsage = selectCpuClock(process);

export { inspectionCpuUsage, selectCpuClock };
