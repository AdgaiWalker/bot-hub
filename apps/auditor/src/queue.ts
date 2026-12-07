/**
 * 单并发 FIFO 串行任务队列（防止 2C2G 小主机并发审稿/沙盒爆内存）。
 */
export class SerialQueue {
  private tail: Promise<void> = Promise.resolve();
  private pending = 0;

  get size(): number {
    return this.pending;
  }

  enqueue<T>(task: () => Promise<T>): Promise<T> {
    this.pending += 1;
    const run = this.tail.then(task, task);
    this.tail = run.then(
      () => {
        this.pending -= 1;
      },
      () => {
        this.pending -= 1;
      },
    );
    return run;
  }

  /** 等待当前已入队的所有任务完成 */
  drain(): Promise<void> {
    return this.tail;
  }
}
