package fission.ghidra.plugin;

import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/** Executor policies for the plugin's background work. */
final class FissionExecutors {
	private FissionExecutors() {
	}

	/**
	 * Analysis requests are latest-wins: when the bounded queue is full, drop
	 * the oldest queued task so the newest request is retained.
	 */
	static ThreadPoolExecutor latestWins(String name, int capacity) {
		return new ThreadPoolExecutor(1, 1, 0L, TimeUnit.MILLISECONDS,
			new ArrayBlockingQueue<>(capacity),
			daemonFactory(name),
			(runnable, executor) -> {
				if (executor.isShutdown()) {
					throw new RejectedExecutionException(name + " executor is shut down");
				}
				executor.getQueue().poll();
				executor.execute(runnable);
			});
	}

	/**
	 * Teardown tasks must never be discarded. The queue is unbounded because
	 * close tasks are infrequent; a rejected task during shutdown is thrown so
	 * the caller can fall back to a dedicated daemon thread.
	 */
	static ThreadPoolExecutor preserveAll(String name) {
		return new ThreadPoolExecutor(1, 1, 0L, TimeUnit.MILLISECONDS,
			new LinkedBlockingQueue<>(),
			daemonFactory(name),
			(runnable, executor) -> {
				throw new RejectedExecutionException(name + " executor is shut down");
			});
	}

	/**
	 * User-requested exports must not be silently dropped. A full bounded queue
	 * rejects the submission so the UI can notify the user and let them retry.
	 */
	static ThreadPoolExecutor abortWhenFull(String name, int capacity) {
		return new ThreadPoolExecutor(1, 1, 0L, TimeUnit.MILLISECONDS,
			new ArrayBlockingQueue<>(capacity),
			daemonFactory(name),
			(runnable, executor) -> {
				throw new RejectedExecutionException(name + " queue is full");
			});
	}

	private static ThreadFactory daemonFactory(String name) {
		AtomicInteger nextId = new AtomicInteger();
		return runnable -> {
			Thread thread = new Thread(runnable, name + "-" + nextId.incrementAndGet());
			thread.setDaemon(true);
			return thread;
		};
	}
}
