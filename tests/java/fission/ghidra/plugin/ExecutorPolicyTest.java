package fission.ghidra.plugin;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/** Verifies per-purpose executor queue policies without Ghidra dependencies. */
public final class ExecutorPolicyTest {
	private static int assertions;

	public static void main(String[] args) throws Exception {
		testLatestWinsDropsStaleQueuedWork();
		testPreserveAllNeverDropsTeardown();
		testAbortWhenFullRejectsExport();
		System.out.println("Executor policy tests passed (" + assertions + " assertions).");
	}

	private static void testLatestWinsDropsStaleQueuedWork() throws Exception {
		ThreadPoolExecutor executor = FissionExecutors.latestWins("test-analysis", 1);
		CountDownLatch firstStarted = new CountDownLatch(1);
		CountDownLatch releaseFirst = new CountDownLatch(1);
		List<String> ran = Collections.synchronizedList(new ArrayList<>());
		try {
			executor.execute(() -> {
				ran.add("first");
				firstStarted.countDown();
				await(releaseFirst);
			});
			check(firstStarted.await(5, TimeUnit.SECONDS), "latest-wins first started");
			executor.execute(() -> ran.add("stale1"));
			executor.execute(() -> ran.add("stale2"));
			executor.execute(() -> ran.add("latest"));
			releaseFirst.countDown();
			executor.shutdown();
			check(executor.awaitTermination(5, TimeUnit.SECONDS), "latest-wins terminated");
			check(ran.size() == 2, "latest-wins ran exactly two tasks");
			check(ran.get(0).equals("first"), "latest-wins kept running task");
			check(ran.get(1).equals("latest"), "latest-wins kept newest queued task");
		}
		finally {
			releaseFirst.countDown();
			executor.shutdownNow();
		}
	}

	private static void testPreserveAllNeverDropsTeardown() throws Exception {
		ThreadPoolExecutor executor = FissionExecutors.preserveAll("test-close");
		CountDownLatch firstStarted = new CountDownLatch(1);
		CountDownLatch releaseFirst = new CountDownLatch(1);
		List<Integer> ran = Collections.synchronizedList(new ArrayList<>());
		try {
			executor.execute(() -> {
				ran.add(0);
				firstStarted.countDown();
				await(releaseFirst);
			});
			check(firstStarted.await(5, TimeUnit.SECONDS), "preserve-all first started");
			for (int i = 1; i <= 12; i++) {
				int id = i;
				executor.execute(() -> ran.add(id));
			}
			releaseFirst.countDown();
			executor.shutdown();
			check(executor.awaitTermination(5, TimeUnit.SECONDS), "preserve-all terminated");
			check(ran.size() == 13, "preserve-all executed every task");
			check(ran.get(12) == 12, "preserve-all kept queue order");
		}
		finally {
			releaseFirst.countDown();
			executor.shutdownNow();
		}
	}

	private static void testAbortWhenFullRejectsExport() throws Exception {
		ThreadPoolExecutor executor = FissionExecutors.abortWhenFull("test-export", 1);
		CountDownLatch firstStarted = new CountDownLatch(1);
		CountDownLatch releaseFirst = new CountDownLatch(1);
		List<String> ran = Collections.synchronizedList(new ArrayList<>());
		try {
			executor.execute(() -> {
				ran.add("first");
				firstStarted.countDown();
				await(releaseFirst);
			});
			check(firstStarted.await(5, TimeUnit.SECONDS), "abort-first started");
			executor.execute(() -> ran.add("queued"));
			boolean rejected = false;
			try {
				executor.execute(() -> ran.add("rejected"));
			}
			catch (RejectedExecutionException expected) {
				rejected = true;
			}
			check(rejected, "abort-when-full rejected overflow");
			releaseFirst.countDown();
			executor.shutdown();
			check(executor.awaitTermination(5, TimeUnit.SECONDS), "abort-when-full terminated");
			check(ran.size() == 2, "abort-when-full kept accepted tasks");
			check(ran.get(0).equals("first") && ran.get(1).equals("queued"),
				"abort-when-full did not drop accepted work");
		}
		finally {
			releaseFirst.countDown();
			executor.shutdownNow();
		}
	}

	private static void await(CountDownLatch latch) {
		try {
			if (!latch.await(5, TimeUnit.SECONDS)) {
				throw new AssertionError("timed out waiting for latch");
			}
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new AssertionError("interrupted", e);
		}
	}

	private static void check(boolean condition, String name) {
		assertions++;
		if (!condition) {
			throw new AssertionError("failed: " + name);
		}
	}
}
