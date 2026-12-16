package fission.ghidra.host;

import java.util.concurrent.atomic.AtomicBoolean;

/** Cooperative cancellation signal for an in-flight Ghidra decompilation. */
public final class CancellationToken {
	private final AtomicBoolean cancelled = new AtomicBoolean(false);

	public void cancel() {
		cancelled.set(true);
	}

	public boolean isCancelled() {
		return cancelled.get();
	}
}
