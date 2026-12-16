package fission.ghidra.host;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import fission.ghidra.client.AddressMapper;
import fission.ghidra.compare.AddressSpan;
import fission.ghidra.compare.SourceLine;
import fission.ghidra.compare.SourceLines;
import ghidra.app.decompiler.ClangLine;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.ClangTokenGroup;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitorAdapter;

/**
 * Read-only wrapper around Ghidra's existing decompiler for comparison output.
 *
 * <p>Ghidra's decompiler is used as-is; this service only runs it off the UI
 * thread and extracts source text plus line-to-address mappings from its
 * markup. It is never used to replace Ghidra's decompiler view.
 */
public final class GhidraDecompilerService implements AutoCloseable {
	private static final int DECOMPILE_TIMEOUT_SECONDS = 60;

	private final Program program;
	private final DecompInterface decompiler;
	private final String openError;
	private boolean closed;

	public GhidraDecompilerService(Program program) {
		this.program = program;
		DecompInterface instance = new DecompInterface();
		String error = null;
		try {
			instance.toggleCCode(true);
			instance.toggleSyntaxTree(true);
			if (!instance.openProgram(program)) {
				String message = instance.getLastMessage();
				error = "Ghidra decompiler could not open program"
					+ (message == null || message.isBlank() ? "" : ": " + message);
			}
		}
		catch (RuntimeException | LinkageError e) {
			error = "Ghidra decompiler failed to start: "
				+ e.getClass().getSimpleName() + ": " + e.getMessage();
		}
		this.decompiler = instance;
		this.openError = error;
	}

	public synchronized GhidraDecompilation decompile(long ghidraAddressOffset) {
		return decompile(ghidraAddressOffset, new CancellationToken());
	}

	public synchronized GhidraDecompilation decompile(long ghidraAddressOffset,
			CancellationToken cancellationToken) {
		if (closed) {
			return GhidraDecompilation.failure("Ghidra decompiler service is closed");
		}
		if (openError != null) {
			return GhidraDecompilation.failure(openError);
		}
		if (cancellationToken != null && cancellationToken.isCancelled()) {
			return GhidraDecompilation.failure("Ghidra decompilation cancelled");
		}
		Address address = program.getAddressFactory().getDefaultAddressSpace()
			.getAddress(ghidraAddressOffset);
		Function function = address == null
			? null
			: program.getFunctionManager().getFunctionContaining(address);
		if (function == null) {
			return GhidraDecompilation.failure(
				"No Ghidra function contains address " + AddressMapper.toHex(ghidraAddressOffset));
		}
		long functionEntry = function.getEntryPoint().getOffset();
		String functionName = function.getName();
		long functionSize = function.getBody().getNumAddresses();
		DecompileResults results;
		try {
			results = decompiler.decompileFunction(function, DECOMPILE_TIMEOUT_SECONDS,
				cancellationMonitor(cancellationToken));
		}
		catch (RuntimeException | LinkageError e) {
			return GhidraDecompilation.failure("Ghidra decompilation failed: "
				+ e.getClass().getSimpleName() + ": " + e.getMessage(),
				functionEntry, functionName, functionSize);
		}
		if (cancellationToken != null && cancellationToken.isCancelled()) {
			return GhidraDecompilation.failure("Ghidra decompilation cancelled",
				functionEntry, functionName, functionSize);
		}
		if (results == null) {
			return GhidraDecompilation.failure("Ghidra decompiler returned no result",
				functionEntry, functionName, functionSize);
		}
		if (!results.decompileCompleted()) {
			if (results.isCancelled()) {
				return GhidraDecompilation.failure("Ghidra decompilation cancelled",
					functionEntry, functionName, functionSize);
			}
			String reason = results.getErrorMessage();
			if (results.isTimedOut()) {
				reason = "timed out after " + DECOMPILE_TIMEOUT_SECONDS + " seconds";
			}
			else if (reason == null || reason.isBlank()) {
				reason = "decompilation did not complete";
			}
			return GhidraDecompilation.failure("Ghidra decompilation failed: " + reason,
				functionEntry, functionName, functionSize);
		}
		DecompiledFunction decompiled = results.getDecompiledFunction();
		String code = decompiled == null || decompiled.getC() == null
			? ""
			: decompiled.getC();
		Map<Integer, List<AddressSpan>> lineAddresses =
			collectLineAddresses(results.getCCodeMarkup());
		List<SourceLine> lines = SourceLines.fromCode(code, lineAddresses);
		if (lines.isEmpty()) {
			return GhidraDecompilation.failure("Ghidra decompiler produced no C output",
				functionEntry, functionName, functionSize);
		}
		return GhidraDecompilation.success(code, lines, functionEntry, functionName,
			functionSize);
	}

	private static Map<Integer, List<AddressSpan>> collectLineAddresses(ClangTokenGroup markup) {
		Map<Integer, List<AddressSpan>> lineAddresses = new LinkedHashMap<>();
		if (markup == null) {
			return lineAddresses;
		}
		Iterator<ClangToken> tokens = markup.tokenIterator(true);
		while (tokens.hasNext()) {
			ClangToken token = tokens.next();
			Address minAddress = token.getMinAddress();
			if (minAddress == null) {
				continue;
			}
			ClangLine line = token.getLineParent();
			if (line == null || line.getLineNumber() <= 0) {
				continue;
			}
			Address maxAddress = token.getMaxAddress();
			long start = minAddress.getOffset();
			long end = maxAddress == null ? start : maxAddress.getOffset();
			AddressSpan span = new AddressSpan(start, end);
			List<AddressSpan> spans = lineAddresses.computeIfAbsent(
				line.getLineNumber(), key -> new ArrayList<>());
			if (!spans.contains(span)) {
				spans.add(span);
			}
		}
		return lineAddresses;
	}

	/** Build the monitor passed to Ghidra's decompiler for cancellation tests. */
	public static TaskMonitorAdapter cancellationMonitor(CancellationToken cancellationToken) {
		if (cancellationToken == null) {
			return new TaskMonitorAdapter();
		}
		return new TaskMonitorAdapter() {
			@Override
			public boolean isCancelled() {
				return cancellationToken.isCancelled() || super.isCancelled();
			}

			@Override
			public void checkCancelled() throws CancelledException {
				if (isCancelled()) {
					throw new CancelledException("Ghidra decompilation cancelled");
				}
			}
		};
	}

	@Override
	public synchronized void close() {
		if (closed) {
			return;
		}
		closed = true;
		try {
			decompiler.dispose();
		}
		catch (RuntimeException ignored) {
			// The decompiler process may already have exited.
		}
	}
}
