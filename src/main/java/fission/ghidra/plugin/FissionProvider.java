package fission.ghidra.plugin;

import java.awt.event.KeyEvent;
import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.KeyStroke;
import javax.swing.SwingUtilities;

import docking.ActionContext;
import docking.ComponentProvider;
import docking.WindowPosition;
import docking.action.DockingAction;
import docking.action.KeyBindingData;
import docking.action.MenuData;
import docking.action.ToolBarData;
import fission.ghidra.client.AddressMapper;
import fission.ghidra.client.BridgeException;
import fission.ghidra.client.DecompilationResult;
import fission.ghidra.client.SessionInfo;
import fission.ghidra.compare.AddressSpan;
import fission.ghidra.compare.ComparisonExporter;
import fission.ghidra.compare.ComparisonMetadata;
import fission.ghidra.compare.ComparisonResult;
import fission.ghidra.compare.FunctionIdentity;
import fission.ghidra.compare.SourceLine;
import fission.ghidra.compare.SourceLines;
import fission.ghidra.host.CancellationToken;
import fission.ghidra.host.GhidraDecompilation;
import fission.ghidra.host.GhidraEnvironment;
import fission.ghidra.host.GhidraFissionSession;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import resources.Icons;

/**
 * Component provider and controller for the Ghidra/Fission comparison panel.
 *
 * <p>Swing state is confined to the Swing event thread. All file validation,
 * Fission SDK work, Ghidra decompilation and process teardown run on dedicated
 * background threads; responses are applied only if their program/decompile
 * generation is still current.
 */
public final class FissionProvider extends ComponentProvider {
	private static final int ANALYSIS_QUEUE_CAPACITY = 4;
	private static final int CLOSE_QUEUE_CAPACITY = 16;
	private static final int EXPORT_QUEUE_CAPACITY = 4;

	private final FissionPlugin plugin;
	private final FissionComparisonPanel panel;
	private final ThreadPoolExecutor analysisExecutor;
	private final ThreadPoolExecutor closeExecutor;
	private final ThreadPoolExecutor exportExecutor;
	private final AtomicLong attachGeneration = new AtomicLong();
	private final AtomicLong decompileGeneration = new AtomicLong();

	// Swing-thread state; disposed is read by background tasks too.
	private Program currentProgram;
	private Address lastAddress;
	private GhidraFissionSession session;
	private boolean opening;
	private volatile boolean disposed;
	private Long pendingEntry;
	private String pendingName;
	private Long currentRequestedEntry;
	private Future<?> pendingOpenTask;
	private Future<?> pendingDecompileTask;
	private CancellationToken activeToken;

	public FissionProvider(FissionPlugin plugin, PluginTool tool) {
		super(tool, "Fission Comparison", plugin.getName());
		this.plugin = plugin;
		this.panel = new FissionComparisonPanel();
		this.analysisExecutor =
			newBoundedSingleThreadExecutor("Fission-Analysis", ANALYSIS_QUEUE_CAPACITY);
		this.closeExecutor =
			newBoundedSingleThreadExecutor("Fission-Close", CLOSE_QUEUE_CAPACITY);
		this.exportExecutor =
			newBoundedSingleThreadExecutor("Fission-Export", EXPORT_QUEUE_CAPACITY);
		panel.setRowSelectionListener(this::handleRowClicked);

		setDefaultWindowPosition(WindowPosition.RIGHT);
		setVisible(true);
		createActions();
	}

	private static ThreadPoolExecutor newBoundedSingleThreadExecutor(String name, int capacity) {
		return new ThreadPoolExecutor(1, 1, 0L, TimeUnit.MILLISECONDS,
			new ArrayBlockingQueue<>(capacity),
			runnable -> {
				Thread thread = new Thread(runnable, name);
				thread.setDaemon(true);
				return thread;
			},
			(runnable, executor) -> {
				if (executor.isShutdown()) {
					throw new RejectedExecutionException(name + " executor is shut down");
				}
				// Keep the latest work when an executor queue reaches its bound.
				executor.getQueue().poll();
				executor.execute(runnable);
			});
	}

	private void cancelInFlightWork() {
		cancelPending(pendingDecompileTask);
		pendingDecompileTask = null;
		if (activeToken != null) {
			activeToken.cancel();
			activeToken = null;
		}
	}

	private void createActions() {
		DockingAction decompileAction = new DockingAction("Compare Current Function",
			getOwner()) {
			@Override
			public void actionPerformed(ActionContext context) {
				refresh();
			}
		};
		decompileAction.setToolBarData(
			new ToolBarData(Icons.REFRESH_ICON, null, "Compare current function with Fission"));
		decompileAction.setMenuBarData(new MenuData(
			new String[] { "Fission", "Compare Current Function" }, null, "Fission"));
		decompileAction.setDescription("Compare Ghidra and Fission decompilation for the current function");
		decompileAction.setKeyBindingData(
			new KeyBindingData(KeyStroke.getKeyStroke(KeyEvent.VK_F8, 0)));
		decompileAction.markHelpUnnecessary();
		decompileAction.setEnabled(true);
		addLocalAction(decompileAction);

		DockingAction exportAction = new DockingAction("Export Comparison JSON", getOwner()) {
			@Override
			public void actionPerformed(ActionContext context) {
				exportComparison();
			}
		};
		exportAction.setToolBarData(
			new ToolBarData(Icons.SAVE_ICON, null, "Export comparison as a JSON artifact"));
		exportAction.setMenuBarData(new MenuData(
			new String[] { "Fission", "Export Comparison JSON..." }, null, "Fission"));
		exportAction.setDescription("Export the current comparison result as JSON");
		exportAction.markHelpUnnecessary();
		exportAction.setEnabled(true);
		addLocalAction(exportAction);
	}

	@Override
	public JComponent getComponent() {
		return panel;
	}

	public void attachProgram(Program program) {
		if (disposed || program == null) {
			return;
		}
		boolean sameProgram = program == currentProgram;
		if (sameProgram && (opening || session != null)) {
			return;
		}
		if (session != null) {
			GhidraFissionSession previous = session;
			session = null;
			closeSessionAsync(previous);
		}
		if (!sameProgram) {
			currentProgram = program;
			lastAddress = null;
			pendingEntry = null;
			pendingName = null;
			currentRequestedEntry = null;
		}
		cancelPending(pendingOpenTask);
		cancelInFlightWork();
		opening = true;
		decompileGeneration.incrementAndGet();
		long attachId = attachGeneration.incrementAndGet();
		panel.showLoading("Loading Fission session: " + program.getName(),
			"Starting Python bridge and loading binary with fission-python...");

		pendingOpenTask = submitAnalysis(() -> {
			// Drop queued work for a program that is no longer current before
			// validating the file or starting another Python process.
			if (disposed || attachId != attachGeneration.get()) {
				return;
			}
			try {
				GhidraFissionSession opened = GhidraFissionSession.open(program);
				SwingUtilities.invokeLater(() -> handleOpened(program, attachId, opened));
			}
			catch (BridgeException e) {
				SwingUtilities.invokeLater(
					() -> handleOpenFailure(program, attachId, formatError(e)));
			}
			catch (RuntimeException e) {
				String message = e.getClass().getSimpleName() + ": " + e.getMessage();
				Msg.warn(this, "Unexpected Fission session failure", e);
				SwingUtilities.invokeLater(() -> handleOpenFailure(program, attachId, message));
			}
		});
	}

	private void handleOpened(Program program, long attachId, GhidraFissionSession opened) {
		if (disposed || attachId != attachGeneration.get() || program != currentProgram) {
			closeSessionAsync(opened);
			return;
		}
		opening = false;
		session = opened;
		if (pendingEntry != null) {
			long entry = pendingEntry;
			String name = pendingName != null
				? pendingName
				: AddressMapper.toHex(entry);
			pendingEntry = null;
			pendingName = null;
			requestDecompile(program, entry, name, true);
		}
		else {
			panel.showReady(opened.info(), program.getName());
		}
	}

	private void handleOpenFailure(Program program, long attachId, String message) {
		if (disposed || attachId != attachGeneration.get() || program != currentProgram) {
			return;
		}
		opening = false;
		session = null;
		panel.showError("Fission session failed", message);
	}

	public void programClosed(Program program) {
		if (program == null || program != currentProgram) {
			return;
		}
		cancelPending(pendingOpenTask);
		pendingOpenTask = null;
		cancelInFlightWork();
		attachGeneration.incrementAndGet();
		decompileGeneration.incrementAndGet();
		if (session != null) {
			GhidraFissionSession previous = session;
			session = null;
			closeSessionAsync(previous);
		}
		currentProgram = null;
		lastAddress = null;
		opening = false;
		pendingEntry = null;
		pendingName = null;
		currentRequestedEntry = null;
		panel.showMessage("Fission", "No program open.");
	}

	public void locationChanged(Program program, Address address) {
		if (disposed || program == null || address == null || program != currentProgram) {
			return;
		}
		lastAddress = address;
		Function function = program.getFunctionManager().getFunctionContaining(address);
		if (function == null) {
			decompileGeneration.incrementAndGet();
			currentRequestedEntry = null;
			pendingEntry = null;
			pendingName = null;
			if (opening) {
				return;
			}
			if (session != null) {
				panel.showMessage("No function at " + AddressMapper.toHex(address.getOffset()),
					"Place the cursor inside a function to compare decompilation with Fission.");
			}
			return;
		}

		long entryOffset = function.getEntryPoint().getOffset();
		String name = function.getName();
		if (opening) {
			pendingEntry = entryOffset;
			pendingName = name;
			panel.showLoading("Waiting for Fission session",
				name + " @ " + AddressMapper.toHex(entryOffset));
			return;
		}
		if (session == null) {
			// Keep the selected function so a retry/refresh decompiles it.
			pendingEntry = entryOffset;
			pendingName = name;
			return;
		}
		if (currentRequestedEntry != null && currentRequestedEntry.longValue() == entryOffset) {
			panel.highlightHostAddress(address.getOffset(), session.mapper());
			return;
		}
		requestDecompile(program, entryOffset, name, false);
	}

	/** Toolbar action: compare the current function, retrying a failed session. */
	public void refresh() {
		if (disposed || currentProgram == null) {
			return;
		}
		Function function = lastAddress == null
			? null
			: currentProgram.getFunctionManager().getFunctionContaining(lastAddress);
		if (function == null) {
			panel.showMessage("Fission",
				"Place the cursor inside a function, then run Compare Current Function.");
			return;
		}
		long entryOffset = function.getEntryPoint().getOffset();
		String name = function.getName();
		pendingEntry = entryOffset;
		pendingName = name;
		if (session == null) {
			if (!opening) {
				attachProgram(currentProgram);
			}
			return;
		}
		requestDecompile(currentProgram, entryOffset, name, true);
	}

	private void requestDecompile(Program program, long entryOffset, String functionName,
			boolean force) {
		if (disposed || program != currentProgram) {
			return;
		}
		if (session == null) {
			pendingEntry = entryOffset;
			pendingName = functionName;
			return;
		}
		if (!force && currentRequestedEntry != null
				&& currentRequestedEntry.longValue() == entryOffset) {
			return;
		}
		GhidraFissionSession active = session;
		long generation = decompileGeneration.incrementAndGet();
		currentRequestedEntry = entryOffset;
		pendingEntry = null;
		pendingName = null;
		panel.showLoading(functionName + " @ " + AddressMapper.toHex(entryOffset),
			"Decompiling with Ghidra and Fission...");

		cancelInFlightWork();
		CancellationToken token = new CancellationToken();
		activeToken = token;
		pendingDecompileTask = submitAnalysis(() -> {
			// Latest-wins scheduling: a queued request that has been superseded
			// returns here without touching either decompiler.
			if (isStale(generation) || token.isCancelled()) {
				return;
			}
			DecompilationResult fissionResult = null;
			String fissionError = null;
			boolean fissionFatal = false;
			try {
				fissionResult = active.decompileHostAddress(entryOffset);
			}
			catch (BridgeException e) {
				fissionError = formatError(e);
				fissionFatal = e.isSessionFatal();
			}
			catch (RuntimeException e) {
				fissionError = e.getClass().getSimpleName() + ": " + e.getMessage();
			}
			if (isStale(generation) || token.isCancelled()) {
				return;
			}
			GhidraDecompilation ghidraResult;
			try {
				ghidraResult = active.decompileGhidraHostAddress(entryOffset, token);
			}
			catch (RuntimeException e) {
				ghidraResult = GhidraDecompilation.failure(
					e.getClass().getSimpleName() + ": " + e.getMessage());
			}
			if (isStale(generation) || token.isCancelled()) {
				return;
			}
			try {
				ComparisonResult comparison = buildComparison(program, active, entryOffset,
					functionName, ghidraResult, fissionResult, fissionError);
				boolean fatal = fissionFatal;
				SwingUtilities.invokeLater(() -> handleComparison(program, generation, active,
					entryOffset, functionName, comparison, fatal));
			}
			catch (RuntimeException e) {
				Msg.warn(this, "Unexpected comparison build failure", e);
				String message = e.getClass().getSimpleName() + ": " + e.getMessage();
				SwingUtilities.invokeLater(() -> handleDecompileFailure(program, generation, active,
					new BridgeException("internal_error", message, e)));
			}
		});
	}

	private boolean isStale(long generation) {
		return disposed || generation != decompileGeneration.get();
	}

	private static ComparisonResult buildComparison(Program program, GhidraFissionSession session,
			long entryOffset, String functionName, GhidraDecompilation ghidraResult,
			DecompilationResult fissionResult, String fissionError) {
		AddressMapper mapper = session.mapper();
		SessionInfo info = session.info();
		long mappedEntry = mapper.toFission(entryOffset);
		List<SourceLine> fissionLines = List.of();
		String fissionCode = "";
		if (fissionResult != null) {
			Map<Integer, List<AddressSpan>> fissionLineAddresses =
				SourceLines.fromFissionMappings(fissionResult.lineMappings());
			fissionLines = SourceLines.fromCode(fissionResult.code(), fissionLineAddresses);
			fissionCode = fissionResult.code();
		}
		List<SourceLine> ghidraLines =
			ghidraResult.success() ? ghidraResult.lines() : List.of();
		String ghidraName = ghidraResult.functionName().isBlank()
			? functionName
			: ghidraResult.functionName();
		long ghidraFunctionEntry = ghidraResult.functionEntry() >= 0
			? ghidraResult.functionEntry()
			: entryOffset;
		String fissionName = fissionResult != null ? fissionResult.name() : "";
		long fissionAddress = fissionResult != null ? fissionResult.address() : mappedEntry;
		long fissionSize = fissionResult != null ? fissionResult.size() : 0;
		FunctionIdentity identity = FunctionIdentity.evaluate(
			ghidraName, ghidraFunctionEntry, ghidraResult.functionSize(),
			fissionName, fissionAddress, fissionSize, mappedEntry, fissionError);
		ComparisonMetadata metadata = new ComparisonMetadata(
			program.getName(), info.format(), info.arch(), info.bits(),
			session.binarySha256(), GhidraEnvironment.versionString(),
			info.sdkVersion(), info.engineVersion(), info.engineCommit(),
			fissionResult != null ? fissionResult.codeLanguage() : null,
			fissionResult != null ? fissionResult.engineUsed() : null,
			fissionResult != null && fissionResult.fellBack(),
			fissionResult != null ? fissionResult.fallbackReason() : null);
		return ComparisonResult.create(
			identity,
			entryOffset,
			mappedEntry,
			mapper.hostImageBase(),
			mapper.fissionImageBase(),
			metadata,
			ghidraResult.code(),
			fissionCode,
			ghidraResult.success() ? null : ghidraResult.errorMessage(),
			fissionError,
			ghidraLines,
			fissionLines);
	}

	private void handleComparison(Program program, long generation,
			GhidraFissionSession active, long entryOffset, String functionName,
			ComparisonResult comparison, boolean fissionFatal) {
		if (disposed || generation != decompileGeneration.get() || program != currentProgram
				|| session != active) {
			return;
		}
		panel.showComparison(comparison);
		if (lastAddress != null) {
			panel.highlightHostAddress(lastAddress.getOffset(), active.mapper());
		}
		if (fissionFatal && session == active) {
			session = null;
			currentRequestedEntry = null;
			closeSessionAsync(active);
		}
	}

	private void handleRowClicked(int row, boolean fromLeft) {
		if (disposed || session == null) {
			return;
		}
		ComparisonResult result = panel.currentResult();
		if (result == null) {
			return;
		}
		AddressMapper mapper = session.mapper();
		panel.setStatusText(result.addressSummary(row, mapper));
		long hostAddress = result.hostAddressForRow(row, fromLeft, mapper);
		if (hostAddress != -1L) {
			plugin.goToHostAddress(hostAddress);
		}
	}

	private void exportComparison() {
		ComparisonResult result = panel.currentResult();
		if (result == null) {
			panel.setStatusText("No comparison result to export.");
			return;
		}
		JFileChooser chooser = new JFileChooser();
		chooser.setDialogTitle("Export Fission Comparison JSON");
		chooser.setSelectedFile(new File(panel.suggestedExportFileName()));
		if (chooser.showSaveDialog(panel) != JFileChooser.APPROVE_OPTION) {
			return;
		}
		File selected = chooser.getSelectedFile();
		Path target = selected.toPath();
		if (!selected.getName().toLowerCase(java.util.Locale.ROOT).endsWith(".json")) {
			target = target.resolveSibling(selected.getName() + ".json");
		}
		final Path exportTarget = target;
		panel.setStatusText("Exporting comparison artifact...");
		try {
			exportExecutor.execute(() -> {
				try {
					ComparisonExporter.write(result, exportTarget);
					SwingUtilities.invokeLater(
						() -> panel.setStatusText("Exported comparison artifact: " + exportTarget));
				}
				catch (IOException e) {
					SwingUtilities.invokeLater(() -> Msg.showError(this, panel, "Export failed",
						"Could not write comparison artifact: " + e.getMessage(), e));
				}
				catch (RuntimeException e) {
					SwingUtilities.invokeLater(() -> Msg.showError(this, panel, "Export failed",
						"Unexpected export failure: " + e.getMessage(), e));
				}
			});
		}
		catch (RejectedExecutionException e) {
			panel.setStatusText("Export failed: plugin is shutting down.");
		}
	}

	private void handleDecompileFailure(Program program, long generation,
			GhidraFissionSession active, BridgeException error) {
		if (disposed || generation != decompileGeneration.get() || program != currentProgram
				|| session != active) {
			return;
		}
		if (error.isSessionFatal()) {
			if (session == active) {
				session = null;
				closeSessionAsync(active);
			}
			currentRequestedEntry = null;
			panel.showError("Fission session lost",
				formatError(error) + "\n\nRun Compare Current Function to start a new session.");
		}
		else {
			panel.showError("Fission decompilation failed", formatError(error));
		}
	}

	private Future<?> submitAnalysis(Runnable task) {
		try {
			return analysisExecutor.submit(task);
		}
		catch (RejectedExecutionException ignored) {
			// Plugin is shutting down; no new work should be queued.
			return null;
		}
	}

	private static void cancelPending(Future<?> future) {
		if (future != null) {
			future.cancel(false);
		}
	}

	/**
	 * Process/transport teardown is kept off the Swing event thread because
	 * closing a bridge may wait for the child process to exit.
	 */
	private void closeSessionAsync(GhidraFissionSession target) {
		if (target == null) {
			return;
		}
		Runnable task = () -> {
			try {
				target.close();
			}
			catch (RuntimeException e) {
				Msg.warn(this, "Failed to close Fission session", e);
			}
		};
		try {
			closeExecutor.execute(task);
		}
		catch (RejectedExecutionException e) {
			// The close executor is already shut down; still keep teardown off EDT.
			Thread closer = new Thread(task, "Fission-Close");
			closer.setDaemon(true);
			closer.start();
		}
	}

	private static String formatError(BridgeException error) {
		return "[" + error.code() + "] " + error.getMessage();
	}

	public void dispose() {
		disposed = true;
		cancelPending(pendingOpenTask);
		pendingOpenTask = null;
		cancelInFlightWork();
		attachGeneration.incrementAndGet();
		decompileGeneration.incrementAndGet();
		if (session != null) {
			GhidraFissionSession previous = session;
			session = null;
			closeSessionAsync(previous);
		}
		analysisExecutor.shutdownNow();
		closeExecutor.shutdown();
		exportExecutor.shutdown();
	}
}
