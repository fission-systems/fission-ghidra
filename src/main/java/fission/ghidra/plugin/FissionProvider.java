package fission.ghidra.plugin;

import java.awt.event.KeyEvent;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicLong;

import javax.swing.JComponent;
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
import fission.ghidra.host.GhidraFissionSession;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import resources.Icons;

/**
 * Component provider and controller for the Fission decompilation panel.
 *
 * <p>Swing state is confined to the Swing event thread. All bridge and SDK
 * work runs on a single background analysis thread, and responses are applied
 * only if their program/decompile generation is still current.
 */
public final class FissionProvider extends ComponentProvider {
	private final FissionPlugin plugin;
	private final FissionResultPanel panel;
	private final ExecutorService analysisExecutor;
	private final ExecutorService closeExecutor;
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

	public FissionProvider(FissionPlugin plugin, PluginTool tool) {
		super(tool, "Fission Decompiler", plugin.getName());
		this.plugin = plugin;
		this.panel = new FissionResultPanel();
		this.analysisExecutor = Executors.newSingleThreadExecutor(runnable -> {
			Thread thread = new Thread(runnable, "Fission-Analysis");
			thread.setDaemon(true);
			return thread;
		});
		this.closeExecutor = Executors.newSingleThreadExecutor(runnable -> {
			Thread thread = new Thread(runnable, "Fission-Close");
			thread.setDaemon(true);
			return thread;
		});

		setDefaultWindowPosition(WindowPosition.RIGHT);
		setVisible(true);
		createActions();
	}

	private void createActions() {
		DockingAction decompileAction = new DockingAction("Decompile Current Function",
			getOwner()) {
			@Override
			public void actionPerformed(ActionContext context) {
				refresh();
			}
		};
		decompileAction.setToolBarData(
			new ToolBarData(Icons.REFRESH_ICON, null, "Decompile current function with Fission"));
		decompileAction.setMenuBarData(new MenuData(
			new String[] { "Fission", "Decompile Current Function" }, null, "Fission"));
		decompileAction.setDescription("Decompile the current function with the Fission engine");
		decompileAction.setKeyBindingData(
			new KeyBindingData(KeyStroke.getKeyStroke(KeyEvent.VK_F8, 0)));
		decompileAction.markHelpUnnecessary();
		decompileAction.setEnabled(true);
		addLocalAction(decompileAction);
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
		opening = true;
		decompileGeneration.incrementAndGet();
		long attachId = attachGeneration.incrementAndGet();
		panel.showLoading("Loading Fission session: " + program.getName(),
			"Starting Python bridge and loading binary with fission-python...");

		submitAnalysis(() -> {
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
					"Place the cursor inside a function to decompile it with Fission.");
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
			return;
		}
		requestDecompile(program, entryOffset, name, false);
	}

	/** Toolbar action: decompile the current function, retrying a failed session. */
	public void refresh() {
		if (disposed || currentProgram == null) {
			return;
		}
		Function function = lastAddress == null
			? null
			: currentProgram.getFunctionManager().getFunctionContaining(lastAddress);
		if (function == null) {
			panel.showMessage("Fission",
				"Place the cursor inside a function, then run Decompile Current Function.");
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
			"Decompiling with Fission...");

		submitAnalysis(() -> {
			// Latest-wins scheduling: a queued request that has been superseded
			// returns here without touching the bridge or delaying newer work.
			if (disposed || generation != decompileGeneration.get()) {
				return;
			}
			try {
				DecompilationResult result = active.decompileHostAddress(entryOffset);
				SwingUtilities.invokeLater(
					() -> handleDecompiled(program, generation, active, entryOffset, functionName,
						result));
			}
			catch (BridgeException e) {
				SwingUtilities.invokeLater(
					() -> handleDecompileFailure(program, generation, active, e));
			}
			catch (RuntimeException e) {
				Msg.warn(this, "Unexpected Fission decompilation failure", e);
				String message = e.getClass().getSimpleName() + ": " + e.getMessage();
				SwingUtilities.invokeLater(() -> handleDecompileFailure(program, generation, active,
					new BridgeException("internal_error", message, e)));
			}
		});
	}

	private void handleDecompiled(Program program, long generation,
			GhidraFissionSession active, long entryOffset, String functionName,
			DecompilationResult result) {
		if (disposed || generation != decompileGeneration.get() || program != currentProgram
				|| session != active) {
			return;
		}
		panel.showDecompilation(functionName, entryOffset, result, active.info());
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
				formatError(error) + "\n\nRun Decompile Current Function to start a new session.");
		}
		else {
			panel.showError("Fission decompilation failed", formatError(error));
		}
	}

	private void submitAnalysis(Runnable task) {
		try {
			analysisExecutor.execute(task);
		}
		catch (RejectedExecutionException ignored) {
			// Plugin is shutting down; no new work should be queued.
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
		attachGeneration.incrementAndGet();
		decompileGeneration.incrementAndGet();
		if (session != null) {
			GhidraFissionSession previous = session;
			session = null;
			closeSessionAsync(previous);
		}
		analysisExecutor.shutdownNow();
		closeExecutor.shutdown();
	}
}
