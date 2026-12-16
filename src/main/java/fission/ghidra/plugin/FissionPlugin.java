package fission.ghidra.plugin;

import docking.ComponentProvider;
import fission.ghidra.client.BridgeException;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;

/**
 * Ghidra host plugin for the Fission analysis and decompilation engine.
 *
 * <p>The plugin only bridges Ghidra events/status to the {@link FissionProvider}
 * panel. It never modifies Ghidra's own decompiler or analysis state.
 */
//@formatter:off
@PluginInfo(
	status = PluginStatus.STABLE,
	packageName = FissionPluginPackage.NAME,
	category = PluginCategoryNames.CODE_VIEWER,
	shortDescription = "Displays Fission decompilation for the current function.",
	description = "Starts a Fission analysis session in a separate Python process "
		+ "using the fission-python SDK and shows decompilation in a dedicated panel."
)
//@formatter:on
public class FissionPlugin extends ProgramPlugin {
	private final FissionProvider provider;

	public FissionPlugin(PluginTool tool) {
		super(tool);
		this.provider = new FissionProvider(this, tool);
	}

	@Override
	protected void init() {
		super.init();
		provider.setTitle("Fission Comparison");
		if (currentProgram != null) {
			provider.attachProgram(currentProgram);
		}
	}

	/** Navigate Ghidra's listing/decompiler to a Ghidra-space address offset. */
	public boolean goToHostAddress(long hostAddressOffset) {
		if (currentProgram == null || currentProgram.isClosed()) {
			return false;
		}
		Address address = currentProgram.getAddressFactory().getDefaultAddressSpace()
			.getAddress(hostAddressOffset);
		return address != null && goTo(address);
	}

	@Override
	protected void programActivated(Program program) {
		provider.attachProgram(program);
	}

	@Override
	protected void programClosed(Program program) {
		provider.programClosed(program);
	}

	@Override
	protected void locationChanged(ProgramLocation location) {
		if (location != null) {
			provider.locationChanged(location.getProgram(), location.getAddress());
		}
	}

	@Override
	protected void dispose() {
		provider.dispose();
		super.dispose();
	}

	/** Exposed for tests and tooling; not used by Ghidra itself. */
	public ComponentProvider getProvider() {
		return provider;
	}

	/** Exposed for tests and diagnostics. */
	public static String describeError(BridgeException error) {
		return "[" + error.code() + "] " + error.getMessage();
	}
}
