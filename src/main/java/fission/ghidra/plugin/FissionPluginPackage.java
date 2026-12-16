package fission.ghidra.plugin;

import fission.ghidra.client.AddressMapper;
import ghidra.framework.plugintool.util.PluginPackage;
import resources.Icons;

/** Registers the Fission plugin category in Ghidra's Configure tool dialog. */
public class FissionPluginPackage extends PluginPackage {
	public static final String NAME = "Fission";

	public FissionPluginPackage() {
		super(NAME, Icons.INFO_ICON,
			"Fission analysis and decompilation integration.", DEVELOPER_PRIORITY);
	}

	static String formatCommit(String commit) {
		if (commit == null || commit.isBlank()) {
			return "unknown";
		}
		return commit.length() > 12 ? commit.substring(0, 12) : commit;
	}

	static String address(long value) {
		return AddressMapper.toHex(value);
	}
}
