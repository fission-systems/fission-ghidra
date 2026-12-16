package fission.ghidra.client;

/** fission-python SDK identity and compatibility reported by the bridge. */
public record SdkInfo(
		boolean available,
		boolean compatible,
		String version,
		String engineVersion,
		String engineCommit,
		String compatibilityMessage) {
}
