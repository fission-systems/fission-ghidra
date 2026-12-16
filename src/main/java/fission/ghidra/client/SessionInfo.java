package fission.ghidra.client;

/** Metadata for an opened Fission binary session. */
public record SessionInfo(
		String path,
		String format,
		String arch,
		int bits,
		String endian,
		String processor,
		String language,
		long imageBase,
		long entryPoint,
		long size,
		int sectionCount,
		int functionCount,
		String sdkVersion,
		String engineVersion,
		String engineCommit) {
}
