package fission.ghidra.compare;

/** Reproducibility metadata attached to a comparison result and JSON artifact. */
public record ComparisonMetadata(
		String programName,
		String programFormat,
		String programArch,
		int programBits,
		String binarySha256,
		String ghidraVersion,
		String sdkVersion,
		String engineVersion,
		String engineCommit,
		String fissionCodeLanguage,
		String fissionEngineUsed,
		boolean fissionFellBack,
		String fissionFallbackReason) {
}
