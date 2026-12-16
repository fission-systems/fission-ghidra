package fission.ghidra.compare;

/** Validity of a comparison for statistical use. */
public enum ComparisonStatus {
	VALID,
	IDENTITY_MISMATCH,
	ENGINE_FAILURE;

	public String wireValue() {
		return name().toLowerCase(java.util.Locale.ROOT);
	}
}
