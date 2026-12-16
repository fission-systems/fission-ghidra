package fission.ghidra.compare;

/** Classification of one side-by-side comparison row. */
public enum RowKind {
	EQUAL,
	CHANGED,
	LEFT_ONLY,
	RIGHT_ONLY
}
