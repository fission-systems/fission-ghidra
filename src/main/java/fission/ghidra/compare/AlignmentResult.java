package fission.ghidra.compare;

import java.util.List;

/** Aligned rows, stats and algorithm used by {@link LineAligner}. */
public record AlignmentResult(List<AlignedRow> rows, DiffStats stats, String algorithm) {
	public AlignmentResult {
		rows = rows == null ? List.of() : List.copyOf(rows);
		algorithm = algorithm == null ? "unknown" : algorithm;
	}
}
