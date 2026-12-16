package fission.ghidra.compare;

import java.util.List;

/** Aligned rows and stats produced by {@link LineAligner}. */
public record AlignmentResult(List<AlignedRow> rows, DiffStats stats) {
	public AlignmentResult {
		rows = rows == null ? List.of() : List.copyOf(rows);
	}
}
