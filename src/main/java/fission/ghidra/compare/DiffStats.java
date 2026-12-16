package fission.ghidra.compare;

/** Line-level comparison statistics for one function. */
public record DiffStats(
		int leftLines,
		int rightLines,
		int equalLines,
		int changedLines,
		int leftOnlyLines,
		int rightOnlyLines,
		double similarity) {

	public static DiffStats of(int leftLines, int rightLines, int equalLines,
			int changedLines, int leftOnlyLines, int rightOnlyLines) {
		int total = leftLines + rightLines;
		double similarity = total == 0 ? 1.0 : (2.0 * equalLines) / total;
		return new DiffStats(leftLines, rightLines, equalLines, changedLines,
			leftOnlyLines, rightOnlyLines, similarity);
	}

	public String summary() {
		return String.format(java.util.Locale.ROOT,
			"lines %d / %d | equal %d | changed %d | only-left %d | only-right %d | similarity %.1f%%",
			leftLines, rightLines, equalLines, changedLines, leftOnlyLines, rightOnlyLines,
			similarity * 100.0);
	}
}
