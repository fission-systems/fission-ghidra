package fission.ghidra.compare;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Line-level alignment for two decompiler outputs.
 *
 * <p>Uses a Myers shortest-edit-script diff, then pairs adjacent deletions and
 * insertions into {@link RowKind#CHANGED} rows and computes a simple prefix /
 * suffix inline highlight for each changed pair. Very large outputs fall back
 * to a positional pairing to keep memory use bounded.
 */
public final class LineAligner {
	/** Maximum combined line count for attempting Myers alignment. */
	public static final int MAX_LINES_FOR_MYERS = 4000;
	/** Hard budget for Myers trace arrays; exceeding it falls back to positional pairing. */
	public static final long MAX_TRACE_BYTES = 32L * 1024 * 1024;
	public static final String ALGORITHM_MYERS = "myers";
	public static final String ALGORITHM_FALLBACK_LINES = "positional_fallback_lines";
	public static final String ALGORITHM_FALLBACK_MEMORY = "positional_fallback_memory";
	public static final String ALGORITHM_EMPTY = "empty";

	private LineAligner() {
	}

	public static AlignmentResult align(List<SourceLine> left, List<SourceLine> right) {
		List<SourceLine> l = left == null ? List.of() : left;
		List<SourceLine> r = right == null ? List.of() : right;
		List<AlignedRow> rows;
		String algorithm;
		if (l.isEmpty() && r.isEmpty()) {
			rows = List.of();
			algorithm = ALGORITHM_EMPTY;
		}
		else if (l.size() + r.size() > MAX_LINES_FOR_MYERS) {
			rows = fallback(l, r);
			algorithm = ALGORITHM_FALLBACK_LINES;
		}
		else {
			List<Op> operations = diff(l, r);
			if (operations == null) {
				rows = fallback(l, r);
				algorithm = ALGORITHM_FALLBACK_MEMORY;
			}
			else {
				rows = fromOperations(operations);
				algorithm = ALGORITHM_MYERS;
			}
		}
		return new AlignmentResult(rows, stats(rows, l.size(), r.size()), algorithm);
	}

	private enum OpType {
		EQUAL, DELETE, INSERT
	}

	private record Op(OpType type, SourceLine left, SourceLine right) {
		static Op equal(SourceLine left, SourceLine right) {
			return new Op(OpType.EQUAL, left, right);
		}

		static Op delete(SourceLine left) {
			return new Op(OpType.DELETE, left, null);
		}

		static Op insert(SourceLine right) {
			return new Op(OpType.INSERT, null, right);
		}
	}

	private static boolean sameText(SourceLine left, SourceLine right) {
		return left.text().stripTrailing().equals(right.text().stripTrailing());
	}

	private static List<Op> diff(List<SourceLine> left, List<SourceLine> right) {
		int n = left.size();
		int m = right.size();
		int max = n + m;
		int offset = max;
		int[] v = new int[2 * max + 2];
		long bytesPerStep = (long) v.length * Integer.BYTES;
		List<int[]> trace = new ArrayList<>();

		for (int d = 0; d <= max; d++) {
			if ((long) (d + 1) * bytesPerStep > MAX_TRACE_BYTES) {
				return null;
			}
			trace.add(v.clone());
			for (int k = -d; k <= d; k += 2) {
				int x;
				if (k == -d || (k != d && v[offset + k - 1] < v[offset + k + 1])) {
					x = v[offset + k + 1];
				}
				else {
					x = v[offset + k - 1] + 1;
				}
				int y = x - k;
				while (x < n && y < m && sameText(left.get(x), right.get(y))) {
					x++;
					y++;
				}
				v[offset + k] = x;
				if (x >= n && y >= m) {
					return backtrack(trace, offset, n, m, left, right);
				}
			}
		}
		return null;
	}

	private static List<Op> backtrack(List<int[]> trace, int offset, int n, int m,
			List<SourceLine> left, List<SourceLine> right) {
		List<Op> ops = new ArrayList<>();
		int x = n;
		int y = m;
		for (int d = trace.size() - 1; d >= 0; d--) {
			int[] v = trace.get(d);
			if (d == 0) {
				while (x > 0 && y > 0) {
					ops.add(Op.equal(left.get(x - 1), right.get(y - 1)));
					x--;
					y--;
				}
				break;
			}
			int k = x - y;
			int prevK;
			if (k == -d || (k != d && v[offset + k - 1] < v[offset + k + 1])) {
				prevK = k + 1;
			}
			else {
				prevK = k - 1;
			}
			int prevX = v[offset + prevK];
			int prevY = prevX - prevK;
			while (x > prevX && y > prevY) {
				ops.add(Op.equal(left.get(x - 1), right.get(y - 1)));
				x--;
				y--;
			}
			if (x == prevX) {
				ops.add(Op.insert(right.get(y - 1)));
				y--;
			}
			else {
				ops.add(Op.delete(left.get(x - 1)));
				x--;
			}
		}
		Collections.reverse(ops);
		return ops;
	}

	private static List<AlignedRow> fromOperations(List<Op> ops) {
		List<AlignedRow> rows = new ArrayList<>();
		List<SourceLine> deleted = new ArrayList<>();
		List<SourceLine> inserted = new ArrayList<>();
		for (Op op : ops) {
			switch (op.type()) {
				case EQUAL -> {
					flushBlock(rows, deleted, inserted);
					rows.add(equalRow(rows.size(), op.left(), op.right()));
				}
				case DELETE -> deleted.add(op.left());
				case INSERT -> inserted.add(op.right());
			}
		}
		flushBlock(rows, deleted, inserted);
		return List.copyOf(rows);
	}

	private static void flushBlock(List<AlignedRow> rows, List<SourceLine> deleted,
			List<SourceLine> inserted) {
		if (deleted.isEmpty() && inserted.isEmpty()) {
			return;
		}
		int pairs = Math.min(deleted.size(), inserted.size());
		for (int i = 0; i < pairs; i++) {
			rows.add(changedRow(rows.size(), deleted.get(i), inserted.get(i)));
		}
		for (int i = pairs; i < deleted.size(); i++) {
			rows.add(new AlignedRow(rows.size(), RowKind.LEFT_ONLY, deleted.get(i), null,
				AlignedRow.NO_INLINE_CHANGE, AlignedRow.NO_INLINE_CHANGE,
				AlignedRow.NO_INLINE_CHANGE, AlignedRow.NO_INLINE_CHANGE));
		}
		for (int i = pairs; i < inserted.size(); i++) {
			rows.add(new AlignedRow(rows.size(), RowKind.RIGHT_ONLY, null, inserted.get(i),
				AlignedRow.NO_INLINE_CHANGE, AlignedRow.NO_INLINE_CHANGE,
				AlignedRow.NO_INLINE_CHANGE, AlignedRow.NO_INLINE_CHANGE));
		}
		deleted.clear();
		inserted.clear();
	}

	private static AlignedRow equalRow(int index, SourceLine left, SourceLine right) {
		return new AlignedRow(index, RowKind.EQUAL, left, right,
			AlignedRow.NO_INLINE_CHANGE, AlignedRow.NO_INLINE_CHANGE,
			AlignedRow.NO_INLINE_CHANGE, AlignedRow.NO_INLINE_CHANGE);
	}

	private static AlignedRow changedRow(int index, SourceLine left, SourceLine right) {
		String leftText = left.text();
		String rightText = right.text();
		int leftLength = leftText.length();
		int rightLength = rightText.length();
		int minLength = Math.min(leftLength, rightLength);

		int prefix = 0;
		while (prefix < minLength && leftText.charAt(prefix) == rightText.charAt(prefix)) {
			prefix++;
		}
		int suffix = 0;
		int maxSuffix = minLength - prefix;
		while (suffix < maxSuffix
				&& leftText.charAt(leftLength - 1 - suffix) == rightText.charAt(rightLength - 1 - suffix)) {
			suffix++;
		}
		return new AlignedRow(index, RowKind.CHANGED, left, right,
			prefix, leftLength - suffix, prefix, rightLength - suffix);
	}

	private static List<AlignedRow> fallback(List<SourceLine> left, List<SourceLine> right) {
		List<AlignedRow> rows = new ArrayList<>();
		int count = Math.max(left.size(), right.size());
		for (int i = 0; i < count; i++) {
			SourceLine l = i < left.size() ? left.get(i) : null;
			SourceLine r = i < right.size() ? right.get(i) : null;
			if (l != null && r != null) {
				rows.add(sameText(l, r) ? equalRow(rows.size(), l, r)
					: changedRow(rows.size(), l, r));
			}
			else if (l != null) {
				rows.add(new AlignedRow(rows.size(), RowKind.LEFT_ONLY, l, null,
					AlignedRow.NO_INLINE_CHANGE, AlignedRow.NO_INLINE_CHANGE,
					AlignedRow.NO_INLINE_CHANGE, AlignedRow.NO_INLINE_CHANGE));
			}
			else {
				rows.add(new AlignedRow(rows.size(), RowKind.RIGHT_ONLY, null, r,
					AlignedRow.NO_INLINE_CHANGE, AlignedRow.NO_INLINE_CHANGE,
					AlignedRow.NO_INLINE_CHANGE, AlignedRow.NO_INLINE_CHANGE));
			}
		}
		return List.copyOf(rows);
	}

	private static DiffStats stats(List<AlignedRow> rows, int leftLines, int rightLines) {
		int equal = 0;
		int changed = 0;
		int leftOnly = 0;
		int rightOnly = 0;
		for (AlignedRow row : rows) {
			switch (row.kind()) {
				case EQUAL -> equal++;
				case CHANGED -> changed++;
				case LEFT_ONLY -> leftOnly++;
				case RIGHT_ONLY -> rightOnly++;
			}
		}
		return DiffStats.of(leftLines, rightLines, equal, changed, leftOnly, rightOnly);
	}
}
