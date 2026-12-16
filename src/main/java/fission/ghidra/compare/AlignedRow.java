package fission.ghidra.compare;

import java.util.List;

/**
 * One row of an aligned side-by-side comparison. Missing sides are {@code null}
 * for lines that exist only in one decompiler output.
 */
public record AlignedRow(
		int index,
		RowKind kind,
		SourceLine left,
		SourceLine right,
		int leftChangeStart,
		int leftChangeEnd,
		int rightChangeStart,
		int rightChangeEnd) {

	public static final int NO_INLINE_CHANGE = -1;

	public String leftText() {
		return left == null ? "" : left.text();
	}

	public String rightText() {
		return right == null ? "" : right.text();
	}

	public List<AddressSpan> leftAddresses() {
		return left == null ? List.of() : left.addresses();
	}

	public List<AddressSpan> rightAddresses() {
		return right == null ? List.of() : right.addresses();
	}

	public boolean hasInlineChange(boolean leftSide) {
		return leftSide
			? leftChangeStart >= 0 && leftChangeEnd >= leftChangeStart
			: rightChangeStart >= 0 && rightChangeEnd >= rightChangeStart;
	}
}
