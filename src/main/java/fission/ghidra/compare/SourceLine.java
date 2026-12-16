package fission.ghidra.compare;

import java.util.List;

/** One source line from a decompiler, with its original line number and address mappings. */
public record SourceLine(int lineNumber, String text, List<AddressSpan> addresses) {
	public SourceLine {
		text = text == null ? "" : text;
		addresses = addresses == null ? List.of() : List.copyOf(addresses);
	}
}
