package fission.ghidra.host;

import java.util.List;

import fission.ghidra.compare.SourceLine;

/** Result of decompiling one function with Ghidra's built-in decompiler. */
public record GhidraDecompilation(
		boolean success,
		String code,
		String errorMessage,
		List<SourceLine> lines,
		long functionEntry,
		String functionName,
		long functionSize) {

	public GhidraDecompilation {
		code = code == null ? "" : code;
		lines = lines == null ? List.of() : List.copyOf(lines);
		functionName = functionName == null ? "" : functionName;
	}

	public static GhidraDecompilation success(String code, List<SourceLine> lines,
			long functionEntry, String functionName, long functionSize) {
		return new GhidraDecompilation(true, code, null, lines,
			functionEntry, functionName, functionSize);
	}

	public static GhidraDecompilation failure(String errorMessage) {
		return new GhidraDecompilation(false, "", errorMessage, List.of(), -1, "", 0);
	}

	public static GhidraDecompilation failure(String errorMessage, long functionEntry,
			String functionName, long functionSize) {
		return new GhidraDecompilation(false, "", errorMessage, List.of(),
			functionEntry, functionName, functionSize);
	}
}
