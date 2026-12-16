package fission.ghidra.host;

import java.util.List;

import fission.ghidra.compare.SourceLine;

/** Result of decompiling one function with Ghidra's built-in decompiler. */
public record GhidraDecompilation(boolean success, String code, String errorMessage,
		List<SourceLine> lines) {
	public GhidraDecompilation {
		code = code == null ? "" : code;
		lines = lines == null ? List.of() : List.copyOf(lines);
	}

	public static GhidraDecompilation success(String code, List<SourceLine> lines) {
		return new GhidraDecompilation(true, code, null, lines);
	}

	public static GhidraDecompilation failure(String errorMessage) {
		return new GhidraDecompilation(false, "", errorMessage, List.of());
	}
}
