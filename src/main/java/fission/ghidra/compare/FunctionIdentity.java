package fission.ghidra.compare;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

import fission.ghidra.client.AddressMapper;

/**
 * Identity check between the Ghidra function being displayed and the function
 * Fission actually decompiled. Entry points and body sizes are compared so two
 * different functions are never silently presented as the same comparison.
 */
public record FunctionIdentity(
		String ghidraName,
		long ghidraEntry,
		long ghidraSize,
		String fissionName,
		long fissionEntry,
		long fissionSize,
		boolean entryMatches,
		boolean sizeMatches,
		boolean nameMatches,
		List<String> warnings) {

	public FunctionIdentity {
		ghidraName = ghidraName == null ? "" : ghidraName;
		fissionName = fissionName == null ? "" : fissionName;
		warnings = warnings == null ? List.of() : List.copyOf(warnings);
	}

	public static FunctionIdentity evaluate(
			String ghidraName,
			long ghidraEntry,
			long ghidraSize,
			String fissionName,
			long fissionEntry,
			long fissionSize,
			long expectedFissionEntry,
			String fissionError) {
		List<String> warnings = new ArrayList<>();
		boolean hasFissionError = fissionError != null && !fissionError.isBlank();
		boolean entryMatches = !hasFissionError && fissionEntry == expectedFissionEntry;
		boolean sizeMatches = !hasFissionError && ghidraSize >= 0 && ghidraSize == fissionSize;
		boolean nameMatches = Objects.equals(ghidraName, fissionName);
		if (hasFissionError) {
			warnings.add("Fission decompilation failed; function identity unavailable: "
				+ fissionError);
		}
		else {
			if (!entryMatches) {
				warnings.add("Fission returned function entry " + AddressMapper.toHex(fissionEntry)
					+ " but the mapped Ghidra entry is " + AddressMapper.toHex(expectedFissionEntry));
			}
			if (!sizeMatches) {
				warnings.add("Function size differs: Ghidra " + ghidraSize
					+ " bytes, Fission " + fissionSize + " bytes");
			}
		}
		return new FunctionIdentity(ghidraName, ghidraEntry, ghidraSize,
			fissionName, fissionEntry, fissionSize,
			entryMatches, sizeMatches, nameMatches, warnings);
	}

	public boolean consistent() {
		return entryMatches && sizeMatches;
	}
}
