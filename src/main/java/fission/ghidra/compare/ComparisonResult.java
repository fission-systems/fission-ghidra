package fission.ghidra.compare;

import java.util.ArrayList;
import java.util.List;

import fission.ghidra.client.AddressMapper;

/**
 * Complete comparison between Ghidra's and Fission's decompilation of one
 * function, including aligned rows, line-level stats and address mappings.
 */
public record ComparisonResult(
		String functionName,
		long hostEntry,
		long fissionEntry,
		long hostImageBase,
		long fissionImageBase,
		String programName,
		String programFormat,
		String programArch,
		int programBits,
		String sdkVersion,
		String engineVersion,
		String engineCommit,
		String fissionCodeLanguage,
		String ghidraCode,
		String fissionCode,
		String ghidraError,
		List<SourceLine> ghidraLines,
		List<SourceLine> fissionLines,
		List<AlignedRow> rows,
		DiffStats stats) {

	public ComparisonResult {
		ghidraCode = ghidraCode == null ? "" : ghidraCode;
		fissionCode = fissionCode == null ? "" : fissionCode;
		ghidraLines = ghidraLines == null ? List.of() : List.copyOf(ghidraLines);
		fissionLines = fissionLines == null ? List.of() : List.copyOf(fissionLines);
		rows = rows == null ? List.of() : List.copyOf(rows);
	}

	public static ComparisonResult create(
			String functionName,
			long hostEntry,
			long fissionEntry,
			long hostImageBase,
			long fissionImageBase,
			String programName,
			String programFormat,
			String programArch,
			int programBits,
			String sdkVersion,
			String engineVersion,
			String engineCommit,
			String fissionCodeLanguage,
			String ghidraCode,
			String fissionCode,
			String ghidraError,
			List<SourceLine> ghidraLines,
			List<SourceLine> fissionLines) {
		AlignmentResult alignment = LineAligner.align(ghidraLines, fissionLines);
		return new ComparisonResult(
			functionName, hostEntry, fissionEntry, hostImageBase, fissionImageBase,
			programName, programFormat, programArch, programBits,
			sdkVersion, engineVersion, engineCommit, fissionCodeLanguage,
			ghidraCode, fissionCode, ghidraError,
			ghidraLines, fissionLines, alignment.rows(), alignment.stats());
	}

	/** Find the aligned row containing a Ghidra-space address, or -1. */
	public int rowForHostAddress(long hostAddress, AddressMapper mapper) {
		long fissionAddress = mapper.toFission(hostAddress);
		for (AlignedRow row : rows) {
			for (AddressSpan span : row.leftAddresses()) {
				if (span.contains(hostAddress)) {
					return row.index();
				}
			}
			for (AddressSpan span : row.rightAddresses()) {
				if (span.contains(fissionAddress)) {
					return row.index();
				}
			}
		}
		return -1;
	}

	/**
	 * Resolve the Ghidra-space address for a clicked row, preferring the
	 * clicked side and falling back to the other side when needed. Returns -1
	 * when the row has no address mapping.
	 */
	public long hostAddressForRow(int rowIndex, boolean fromLeftSide, AddressMapper mapper) {
		if (rowIndex < 0 || rowIndex >= rows.size()) {
			return -1;
		}
		AlignedRow row = rows.get(rowIndex);
		if (fromLeftSide) {
			if (!row.leftAddresses().isEmpty()) {
				return row.leftAddresses().get(0).start();
			}
			if (!row.rightAddresses().isEmpty()) {
				return mapper.toHost(row.rightAddresses().get(0).start());
			}
		}
		else {
			if (!row.rightAddresses().isEmpty()) {
				return mapper.toHost(row.rightAddresses().get(0).start());
			}
			if (!row.leftAddresses().isEmpty()) {
				return row.leftAddresses().get(0).start();
			}
		}
		return -1;
	}

	/** Human-readable address pair for the status line. */
	public String addressSummary(int rowIndex, AddressMapper mapper) {
		if (rowIndex < 0 || rowIndex >= rows.size()) {
			return "";
		}
		AlignedRow row = rows.get(rowIndex);
		long hostAddress = -1;
		long fissionAddress = -1;
		if (!row.leftAddresses().isEmpty()) {
			hostAddress = row.leftAddresses().get(0).start();
		}
		if (!row.rightAddresses().isEmpty()) {
			fissionAddress = row.rightAddresses().get(0).start();
		}
		if (hostAddress == -1 && fissionAddress != -1) {
			hostAddress = mapper.toHost(fissionAddress);
		}
		if (fissionAddress == -1 && hostAddress != -1) {
			fissionAddress = mapper.toFission(hostAddress);
		}
		if (hostAddress == -1) {
			return "No address mapped for this line";
		}
		return "Ghidra " + AddressMapper.toHex(hostAddress)
			+ " <-> Fission " + AddressMapper.toHex(fissionAddress);
	}

	public List<Long> hostAddressesForRow(int rowIndex) {
		if (rowIndex < 0 || rowIndex >= rows.size()) {
			return List.of();
		}
		List<Long> result = new ArrayList<>();
		for (AddressSpan span : rows.get(rowIndex).leftAddresses()) {
			result.add(span.start());
		}
		return List.copyOf(result);
	}

	public List<Long> fissionAddressesForRow(int rowIndex) {
		if (rowIndex < 0 || rowIndex >= rows.size()) {
			return List.of();
		}
		List<Long> result = new ArrayList<>();
		for (AddressSpan span : rows.get(rowIndex).rightAddresses()) {
			result.add(span.start());
		}
		return List.copyOf(result);
	}
}
