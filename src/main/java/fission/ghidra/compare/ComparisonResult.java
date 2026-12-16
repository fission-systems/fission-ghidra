package fission.ghidra.compare;

import java.util.ArrayList;
import java.util.List;

import fission.ghidra.client.AddressMapper;

/**
 * Complete comparison between Ghidra's and Fission's decompilation of one
 * function, including aligned rows, line-level stats, identity validation,
 * engine failure states and address mappings.
 */
public record ComparisonResult(
		FunctionIdentity identity,
		long hostEntry,
		long fissionEntry,
		long hostImageBase,
		long fissionImageBase,
		ComparisonMetadata metadata,
		String ghidraCode,
		String fissionCode,
		String ghidraError,
		String fissionError,
		List<SourceLine> ghidraLines,
		List<SourceLine> fissionLines,
		List<AlignedRow> rows,
		DiffStats stats,
		String alignmentAlgorithm) {

	public ComparisonResult {
		metadata = metadata == null
			? new ComparisonMetadata("", "", "", 0, null, null, null, null, null, null,
				null, false, null)
			: metadata;
		ghidraCode = ghidraCode == null ? "" : ghidraCode;
		fissionCode = fissionCode == null ? "" : fissionCode;
		ghidraLines = ghidraLines == null ? List.of() : List.copyOf(ghidraLines);
		fissionLines = fissionLines == null ? List.of() : List.copyOf(fissionLines);
		rows = rows == null ? List.of() : List.copyOf(rows);
		alignmentAlgorithm = alignmentAlgorithm == null ? "unknown" : alignmentAlgorithm;
	}

	public static ComparisonResult create(
			FunctionIdentity identity,
			long hostEntry,
			long fissionEntry,
			long hostImageBase,
			long fissionImageBase,
			ComparisonMetadata metadata,
			String ghidraCode,
			String fissionCode,
			String ghidraError,
			String fissionError,
			List<SourceLine> ghidraLines,
			List<SourceLine> fissionLines) {
		AlignmentResult alignment = LineAligner.align(ghidraLines, fissionLines);
		return new ComparisonResult(
			identity, hostEntry, fissionEntry, hostImageBase, fissionImageBase, metadata,
			ghidraCode, fissionCode, ghidraError, fissionError,
			ghidraLines, fissionLines, alignment.rows(), alignment.stats(),
			alignment.algorithm());
	}

	public String functionName() {
		return identity == null ? "unknown" : identity.ghidraName();
	}

	public String programName() {
		return metadata.programName();
	}

	public String programFormat() {
		return metadata.programFormat();
	}

	public String programArch() {
		return metadata.programArch();
	}

	public int programBits() {
		return metadata.programBits();
	}

	public String binarySha256() {
		return metadata.binarySha256();
	}

	public String ghidraVersion() {
		return metadata.ghidraVersion();
	}

	public String sdkVersion() {
		return metadata.sdkVersion();
	}

	public String engineVersion() {
		return metadata.engineVersion();
	}

	public String engineCommit() {
		return metadata.engineCommit();
	}

	public String fissionCodeLanguage() {
		return metadata.fissionCodeLanguage();
	}

	public String fissionEngineUsed() {
		return metadata.fissionEngineUsed();
	}

	public boolean fissionFellBack() {
		return metadata.fissionFellBack();
	}

	public String fissionFallbackReason() {
		return metadata.fissionFallbackReason();
	}

	/** Overall comparison validity for statistics and regression corpora. */
	public ComparisonStatus comparisonStatus() {
		if (ghidraError != null || fissionError != null) {
			return ComparisonStatus.ENGINE_FAILURE;
		}
		if (identity != null && !identity.consistent()) {
			return ComparisonStatus.IDENTITY_MISMATCH;
		}
		return ComparisonStatus.VALID;
	}

	/** Similarity is meaningful only for a valid comparison of the same function. */
	public boolean similarityAvailable() {
		return comparisonStatus() == ComparisonStatus.VALID;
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
