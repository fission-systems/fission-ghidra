package fission.ghidra.compare;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import fission.ghidra.client.AddressMapper;

/** Dependency-free unit tests for comparison alignment, address sync and export. */
public final class ComparisonTest {
	private static int assertions;

	public static void main(String[] args) {
		testSourceLines();
		testEqualAndChanged();
		testInsertDeletePairing();
		testEmptySides();
		testOrderAndSymmetry();
		testAddressSync();
		testExporter();
		testFunctionIdentityAndFailureStates();
		testAlignmentAlgorithms();
		testLargeFallback();
		testMemoryBudgetFallback();
		System.out.println("Comparison tests passed (" + assertions + " assertions).");
	}

	private static ComparisonResult result(String ghidraName, long hostEntry, long fissionEntry,
			long hostImageBase, long fissionImageBase, long ghidraSize, long fissionSize,
			String ghidraError, String fissionError, List<SourceLine> left,
			List<SourceLine> right) {
		return result(ghidraName, hostEntry, fissionEntry, hostImageBase, fissionImageBase,
			ghidraSize, fissionSize, ghidraError, fissionError, left, right,
			"rust_sleigh", false, null);
	}

	private static ComparisonResult result(String ghidraName, long hostEntry, long fissionEntry,
			long hostImageBase, long fissionImageBase, long ghidraSize, long fissionSize,
			String ghidraError, String fissionError, List<SourceLine> left,
			List<SourceLine> right, String engineUsed, boolean fellBack, String fallbackReason) {
		FunctionIdentity identity = FunctionIdentity.evaluate(
			ghidraName, hostEntry, ghidraSize,
			fissionError == null ? "fission_" + ghidraName : "", fissionEntry, fissionSize,
			fissionEntry, fissionError);
		ComparisonMetadata metadata = new ComparisonMetadata(
			"demo.elf", "ELF64", "x86_64", 64, "a".repeat(64),
			"12.2 (PUBLIC 20261016)", "0.1.0", "1.2.0", "b".repeat(40), "c",
			engineUsed, fellBack, fallbackReason);
		return ComparisonResult.create(identity, hostEntry, fissionEntry,
			hostImageBase, fissionImageBase, metadata,
			"int f()\nreturn 0;", "uint f()\nreturn 0;",
			ghidraError, fissionError, left, right);
	}

	private static List<SourceLine> lines(String... texts) {
		List<SourceLine> result = new ArrayList<>();
		for (int i = 0; i < texts.length; i++) {
			result.add(new SourceLine(i + 1, texts[i], List.of()));
		}
		return result;
	}

	private static void testSourceLines() {
		Map<Integer, List<AddressSpan>> addresses = Map.of(
			2, List.of(new AddressSpan(0x1000, 0x1000)),
			4, List.of(new AddressSpan(0x1010, 0x1013)));
		List<SourceLine> result = SourceLines.fromCode(
			"\nline one\n\nline two\nline three\n\n", addresses);
		check(result.size() == 4, "blank boundary lines trimmed");
		check(result.get(0).lineNumber() == 2, "original line number preserved");
		check(result.get(0).text().equals("line one"), "line text");
		check(result.get(0).addresses().get(0).start() == 0x1000L, "line address map");
		check(result.get(1).text().isEmpty(), "interior blank line preserved");
		check(result.get(2).lineNumber() == 4, "line number around blank preserved");
		check(result.get(2).addresses().get(0).start() == 0x1010L, "second line address map");
		check(result.get(3).lineNumber() == 5, "last line number preserved");
		check(SourceLines.fromCode(" \n\t\n", Map.of()).isEmpty(), "blank-only code");
	}

	private static void testEqualAndChanged() {
		AlignmentResult equal = LineAligner.align(
			lines("int f()", "{", "return 0;", "}"),
			lines("int f()", "{", "return 0;", "}"));
		check(equal.rows().size() == 4, "equal row count");
		check(equal.rows().stream().allMatch(row -> row.kind() == RowKind.EQUAL), "all equal");
		check(equal.stats().equalLines() == 4, "equal stat");
		check(Math.abs(equal.stats().similarity() - 1.0) < 0.0001, "equal similarity");
		check(equal.algorithm().equals(LineAligner.ALGORITHM_MYERS), "equal myers algorithm");

		AlignmentResult changed = LineAligner.align(
			lines("int f(long a)"),
			lines("uint f(uchar * a)"));
		AlignedRow row = changed.rows().get(0);
		check(row.kind() == RowKind.CHANGED, "changed kind");
		check(row.leftChangeStart() == 0, "inline prefix start");
		check(row.rightChangeStart() == 0, "inline right prefix");
		check(row.leftChangeEnd() <= row.leftText().length(), "inline left end");
		check(row.leftChangeEnd() > row.leftChangeStart(), "inline left range non-empty");
		check(changed.stats().changedLines() == 1, "changed stat");
		check(changed.stats().equalLines() == 0, "changed equal stat");
	}

	private static void testInsertDeletePairing() {
		AlignmentResult result = LineAligner.align(
			lines("a", "b", "c", "d"),
			lines("a", "x", "y", "c", "z", "d"));
		check(result.rows().size() == 6, "paired row count");
		check(result.rows().get(0).kind() == RowKind.EQUAL, "row0 equal");
		check(result.rows().get(1).kind() == RowKind.CHANGED, "row1 changed");
		check(result.rows().get(2).kind() == RowKind.RIGHT_ONLY, "row2 right only");
		check(result.rows().get(3).kind() == RowKind.EQUAL, "row3 equal");
		check(result.rows().get(4).kind() == RowKind.RIGHT_ONLY, "row4 right only");
		check(result.rows().get(5).kind() == RowKind.EQUAL, "row5 equal");
		check(result.stats().leftOnlyLines() == 0, "left only count");
		check(result.stats().rightOnlyLines() == 2, "right only count");
		check(result.stats().changedLines() == 1, "changed count");

		AlignmentResult removed = LineAligner.align(
			lines("a", "old", "b"),
			lines("a", "b"));
		check(removed.rows().size() == 3, "removed row count");
		check(removed.rows().get(1).kind() == RowKind.LEFT_ONLY, "removed kind");
		check(removed.rows().get(1).leftText().equals("old"), "removed text");
		check(removed.stats().leftOnlyLines() == 1, "removed stat");
	}

	private static void testEmptySides() {
		AlignmentResult rightOnly = LineAligner.align(List.of(), lines("a", "b"));
		check(rightOnly.rows().size() == 2, "empty left rows");
		check(rightOnly.rows().stream().allMatch(row -> row.kind() == RowKind.RIGHT_ONLY),
			"empty left kinds");
		check(rightOnly.stats().leftLines() == 0, "empty left stat");
		AlignmentResult none = LineAligner.align(List.of(), List.of());
		check(none.rows().isEmpty(), "both empty");
		check(none.stats().similarity() == 1.0, "both empty similarity");
		check(none.algorithm().equals(LineAligner.ALGORITHM_EMPTY), "empty algorithm");
	}

	private static void testOrderAndSymmetry() {
		AlignmentResult forward = LineAligner.align(
			lines("1", "2", "3", "4", "5", "6"),
			lines("0", "1", "3", "4", "x", "6"));
		AlignmentResult reverse = LineAligner.align(
			lines("0", "1", "3", "4", "x", "6"),
			lines("1", "2", "3", "4", "5", "6"));
		check(forward.stats().equalLines() == reverse.stats().equalLines(), "symmetry equal");
		check(forward.stats().leftOnlyLines() == reverse.stats().rightOnlyLines(),
			"symmetry left/right only");
		check(forward.stats().changedLines() == reverse.stats().changedLines(),
			"symmetry changed");
		check(forward.rows().stream().mapToInt(row -> row.index()).sum()
			== forward.rows().size() * (forward.rows().size() - 1) / 2,
			"row indices sequential");
	}

	private static void testAddressSync() {
		AddressMapper mapper = new AddressMapper(0x400000L, 0x200000L);
		List<SourceLine> left = List.of(
			new SourceLine(2, "int f()", List.of(new AddressSpan(0x401000, 0x401000))),
			new SourceLine(3, "return 0;", List.of(new AddressSpan(0x401010, 0x401010))));
		List<SourceLine> right = List.of(
			new SourceLine(1, "uint f()", List.of(new AddressSpan(0x201000, 0x201000))),
			new SourceLine(2, "return 0;", List.of(new AddressSpan(0x201010, 0x201010))));
		ComparisonResult result = result("f", 0x401000L, 0x201000L, 0x400000L, 0x200000L,
			34, 34, null, null, left, right);
		check(result.identity().consistent(), "consistent identity");
		check(result.rowForHostAddress(0x401010L, mapper) == 1, "row for host address");
		check(result.rowForHostAddress(0x401000L, mapper) == 0, "row for function address");
		check(result.hostAddressForRow(1, false, mapper) == 0x401010L,
			"clicked fission line maps to host");
		check(result.hostAddressForRow(1, true, mapper) == 0x401010L,
			"clicked ghidra line maps to host");
		check(result.addressSummary(1, mapper)
			.equals("Ghidra 0x401010 <-> Fission 0x201010"), "address summary");
		check(result.hostAddressForRow(99, false, mapper) == -1L, "out of range row");
		check(result.rowForHostAddress(0x499999L, mapper) == -1, "unmapped address");
	}

	private static void testExporter() {
		List<SourceLine> left = List.of(
			new SourceLine(2, "int f()", List.of(new AddressSpan(0x401000, 0x401000))),
			new SourceLine(3, "return 0;", List.of(new AddressSpan(0x401010, 0x401010))));
		List<SourceLine> right = List.of(
			new SourceLine(1, "uint f()", List.of(new AddressSpan(0x201000, 0x201000))),
			new SourceLine(2, "return 0;", List.of(new AddressSpan(0x201010, 0x201010))));
		ComparisonResult result = result("weird/name", 0x401000L, 0x201000L, 0x400000L, 0x200000L,
			34, 34, null, null, left, right);
		String json = ComparisonExporter.toJson(result);
		JsonObject root = JsonParser.parseString(json).getAsJsonObject();
		check(ComparisonExporter.SCHEMA.equals(root.get("schema").getAsString()), "export schema");
		check(root.getAsJsonObject("function").get("name").getAsString().equals("weird/name"),
			"export function name");
		JsonObject stats = root.getAsJsonObject("stats");
		check(stats.get("equal_lines").getAsInt() == 1, "export equal count");
		check(stats.get("changed_lines").getAsInt() == 1, "export changed count");
		JsonArray rows = root.getAsJsonArray("rows");
		check(rows.size() == 2, "export rows");
		check(rows.get(0).getAsJsonObject().get("kind").getAsString().equals("changed"),
			"export changed kind");
		JsonObject leftRow = rows.get(0).getAsJsonObject().getAsJsonObject("ghidra");
		check(leftRow.get("line").getAsInt() == 2, "export ghidra line number");
		JsonObject address = leftRow.getAsJsonArray("addresses").get(0).getAsJsonObject();
		check(address.get("start").getAsString().equals("0x401000"), "export address span");
		check(ComparisonExporter.suggestedFileName(result)
			.equals("fission-compare-weird_name-0x401000.json"), "suggested filename safe");

		check(root.getAsJsonObject("program").get("binary_sha256").getAsString()
			.equals("a".repeat(64)), "export binary sha256");
		check(root.getAsJsonObject("engines").getAsJsonObject("ghidra")
			.get("version").getAsString().equals("12.2 (PUBLIC 20261016)"),
			"export ghidra version");
		check(root.getAsJsonObject("engines").getAsJsonObject("ghidra")
			.get("success").getAsBoolean(), "export ghidra success");
		check(root.getAsJsonObject("engines").getAsJsonObject("fission")
			.get("success").getAsBoolean(), "export fission success");
		check(root.getAsJsonObject("engines").getAsJsonObject("fission")
			.get("engine_used").getAsString().equals("rust_sleigh"),
			"export fission engine used");
		check(root.getAsJsonObject("engines").getAsJsonObject("fission")
			.get("fell_back").getAsBoolean() == false, "export fission fell back false");
		check(root.getAsJsonObject("stats").get("similarity_available").getAsBoolean(),
			"export similarity available");
		check(!root.getAsJsonObject("stats").get("similarity").isJsonNull(),
			"export similarity numeric");
		check(root.getAsJsonObject("alignment").get("algorithm").getAsString()
			.equals(LineAligner.ALGORITHM_MYERS), "export alignment algorithm");
		check(root.get("comparison_status").getAsString().equals("valid"),
			"export comparison status valid");
		check(result.comparisonStatus() == ComparisonStatus.VALID,
			"comparison status valid");
		check(root.getAsJsonObject("function").get("identity_consistent").getAsBoolean(),
			"export identity consistency");
		check(root.getAsJsonObject("function").getAsJsonArray("warnings").isEmpty(),
			"export no warnings");
		try {
			java.nio.file.Path file = java.nio.file.Files.createTempFile("fission-compare-", ".json");
			try {
				ComparisonExporter.write(result, file);
				check(java.nio.file.Files.readString(file).equals(json + "\n"),
					"export file contents");
			}
			finally {
				java.nio.file.Files.deleteIfExists(file);
			}
		}
		catch (java.io.IOException e) {
			throw new AssertionError("export file write failed", e);
		}
	}

	private static void testFunctionIdentityAndFailureStates() {
		FunctionIdentity mismatch = FunctionIdentity.evaluate(
			"foo", 0x401000L, 34, "foo", 0x401010L, 28, 0x401000L, null);
		check(!mismatch.consistent(), "mismatched identity inconsistent");
		check(!mismatch.entryMatches(), "mismatched entry");
		check(!mismatch.sizeMatches(), "mismatched size");
		check(mismatch.warnings().stream().anyMatch(w -> w.contains("entry")),
			"entry mismatch warning");
		check(mismatch.warnings().stream().anyMatch(w -> w.contains("size differs")),
			"size mismatch warning");

		ComparisonResult failedFission = result("f", 0x401000L, 0x201000L,
			0x400000L, 0x200000L, 34, 0, null, "[bridge_closed] process exited",
			lines("int f()", "{", "return 0;", "}"), List.of());
		check(!failedFission.identity().consistent(), "failed fission inconsistent");
		check(failedFission.identity().warnings().stream()
			.anyMatch(w -> w.contains("Fission decompilation failed")), "fission failure warning");
		check(failedFission.comparisonStatus() == ComparisonStatus.ENGINE_FAILURE,
			"failure comparison status");
		JsonObject root = JsonParser.parseString(ComparisonExporter.toJson(failedFission))
			.getAsJsonObject();
		check(root.get("comparison_status").getAsString().equals("engine_failure"),
			"export failure comparison status");
		check(root.getAsJsonObject("function").get("identity_consistent").getAsBoolean() == false,
			"export inconsistent identity");
		check(root.getAsJsonObject("function").getAsJsonArray("warnings").size() > 0,
			"export identity warnings");
		check(root.getAsJsonObject("engines").getAsJsonObject("fission")
			.get("success").getAsBoolean() == false, "export fission failure state");
		check(root.getAsJsonObject("engines").getAsJsonObject("fission")
			.get("error").getAsString().contains("bridge_closed"), "export fission error");
		check(root.getAsJsonObject("engines").getAsJsonObject("ghidra")
			.get("success").getAsBoolean(), "export ghidra success with fission failure");
		check(root.getAsJsonObject("stats").get("similarity_available").getAsBoolean() == false,
			"export similarity unavailable on failure");
		check(root.getAsJsonObject("stats").get("similarity").isJsonNull(),
			"export similarity null on failure");
		check(failedFission.stats().summary(false).contains("similarity N/A"),
			"summary similarity N/A on failure");

		ComparisonResult failedGhidra = result("f", 0x401000L, 0x201000L,
			0x400000L, 0x200000L, 34, 34, "Ghidra failed", null,
			List.of(), lines("uint f()", "{", "return 0;", "}"));
		JsonObject ghidraRoot = JsonParser.parseString(ComparisonExporter.toJson(failedGhidra))
			.getAsJsonObject();
		check(ghidraRoot.getAsJsonObject("engines").getAsJsonObject("ghidra")
			.get("success").getAsBoolean() == false, "export ghidra failure state");
		check(ghidraRoot.getAsJsonObject("engines").getAsJsonObject("fission")
			.get("success").getAsBoolean(), "export fission success with ghidra failure");
		check(ghidraRoot.getAsJsonObject("stats").get("similarity").isJsonNull(),
			"export similarity null on ghidra failure");

		ComparisonResult fallback = result("f", 0x401000L, 0x201000L,
			0x400000L, 0x200000L, 34, 34, null, null,
			lines("int f()"), lines("uint f()"), "fallback", true, "decompiler error");
		JsonObject fallbackRoot = JsonParser.parseString(ComparisonExporter.toJson(fallback))
			.getAsJsonObject();
		JsonObject fallbackEngine = fallbackRoot.getAsJsonObject("engines")
			.getAsJsonObject("fission");
		check(fallbackEngine.get("fell_back").getAsBoolean(), "export fission fallback flag");
		check(fallbackEngine.get("fallback_reason").getAsString().equals("decompiler error"),
			"export fission fallback reason");
		check(fallbackEngine.get("engine_used").getAsString().equals("fallback"),
			"export fission fallback engine");

		ComparisonResult mismatchResult = result("f", 0x401000L, 0x201000L,
			0x400000L, 0x200000L, 34, 28, null, null,
			lines("int f()"), lines("uint f()"));
		check(mismatchResult.comparisonStatus() == ComparisonStatus.IDENTITY_MISMATCH,
			"identity mismatch comparison status");
		check(!mismatchResult.similarityAvailable(), "identity mismatch similarity unavailable");
		check(mismatchResult.stats().summary(mismatchResult.similarityAvailable())
			.contains("similarity N/A"), "identity mismatch summary N/A");
		JsonObject mismatchRoot = JsonParser.parseString(ComparisonExporter.toJson(mismatchResult))
			.getAsJsonObject();
		check(mismatchRoot.get("comparison_status").getAsString()
			.equals("identity_mismatch"), "export identity mismatch status");
		check(mismatchRoot.getAsJsonObject("stats").get("similarity").isJsonNull(),
			"export identity mismatch similarity null");
	}

	private static void testAlignmentAlgorithms() {
		List<SourceLine> left = new ArrayList<>();
		List<SourceLine> right = new ArrayList<>();
		for (int i = 0; i < 1500; i++) {
			left.add(new SourceLine(i + 1, "left " + i, List.of()));
			right.add(new SourceLine(i + 1, "right " + i, List.of()));
		}
		AlignmentResult budget = LineAligner.align(left, right);
		check(budget.algorithm().equals(LineAligner.ALGORITHM_FALLBACK_MEMORY),
			"memory budget fallback algorithm");
		check(budget.rows().size() == 1500, "memory budget fallback rows");
	}

	private static void testMemoryBudgetFallback() {
		List<SourceLine> left = new ArrayList<>();
		List<SourceLine> right = new ArrayList<>();
		for (int i = 0; i < 1600; i++) {
			left.add(new SourceLine(i + 1, "L" + i, List.of()));
			right.add(new SourceLine(i + 1, "R" + i, List.of()));
		}
		AlignmentResult result = LineAligner.align(left, right);
		check(result.algorithm().equals(LineAligner.ALGORITHM_FALLBACK_MEMORY),
			"memory budget algorithm");
		check(result.rows().size() == 1600, "memory budget rows");
		check(result.stats().changedLines() == 1600, "memory budget changed stats");
	}

	private static void testLargeFallback() {
		List<SourceLine> left = new ArrayList<>();
		List<SourceLine> right = new ArrayList<>();
		for (int i = 0; i < 2100; i++) {
			left.add(new SourceLine(i + 1, "line " + i, List.of()));
			right.add(new SourceLine(i + 1, "line " + i, List.of()));
		}
		right.add(new SourceLine(2101, "extra", List.of()));
		AlignmentResult result = LineAligner.align(left, right);
		check(result.rows().size() == 2101, "large fallback row count");
		check(result.stats().equalLines() == 2100, "large fallback equal count");
		check(result.stats().rightOnlyLines() == 1, "large fallback extra count");
		check(result.algorithm().equals(LineAligner.ALGORITHM_FALLBACK_LINES),
			"large fallback algorithm");
	}

	private static void check(boolean condition, String name) {
		assertions++;
		if (!condition) {
			throw new AssertionError("failed: " + name);
		}
	}
}
