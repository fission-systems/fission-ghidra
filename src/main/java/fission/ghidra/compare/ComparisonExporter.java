package fission.ghidra.compare;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;

import fission.ghidra.client.AddressMapper;

/**
 * Writes comparison results as deterministic JSON artifacts for regression
 * tests, research notebooks and review attachments.
 */
public final class ComparisonExporter {
	public static final String SCHEMA = "fission-ghidra-comparison/v1";

	private static final Gson GSON = new GsonBuilder()
		.setPrettyPrinting()
		.disableHtmlEscaping()
		.serializeNulls()
		.create();

	private ComparisonExporter() {
	}

	public static String toJson(ComparisonResult result) {
		return GSON.toJson(toJsonObject(result));
	}

	public static void write(ComparisonResult result, Path path) throws IOException {
		Path parent = path.toAbsolutePath().getParent();
		if (parent != null) {
			Files.createDirectories(parent);
		}
		Files.writeString(path, toJson(result) + "\n", StandardCharsets.UTF_8);
	}

	public static String suggestedFileName(ComparisonResult result) {
		String name = result.functionName() == null ? "function" : result.functionName();
		StringBuilder safe = new StringBuilder();
		for (int i = 0; i < name.length(); i++) {
			char c = name.charAt(i);
			safe.append(Character.isLetterOrDigit(c) || c == '_' || c == '-' ? c : '_');
		}
		if (safe.length() == 0) {
			safe.append("function");
		}
		return "fission-compare-" + safe + "-" + AddressMapper.toHex(result.hostEntry()) + ".json";
	}

	private static JsonObject toJsonObject(ComparisonResult result) {
		JsonObject root = new JsonObject();
		root.addProperty("schema", SCHEMA);
		root.addProperty("comparison_status", result.comparisonStatus().wireValue());

		JsonObject tool = new JsonObject();
		tool.addProperty("name", "fission-ghidra");
		tool.addProperty("version", "0.1.0");
		root.add("tool", tool);

		FunctionIdentity identity = result.identity();
		JsonObject function = new JsonObject();
		function.addProperty("name", result.functionName());
		function.addProperty("ghidra_name", identity.ghidraName());
		function.addProperty("fission_name", identity.fissionName());
		function.addProperty("ghidra_address", AddressMapper.toHex(identity.ghidraEntry()));
		function.addProperty("fission_address", AddressMapper.toHex(result.fissionEntry()));
		function.addProperty("fission_decompiled_address",
			AddressMapper.toHex(identity.fissionEntry()));
		function.addProperty("ghidra_size", identity.ghidraSize());
		function.addProperty("fission_size", identity.fissionSize());
		function.addProperty("entry_matches", identity.entryMatches());
		function.addProperty("size_matches", identity.sizeMatches());
		function.addProperty("name_matches", identity.nameMatches());
		function.addProperty("identity_consistent", identity.consistent());
		JsonArray warnings = new JsonArray();
		for (String warning : identity.warnings()) {
			warnings.add(warning);
		}
		function.add("warnings", warnings);
		root.add("function", function);

		JsonObject program = new JsonObject();
		program.addProperty("name", result.programName());
		program.addProperty("format", result.programFormat());
		program.addProperty("arch", result.programArch());
		program.addProperty("bits", result.programBits());
		program.addProperty("binary_sha256", result.binarySha256());
		program.addProperty("ghidra_image_base", AddressMapper.toHex(result.hostImageBase()));
		program.addProperty("fission_image_base", AddressMapper.toHex(result.fissionImageBase()));
		root.add("program", program);

		JsonObject engines = new JsonObject();
		JsonObject ghidraEngine = new JsonObject();
		ghidraEngine.addProperty("name", "Ghidra");
		ghidraEngine.addProperty("version", result.ghidraVersion());
		ghidraEngine.addProperty("success", result.ghidraError() == null);
		ghidraEngine.addProperty("error", result.ghidraError());
		engines.add("ghidra", ghidraEngine);
		JsonObject fissionEngine = new JsonObject();
		fissionEngine.addProperty("name", "Fission");
		fissionEngine.addProperty("success", result.fissionError() == null);
		fissionEngine.addProperty("error", result.fissionError());
		fissionEngine.addProperty("engine_version", result.engineVersion());
		fissionEngine.addProperty("engine_commit", result.engineCommit());
		fissionEngine.addProperty("sdk_version", result.sdkVersion());
		fissionEngine.addProperty("code_language", result.fissionCodeLanguage());
		fissionEngine.addProperty("engine_used", result.fissionEngineUsed());
		fissionEngine.addProperty("fell_back", result.fissionFellBack());
		fissionEngine.addProperty("fallback_reason", result.fissionFallbackReason());
		engines.add("fission", fissionEngine);
		root.add("engines", engines);

		JsonObject alignment = new JsonObject();
		alignment.addProperty("algorithm", result.alignmentAlgorithm());
		alignment.addProperty("max_lines_for_myers", LineAligner.MAX_LINES_FOR_MYERS);
		alignment.addProperty("max_trace_bytes", LineAligner.MAX_TRACE_BYTES);
		root.add("alignment", alignment);

		JsonObject stats = new JsonObject();
		DiffStats s = result.stats();
		stats.addProperty("ghidra_lines", s.leftLines());
		stats.addProperty("fission_lines", s.rightLines());
		stats.addProperty("equal_lines", s.equalLines());
		stats.addProperty("changed_lines", s.changedLines());
		stats.addProperty("ghidra_only_lines", s.leftOnlyLines());
		stats.addProperty("fission_only_lines", s.rightOnlyLines());
		boolean similarityAvailable = result.similarityAvailable();
		stats.addProperty("similarity_available", similarityAvailable);
		if (similarityAvailable) {
			stats.addProperty("similarity", s.similarity());
		}
		else {
			stats.add("similarity", JsonNull.INSTANCE);
		}
		root.add("stats", stats);

		root.addProperty("ghidra_code", result.ghidraCode());
		root.addProperty("fission_code", result.fissionCode());

		JsonArray rows = new JsonArray();
		for (AlignedRow row : result.rows()) {
			rows.add(rowToJson(row));
		}
		root.add("rows", rows);
		return root;
	}

	private static JsonObject rowToJson(AlignedRow row) {
		JsonObject object = new JsonObject();
		object.addProperty("index", row.index());
		object.addProperty("kind", row.kind().name().toLowerCase(java.util.Locale.ROOT));
		object.add("ghidra", sideToJson(row.left()));
		object.add("fission", sideToJson(row.right()));
		return object;
	}

	private static com.google.gson.JsonElement sideToJson(SourceLine line) {
		if (line == null) {
			return JsonNull.INSTANCE;
		}
		JsonObject side = new JsonObject();
		side.addProperty("line", line.lineNumber());
		side.addProperty("text", line.text());
		JsonArray addresses = new JsonArray();
		for (AddressSpan span : line.addresses()) {
			JsonObject address = new JsonObject();
			address.addProperty("start", AddressMapper.toHex(span.start()));
			address.addProperty("end", AddressMapper.toHex(span.end()));
			addresses.add(address);
		}
		side.add("addresses", addresses);
		return side;
	}

}
