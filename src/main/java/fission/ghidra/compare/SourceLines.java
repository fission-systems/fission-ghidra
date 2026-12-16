package fission.ghidra.compare;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import fission.ghidra.client.LineMapping;

/** Utilities for turning decompiler text and line mappings into {@link SourceLine}s. */
public final class SourceLines {
	private SourceLines() {
	}

	/**
	 * Split decompiler output into source lines, trimming leading and trailing
	 * blank lines while preserving original 1-based line numbers.
	 */
	public static List<SourceLine> fromCode(String code,
			Map<Integer, List<AddressSpan>> lineAddresses) {
		if (code == null || code.isEmpty()) {
			return List.of();
		}
		String normalized = code.replace("\r\n", "\n").replace('\r', '\n');
		String[] raw = normalized.split("\n", -1);
		int first = 0;
		while (first < raw.length && raw[first].isBlank()) {
			first++;
		}
		int last = raw.length - 1;
		while (last >= first && raw[last].isBlank()) {
			last--;
		}
		if (first > last) {
			return List.of();
		}
		List<SourceLine> lines = new ArrayList<>(last - first + 1);
		for (int i = first; i <= last; i++) {
			int lineNumber = i + 1;
			List<AddressSpan> spans = lineAddresses == null
				? List.of()
				: lineAddresses.getOrDefault(lineNumber, List.of());
			lines.add(new SourceLine(lineNumber, raw[i], spans));
		}
		return List.copyOf(lines);
	}

	public static Map<Integer, List<AddressSpan>> fromFissionMappings(List<LineMapping> mappings) {
		if (mappings == null || mappings.isEmpty()) {
			return Map.of();
		}
		Map<Integer, List<AddressSpan>> result = new LinkedHashMap<>();
		for (LineMapping mapping : mappings) {
			List<AddressSpan> spans = new ArrayList<>();
			for (long address : mapping.addresses()) {
				spans.add(new AddressSpan(address, address));
			}
			if (!spans.isEmpty()) {
				result.put(mapping.lineNumber(), List.copyOf(spans));
			}
		}
		return result;
	}
}
