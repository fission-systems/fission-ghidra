package fission.ghidra.client;

import java.util.List;

/**
 * Mapping from a Fission decompiled source line to the Fission virtual
 * addresses associated with it.
 */
public record LineMapping(
		int lineNumber,
		List<Long> addresses,
		List<String> definedVariables) {
}
