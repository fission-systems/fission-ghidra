package fission.ghidra.client;

/** One decompilation result in Fission's address space. */
public record DecompilationResult(
		long address,
		String name,
		int size,
		String code,
		String codeLanguage,
		String engineUsed,
		boolean fellBack,
		String fallbackReason,
		String prehirCode) {
}
