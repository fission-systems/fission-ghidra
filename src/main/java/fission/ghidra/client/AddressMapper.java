package fission.ghidra.client;

/**
 * Translates addresses between a host program's image base and Fission's
 * virtual address space.
 *
 * <p>Both sides map the same bytes at the same relative layout when a binary
 * is imported normally; only the chosen image base can differ (for example
 * when a host rebases a PIE/Mach-O image). Mapping therefore preserves the
 * offset from the respective image base. Addresses are treated as unsigned
 * 64-bit values; Java's two's-complement arithmetic is correct modulo 2^64.
 */
public final class AddressMapper {
	private final long hostImageBase;
	private final long fissionImageBase;

	public AddressMapper(long hostImageBase, long fissionImageBase) {
		this.hostImageBase = hostImageBase;
		this.fissionImageBase = fissionImageBase;
	}

	public long hostImageBase() {
		return hostImageBase;
	}

	public long fissionImageBase() {
		return fissionImageBase;
	}

	public long toFission(long hostAddress) {
		return hostAddress - hostImageBase + fissionImageBase;
	}

	public long toHost(long fissionAddress) {
		return fissionAddress - fissionImageBase + hostImageBase;
	}

	/** Parse a protocol address string such as {@code 0x401000}. */
	public static long parseHex(String value) {
		if (value == null) {
			throw new IllegalArgumentException("address is null");
		}
		String text = value.trim();
		if (text.startsWith("0x") || text.startsWith("0X")) {
			text = text.substring(2);
		}
		if (text.isEmpty()) {
			throw new IllegalArgumentException("empty address");
		}
		try {
			return Long.parseUnsignedLong(text, 16);
		}
		catch (NumberFormatException e) {
			throw new IllegalArgumentException("invalid hexadecimal address: " + value, e);
		}
	}

	/** Format an address as unsigned lowercase hexadecimal with a 0x prefix. */
	public static String toHex(long value) {
		return "0x" + Long.toUnsignedString(value, 16);
	}
}
