package fission.ghidra.compare;

/**
 * Inclusive range of addresses in one address space, stored as unsigned
 * 64-bit offsets.
 */
public record AddressSpan(long start, long end) {
	public AddressSpan {
		if (Long.compareUnsigned(end, start) < 0) {
			long swap = start;
			start = end;
			end = swap;
		}
	}

	public boolean contains(long address) {
		return Long.compareUnsigned(address, start) >= 0
			&& Long.compareUnsigned(address, end) <= 0;
	}
}
