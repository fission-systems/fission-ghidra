package fission.ghidra.client;

/** Bridge protocol and SDK identity returned by the {@code handshake} method. */
public record HandshakeInfo(
		int protocolVersion,
		String bridgeVersion,
		String pythonVersion,
		SdkInfo sdk) {
}
