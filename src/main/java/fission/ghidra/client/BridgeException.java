package fission.ghidra.client;

/**
 * Failure reported by the Fission bridge or its protocol.
 *
 * <p>The {@link #code()} is stable for programmatic handling; the message is
 * intended for display and diagnostics.
 */
public final class BridgeException extends Exception {
	private static final long serialVersionUID = 1L;

	private final String code;

	public BridgeException(String code, String message) {
		super(message);
		this.code = code;
	}

	public BridgeException(String code, String message, Throwable cause) {
		super(message, cause);
		this.code = code;
	}

	public String code() {
		return code;
	}

	/** Whether the underlying bridge process/session can no longer be used. */
	public boolean isSessionFatal() {
		return switch (code) {
			case "bridge_closed", "bridge_io_error", "bridge_error", "timeout",
					"interrupted", "python_unavailable", "bridge_not_found" -> true;
			default -> false;
		};
	}
}
