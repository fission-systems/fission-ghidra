package fission.ghidra.client;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

/**
 * High-level, host-agnostic client for one Fission analysis session.
 *
 * <p>All analysis runs in the separate Python process. This client performs
 * only protocol framing, compatibility checks and response parsing.
 */
public final class FissionClient implements AutoCloseable {
	public static final int EXPECTED_PROTOCOL_VERSION = 1;

	private static final long HANDSHAKE_TIMEOUT_MS = 10_000;
	private static final long OPEN_TIMEOUT_MS = 120_000;
	private static final long DECOMPILE_TIMEOUT_MS = 120_000;

	private final FissionBridge bridge;
	private volatile HandshakeInfo handshake;
	private volatile SessionInfo session;
	private volatile boolean closed;

	private FissionClient(FissionBridge bridge) {
		this.bridge = bridge;
	}

	/** Start the bridge process and verify protocol and SDK compatibility. */
	public static FissionClient start() throws BridgeException {
		FissionBridge bridge = new FissionBridge();
		FissionClient client = new FissionClient(bridge);
		try {
			bridge.start();
			client.performHandshake();
			return client;
		}
		catch (BridgeException e) {
			bridge.close();
			throw e;
		}
	}

	private void performHandshake() throws BridgeException {
		JsonObject result = bridge.request("handshake", new JsonObject(), HANDSHAKE_TIMEOUT_MS);
		int protocolVersion = (int) FissionBridge.getLong(result, "protocol_version", -1);
		if (protocolVersion != EXPECTED_PROTOCOL_VERSION) {
			throw new BridgeException("incompatible_protocol",
				"Unsupported Fission bridge protocol version " + protocolVersion
					+ " (expected " + EXPECTED_PROTOCOL_VERSION + ")");
		}
		JsonObject sdkObject = result.has("sdk") && result.get("sdk").isJsonObject()
			? result.getAsJsonObject("sdk")
			: new JsonObject();
		SdkInfo sdk = new SdkInfo(
			FissionBridge.getBoolean(sdkObject, "available", false),
			FissionBridge.getBoolean(sdkObject, "compatible", false),
			FissionBridge.getString(sdkObject, "version", null),
			FissionBridge.getString(sdkObject, "engine_version", null),
			FissionBridge.getString(sdkObject, "engine_commit", null),
			FissionBridge.getString(sdkObject, "compatibility_message", null));
		HandshakeInfo info = new HandshakeInfo(
			protocolVersion,
			FissionBridge.getString(result, "bridge_version", "unknown"),
			FissionBridge.getString(result, "python_version", "unknown"),
			sdk);
		handshake = info;

		if (!sdk.available()) {
			throw new BridgeException("sdk_unavailable",
				sdk.compatibilityMessage() != null
					? sdk.compatibilityMessage()
					: "fission-python is not installed in the configured Python environment");
		}
		if (!sdk.compatible()) {
			throw new BridgeException("incompatible_sdk",
				sdk.compatibilityMessage() != null
					? sdk.compatibilityMessage()
					: "Installed fission-python SDK is not compatible with this extension");
		}
	}

	public HandshakeInfo handshake() {
		return handshake;
	}

	public SessionInfo session() {
		return session;
	}

	public boolean isAlive() {
		return !closed && bridge.isAlive();
	}

	/**
	 * Open a binary file in the bridge process.
	 *
	 * @param path absolute or process-relative path to the binary
	 * @param options optional Fission analysis options (string/boolean/number values)
	 */
	public SessionInfo open(String path, Map<String, ?> options) throws BridgeException {
		if (closed) {
			throw new BridgeException("bridge_closed", "Fission client is closed");
		}
		JsonObject params = new JsonObject();
		params.addProperty("path", path);
		JsonObject optionObject = new JsonObject();
		if (options != null) {
			for (Map.Entry<String, ?> entry : options.entrySet()) {
				Object value = entry.getValue();
				if (value instanceof Boolean bool) {
					optionObject.addProperty(entry.getKey(), bool);
				}
				else if (value instanceof Number number) {
					optionObject.addProperty(entry.getKey(), number);
				}
				else if (value instanceof String string) {
					optionObject.addProperty(entry.getKey(), string);
				}
				else if (value != null) {
					throw new IllegalArgumentException(
						"unsupported option type for '" + entry.getKey() + "': "
							+ value.getClass().getName());
				}
			}
		}
		params.add("options", optionObject);
		JsonObject result = bridge.request("open", params, OPEN_TIMEOUT_MS);
		SessionInfo info;
		try {
			info = new SessionInfo(
				FissionBridge.getString(result, "path", path),
				FissionBridge.getString(result, "format", "unknown"),
				FissionBridge.getString(result, "arch", "unknown"),
				(int) FissionBridge.getLong(result, "bits", 0),
				FissionBridge.getString(result, "endian", "unknown"),
				FissionBridge.getString(result, "processor", null),
				FissionBridge.getString(result, "language", null),
				AddressMapper.parseHex(FissionBridge.getString(result, "image_base", "0x0")),
				AddressMapper.parseHex(FissionBridge.getString(result, "entry_point", "0x0")),
				FissionBridge.getLong(result, "size", 0),
				(int) FissionBridge.getLong(result, "section_count", 0),
				(int) FissionBridge.getLong(result, "function_count", 0),
				FissionBridge.getString(result, "sdk_version", null),
				FissionBridge.getString(result, "engine_version", null),
				FissionBridge.getString(result, "engine_commit", null));
		}
		catch (IllegalArgumentException e) {
			throw new BridgeException("bridge_error",
				"Fission bridge returned an invalid session description: " + e.getMessage(), e);
		}
		session = info;
		return info;
	}

	/** Decompile one function at an address in Fission's address space. */
	public DecompilationResult decompile(long fissionAddress) throws BridgeException {
		if (closed) {
			throw new BridgeException("bridge_closed", "Fission client is closed");
		}
		if (session == null) {
			throw new BridgeException("session_not_open", "No Fission binary session is open");
		}
		JsonObject params = new JsonObject();
		params.addProperty("address", AddressMapper.toHex(fissionAddress));
		JsonObject result = bridge.request("decompile", params, DECOMPILE_TIMEOUT_MS);
		try {
			return new DecompilationResult(
				AddressMapper.parseHex(FissionBridge.getString(result, "address", "0x0")),
				FissionBridge.getString(result, "name", ""),
				(int) FissionBridge.getLong(result, "size", 0),
				FissionBridge.getString(result, "code", ""),
				FissionBridge.getString(result, "code_language", "c"),
				FissionBridge.getString(result, "engine_used", null),
				FissionBridge.getBoolean(result, "fell_back", false),
				FissionBridge.getString(result, "fallback_reason", null),
				FissionBridge.getString(result, "code_prehir", null),
				parseLineMappings(result));
		}
		catch (IllegalArgumentException e) {
			throw new BridgeException("bridge_error",
				"Fission bridge returned an invalid decompilation result: " + e.getMessage(), e);
		}
	}

	private static List<LineMapping> parseLineMappings(JsonObject result) {
		JsonElement element = result.get("line_mappings");
		if (element == null || !element.isJsonArray()) {
			return Collections.emptyList();
		}
		JsonArray array = element.getAsJsonArray();
		List<LineMapping> mappings = new ArrayList<>(array.size());
		for (JsonElement item : array) {
			if (!item.isJsonObject()) {
				continue;
			}
			JsonObject mapping = item.getAsJsonObject();
			int lineNumber = (int) FissionBridge.getLong(mapping, "line_number", 0);
			List<Long> addresses = new ArrayList<>();
			JsonElement addressElement = mapping.get("addresses");
			if (addressElement != null && addressElement.isJsonArray()) {
				for (JsonElement address : addressElement.getAsJsonArray()) {
					if (address.isJsonPrimitive()) {
						addresses.add(AddressMapper.parseHex(address.getAsString()));
					}
				}
			}
			List<String> definedVariables = new ArrayList<>();
			JsonElement variableElement = mapping.get("defined_variables");
			if (variableElement != null && variableElement.isJsonArray()) {
				for (JsonElement variable : variableElement.getAsJsonArray()) {
					if (variable.isJsonPrimitive()) {
						definedVariables.add(variable.getAsString());
					}
				}
			}
			if (lineNumber > 0) {
				mappings.add(new LineMapping(lineNumber,
					Collections.unmodifiableList(addresses),
					Collections.unmodifiableList(definedVariables)));
			}
		}
		return Collections.unmodifiableList(mappings);
	}

	/**
	 * Tear down the client. Closing is immediate and idempotent so it is safe
	 * from a UI shutdown path even while a request is in flight.
	 */
	@Override
	public void close() {
		closed = true;
		session = null;
		bridge.close();
	}
}
