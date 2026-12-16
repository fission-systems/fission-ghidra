package fission.ghidra.client;

import java.nio.file.Path;
import java.util.Collections;

import com.google.gson.JsonObject;

/**
 * Dependency-free Java integration test for the host-agnostic client.
 * Run through scripts/test-java.sh after building the extension.
 */
public final class ClientIntegrationTest {
	private static int assertions;

	public static void main(String[] args) throws Exception {
		Path fixture = Path.of(args.length > 0 ? args[0] : "tests/fixtures/elf_x64_ground_truth.elf")
			.toAbsolutePath();
		Path macho = Path.of("tests/fixtures/macho_x64_calls").toAbsolutePath();

		testAddressMapper();
		testEndToEnd(fixture, macho);
		testErrors(fixture);
		testDeadProcessIsNotRestarted();
		testMissingPython();

		System.out.println("Java client integration tests passed (" + assertions + " assertions).");
	}

	private static void testAddressMapper() {
		AddressMapper same = new AddressMapper(0x400000L, 0x400000L);
		check(same.toFission(0x401000L) == 0x401000L, "identity toFission");
		check(same.toHost(0x401000L) == 0x401000L, "identity toHost");

		AddressMapper rebased = new AddressMapper(0x100000L, 0x400000L);
		check(rebased.toFission(0x101470L) == 0x401470L, "rebased toFission");
		check(rebased.toHost(0x401470L) == 0x101470L, "rebased toHost");
		check(AddressMapper.parseHex("0x401470") == 0x401470L, "parseHex");
		check(AddressMapper.parseHex("0xffffffff80000000") == 0xffffffff80000000L,
			"parseHex unsigned high bit");
		check("0xffffffff80000000"
			.equals(AddressMapper.toHex(Long.parseUnsignedLong("ffffffff80000000", 16))),
			"toHex unsigned high bit");
	}

	private static void testEndToEnd(Path fixture, Path macho) throws Exception {
		try (FissionClient client = FissionClient.start()) {
			HandshakeInfo handshake = client.handshake();
			check(handshake.protocolVersion() == 1, "protocol version");
			check(handshake.sdk().available() && handshake.sdk().compatible(), "sdk compatible");
			check("0.1.0".equals(handshake.sdk().version()), "sdk version");

			SessionInfo info = client.open(fixture.toString(), Collections.emptyMap());
			check("ELF64".equals(info.format()), "format");
			check("x86_64".equals(info.arch()), "arch");
			check(info.bits() == 64, "bits");
			check(info.imageBase() == 0x200000L, "image base");
			check(info.entryPoint() == 0x201690L, "entry point");
			check(info.functionCount() == 21, "function count");
			check(info.engineCommit() != null && info.engineCommit().length() == 40, "engine commit");

			AddressMapper mapper = new AddressMapper(0x200000L, info.imageBase());
			DecompilationResult result = client.decompile(mapper.toFission(0x201470L));
			check(result.address() == 0x201470L, "decompiled address");
			check("sum_bytes".equals(result.name()), "decompiled name");
			check(result.code().contains("sum_bytes"), "decompiled code");
			check("c".equals(result.codeLanguage()), "code language");
			check(result.engineUsed() != null, "engine used");
			check(!result.lineMappings().isEmpty(), "line mappings present");
			check(result.lineMappings().stream()
				.anyMatch(mapping -> mapping.addresses().contains(0x201470L)),
				"line mappings include function entry address");
			client.close();
			check(!client.isAlive(), "client closed");
		}

		// Rebased mapping: pretend Ghidra placed the Mach-O image at 0x10000.
		try (FissionClient client = FissionClient.start()) {
			SessionInfo info = client.open(macho.toString(), Collections.emptyMap());
			check(info.imageBase() == 0x100000000L, "macho image base");
			AddressMapper mapper = new AddressMapper(0x10000L, info.imageBase());
			long hostEntry = mapper.toHost(0x1000005a0L);
			check(hostEntry == 0x105a0L, "macho mapped host entry");
			DecompilationResult result = client.decompile(mapper.toFission(hostEntry));
			check("bump".equals(result.name()), "macho decompiled name");
		}
	}

	private static void testErrors(Path fixture) throws Exception {
		FissionBridge bridge = new FissionBridge();
		try {
			JsonObject params = new JsonObject();
			params.addProperty("address", "0x201470");
			BridgeException notOpen = expectBridgeError(
				() -> bridge.request("decompile", params, 10_000));
			check("session_not_open".equals(notOpen.code()), "decompile before open");

			BridgeException unknown = expectBridgeError(
				() -> bridge.request("unknown_method", new JsonObject(), 10_000));
			check("unknown_method".equals(unknown.code()), "unknown method");
		}
		finally {
			bridge.close();
		}

		BridgeEnvironment env = BridgeEnvironment.resolve();
		check(env.bridgeHome() != null && env.pythonExecutable() != null, "bridge environment");
	}

	private static void testDeadProcessIsNotRestarted() throws Exception {
		FissionBridge bridge = new FissionBridge();
		try {
			JsonObject params = new JsonObject();
			bridge.request("handshake", params, 10_000);
			java.lang.reflect.Field processField = FissionBridge.class.getDeclaredField("process");
			processField.setAccessible(true);
			Process process = (Process) processField.get(bridge);
			process.destroyForcibly();
			process.waitFor();

			BridgeException error = expectBridgeError(
				() -> bridge.request("ping", new JsonObject(), 5_000));
			check("bridge_closed".equals(error.code()), "dead bridge is not restarted");
		}
		finally {
			bridge.close();
		}
	}

	private static void testMissingPython() {
		String previous = System.getProperty("fission.ghidra.python");
		System.setProperty("fission.ghidra.python", "/definitely/not/a/python");
		try {
			BridgeException error = expectBridgeError(FissionClient::start);
			check("python_unavailable".equals(error.code()), "missing python code");
		}
		finally {
			if (previous == null) {
				System.clearProperty("fission.ghidra.python");
			}
			else {
				System.setProperty("fission.ghidra.python", previous);
			}
		}
	}

	@FunctionalInterface
	private interface ThrowingRunnable {
		void run() throws Exception;
	}

	private static BridgeException expectBridgeError(ThrowingRunnable action) {
		try {
			action.run();
		}
		catch (BridgeException e) {
			return e;
		}
		catch (Exception e) {
			throw new AssertionError("expected BridgeException, got " + e, e);
		}
		throw new AssertionError("expected BridgeException, but call succeeded");
	}

	private static void check(boolean condition, String name) {
		assertions++;
		if (!condition) {
			throw new AssertionError("failed: " + name);
		}
	}
}
