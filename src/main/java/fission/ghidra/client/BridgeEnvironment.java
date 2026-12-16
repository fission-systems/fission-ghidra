package fission.ghidra.client;

import java.io.File;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Resolves how to launch the Python bridge process.
 *
 * <p>Resolution is intentionally independent of Ghidra so tests and other
 * hosts can reuse the client. Overrides:
 * <ul>
 *   <li>{@code FISSION_GHIDRA_PYTHON} / {@code -Dfission.ghidra.python}: Python executable</li>
 *   <li>{@code FISSION_GHIDRA_BRIDGE_HOME} / {@code -Dfission.ghidra.bridgeHome}: directory containing {@code fission_ghidra_bridge}</li>
 * </ul>
 */
public final class BridgeEnvironment {
	private static final String PYTHON_PROPERTY = "fission.ghidra.python";
	private static final String PYTHON_ENV = "FISSION_GHIDRA_PYTHON";
	private static final String BRIDGE_HOME_PROPERTY = "fission.ghidra.bridgeHome";
	private static final String BRIDGE_HOME_ENV = "FISSION_GHIDRA_BRIDGE_HOME";
	private static final String BRIDGE_PACKAGE = "fission_ghidra_bridge";
	private static final String BRIDGE_MAIN = "__main__.py";

	private final String pythonExecutable;
	private final Path bridgeHome;

	private BridgeEnvironment(String pythonExecutable, Path bridgeHome) {
		this.pythonExecutable = pythonExecutable;
		this.bridgeHome = bridgeHome;
	}

	public String pythonExecutable() {
		return pythonExecutable;
	}

	public Path bridgeHome() {
		return bridgeHome;
	}

	public static BridgeEnvironment resolve() throws BridgeException {
		String python = firstNonBlank(System.getProperty(PYTHON_PROPERTY),
			System.getenv(PYTHON_ENV), "python3");
		Path bridgeHome = resolveBridgeHome();
		if (!isBridgeHome(bridgeHome)) {
			throw new BridgeException("bridge_not_found",
				"Fission Python bridge package not found at " + bridgeHome
					+ ". Install the extension archive or set " + BRIDGE_HOME_ENV + ".");
		}
		return new BridgeEnvironment(python, bridgeHome.toAbsolutePath().normalize());
	}

	public ProcessBuilder newProcessBuilder() {
		List<String> command = new ArrayList<>();
		command.add(pythonExecutable);
		command.add("-u");
		command.add("-m");
		command.add(BRIDGE_PACKAGE);

		ProcessBuilder builder = new ProcessBuilder(command);
		builder.redirectErrorStream(false);
		Map<String, String> environment = builder.environment();

		String existing = environment.get("PYTHONPATH");
		String bridgePath = bridgeHome.toString();
		if (existing == null || existing.isBlank()) {
			environment.put("PYTHONPATH", bridgePath);
		}
		else {
			environment.put("PYTHONPATH", bridgePath + File.pathSeparator + existing);
		}
		environment.put("PYTHONUNBUFFERED", "1");
		environment.put("PYTHONIOENCODING", "utf-8");
		return builder;
	}

	private static Path resolveBridgeHome() throws BridgeException {
		String property = System.getProperty(BRIDGE_HOME_PROPERTY);
		if (property != null && !property.isBlank()) {
			return Paths.get(property.trim());
		}
		String env = System.getenv(BRIDGE_HOME_ENV);
		if (env != null && !env.isBlank()) {
			return Paths.get(env.trim());
		}

		Path codeSource = codeSourceLocation();
		if (codeSource == null) {
			return Paths.get(BRIDGE_PACKAGE);
		}
		Path start = codeSource;
		if (Files.isRegularFile(start)) {
			// Extension layout: <extension>/lib/fission-ghidra.jar
			start = start.getParent();
		}
		for (Path candidate = start; candidate != null; candidate = candidate.getParent()) {
			Path direct = candidate.resolve(BRIDGE_PACKAGE);
			if (isBridgeHome(direct)) {
				return direct;
			}
			Path nested = candidate.resolve("python").resolve(BRIDGE_PACKAGE);
			if (isBridgeHome(nested)) {
				return candidate.resolve("python");
			}
		}
		return Paths.get("python");
	}

	private static Path codeSourceLocation() {
		try {
			var source = BridgeEnvironment.class.getProtectionDomain().getCodeSource();
			if (source == null || source.getLocation() == null) {
				return null;
			}
			return Paths.get(source.getLocation().toURI());
		}
		catch (URISyntaxException | IllegalArgumentException | SecurityException e) {
			return null;
		}
	}

	private static boolean isBridgeHome(Path home) {
		return home != null && Files.isRegularFile(home.resolve(BRIDGE_PACKAGE).resolve(BRIDGE_MAIN));
	}

	private static String firstNonBlank(String... values) {
		for (String value : values) {
			if (value != null && !value.isBlank()) {
				return value.trim();
			}
		}
		return "python3";
	}
}
