package fission.ghidra.host;

import java.io.File;
import java.util.Collections;
import java.util.Map;

import fission.ghidra.client.AddressMapper;
import fission.ghidra.client.BridgeException;
import fission.ghidra.client.DecompilationResult;
import fission.ghidra.client.FissionClient;
import fission.ghidra.client.SessionInfo;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;

/**
 * Binds one Ghidra {@link Program} to one Fission analysis session and owns
 * the host-side address mapping.
 *
 * <p>This is the only class that knows both Ghidra and Fission objects. The
 * bridge and client packages remain usable without Ghidra on the classpath.
 */
public final class GhidraFissionSession implements AutoCloseable {
	private final FissionClient client;
	private final AddressMapper mapper;
	private final SessionInfo info;

	private GhidraFissionSession(FissionClient client, AddressMapper mapper, SessionInfo info) {
		this.client = client;
		this.mapper = mapper;
		this.info = info;
	}

	public static GhidraFissionSession open(Program program) throws BridgeException {
		return open(program, Collections.emptyMap());
	}

	public static GhidraFissionSession open(Program program, Map<String, ?> options)
			throws BridgeException {
		if (program == null) {
			throw new BridgeException("no_program", "No Ghidra program is active");
		}
		String executablePath = program.getExecutablePath();
		if (executablePath == null || executablePath.isBlank()
				|| !new File(executablePath).isFile()) {
			throw new BridgeException("program_file_unavailable",
				"Ghidra program '" + program.getName()
					+ "' is not backed by a readable local file"
					+ (executablePath == null || executablePath.isBlank()
						? " (executable path is empty)"
						: ": " + executablePath)
					+ ". Import the binary from a local file to use Fission.");
		}

		FissionClient client = FissionClient.start();
		try {
			SessionInfo info = client.open(executablePath, options);
			long ghidraImageBase = program.getImageBase().getOffset();
			AddressMapper mapper = new AddressMapper(ghidraImageBase, info.imageBase());
			return new GhidraFissionSession(client, mapper, info);
		}
		catch (BridgeException | RuntimeException e) {
			client.close();
			throw e;
		}
	}

	public SessionInfo info() {
		return info;
	}

	public AddressMapper mapper() {
		return mapper;
	}

	/** Decompile the function containing a Ghidra address (mapped to Fission). */
	public DecompilationResult decompile(Address ghidraAddress) throws BridgeException {
		return decompileHostAddress(ghidraAddress.getOffset());
	}

	/** Decompile using a raw Ghidra address offset. */
	public DecompilationResult decompileHostAddress(long ghidraAddressOffset)
			throws BridgeException {
		long fissionAddress = mapper.toFission(ghidraAddressOffset);
		return client.decompile(fissionAddress);
	}

	@Override
	public void close() {
		client.close();
	}
}
