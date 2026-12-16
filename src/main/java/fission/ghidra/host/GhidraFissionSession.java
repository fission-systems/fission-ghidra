package fission.ghidra.host;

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
	private final GhidraDecompilerService decompiler;
	private final String binarySha256;

	private GhidraFissionSession(FissionClient client, AddressMapper mapper, SessionInfo info,
			GhidraDecompilerService decompiler, String binarySha256) {
		this.client = client;
		this.mapper = mapper;
		this.info = info;
		this.decompiler = decompiler;
		this.binarySha256 = binarySha256;
	}

	public static GhidraFissionSession open(Program program) throws BridgeException {
		return open(program, Collections.emptyMap());
	}

	public static GhidraFissionSession open(Program program, Map<String, ?> options)
			throws BridgeException {
		ProgramIdentityValidator.ValidatedProgram validated =
			ProgramIdentityValidator.validate(program);

		FissionClient client = FissionClient.start();
		try {
			SessionInfo info = client.open(validated.path(), options);
			long ghidraImageBase = program.getImageBase().getOffset();
			AddressMapper mapper = new AddressMapper(ghidraImageBase, info.imageBase());
			GhidraDecompilerService decompiler = new GhidraDecompilerService(program);
			return new GhidraFissionSession(client, mapper, info, decompiler,
				validated.sha256());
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

	public String binarySha256() {
		return binarySha256;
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

	/** Decompile using Ghidra's built-in decompiler for comparison output. */
	public GhidraDecompilation decompileGhidraHostAddress(long ghidraAddressOffset) {
		return decompiler.decompile(ghidraAddressOffset);
	}

	public GhidraDecompilation decompileGhidraHostAddress(long ghidraAddressOffset,
			CancellationToken cancellationToken) {
		return decompiler.decompile(ghidraAddressOffset, cancellationToken);
	}

	@Override
	public void close() {
		try {
			decompiler.close();
		}
		finally {
			client.close();
		}
	}
}
