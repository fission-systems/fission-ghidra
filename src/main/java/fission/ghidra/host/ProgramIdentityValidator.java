package fission.ghidra.host;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

import fission.ghidra.client.BridgeException;
import ghidra.program.model.listing.Program;

/**
 * Verifies that a Ghidra program and the file Fission is about to analyze are
 * the same binary.
 *
 * <p>Ghidra records the imported file's SHA-256 (and legacy MD5) in the
 * program. Comparing that record against the file currently on disk catches
 * files modified, replaced or truncated after import. Program loading is
 * rejected when no recorded hash exists because the identity cannot be
 * verified.
 */
public final class ProgramIdentityValidator {
	private static final int BUFFER_SIZE = 64 * 1024;

	public record ValidatedProgram(String path, String sha256) {
	}

	private ProgramIdentityValidator() {
	}

	/**
	 * Validate the backing file and return its normalized local path and
	 * SHA-256 digest for comparison artifacts.
	 */
	public static ValidatedProgram validate(Program program) throws BridgeException {
		if (program == null) {
			throw new BridgeException("no_program", "No Ghidra program is active");
		}
		if (program.isClosed()) {
			throw new BridgeException("program_closed",
				"Ghidra program '" + program.getName() + "' is closed");
		}
		String executablePath = program.getExecutablePath();
		if (executablePath == null || executablePath.isBlank()) {
			throw new BridgeException("program_file_unavailable",
				"Ghidra program '" + program.getName()
					+ "' has no backing executable path. Import the binary from a local file "
					+ "to use Fission.");
		}
		Path file = Paths.get(executablePath);
		if (!Files.isRegularFile(file) || !Files.isReadable(file)) {
			throw new BridgeException("program_file_unavailable",
				"Ghidra program '" + program.getName() + "' is not backed by a readable local file: "
					+ executablePath + ". Restore the file or re-import the binary.");
		}
		String actualSha256 = verifyRecordedHash(program, file);
		return new ValidatedProgram(file.toAbsolutePath().normalize().toString(), actualSha256);
	}

	private static String verifyRecordedHash(Program program, Path file) throws BridgeException {
		String expectedSha256 = normalizeHash(program.getExecutableSHA256());
		String expectedMd5 = normalizeHash(program.getExecutableMD5());
		if (expectedSha256 == null && expectedMd5 == null) {
			throw new BridgeException("program_identity_unverified",
				"Ghidra program '" + program.getName()
					+ "' has no recorded executable SHA-256/MD5, so its identity cannot be "
					+ "verified against " + file + ". Re-import the binary from a local file.");
		}
		String actualSha256 = hashFile(file, "SHA-256");
		if (expectedSha256 != null) {
			if (!expectedSha256.equalsIgnoreCase(actualSha256)) {
				throw mismatch(program, file, "SHA-256", expectedSha256, actualSha256);
			}
			return actualSha256;
		}
		String actualMd5 = hashFile(file, "MD5");
		if (!expectedMd5.equalsIgnoreCase(actualMd5)) {
			throw mismatch(program, file, "MD5", expectedMd5, actualMd5);
		}
		return actualSha256;
	}

	private static BridgeException mismatch(Program program, Path file, String algorithm,
			String expected, String actual) {
		return new BridgeException("program_file_changed",
			"File on disk changed after Ghidra imported program '" + program.getName()
				+ "': expected " + algorithm + " " + expected + ", found " + actual
				+ " (" + file + "). Re-import the binary or restore the original file so "
				+ "Ghidra and Fission analyze the same bytes.");
	}

	private static String hashFile(Path file, String algorithm) throws BridgeException {
		MessageDigest digest;
		try {
			digest = MessageDigest.getInstance(algorithm);
		}
		catch (NoSuchAlgorithmException e) {
			throw new BridgeException("program_validation_failed",
				"Hash algorithm " + algorithm + " is unavailable", e);
		}
		try (InputStream input = Files.newInputStream(file)) {
			byte[] buffer = new byte[BUFFER_SIZE];
			int read;
			while ((read = input.read(buffer)) != -1) {
				digest.update(buffer, 0, read);
			}
		}
		catch (IOException e) {
			throw new BridgeException("program_file_unavailable",
				"Failed to read backing file " + file + ": " + e.getMessage(), e);
		}
		return HexFormat.of().formatHex(digest.digest());
	}

	private static String normalizeHash(String value) {
		if (value == null) {
			return null;
		}
		String trimmed = value.trim();
		return trimmed.isEmpty() ? null : trimmed;
	}
}
