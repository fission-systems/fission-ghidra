package fission.ghidra.host;

import ghidra.framework.Application;

/** Read-only Ghidra version identifiers for research/regression artifacts. */
public final class GhidraEnvironment {
	private static final String UNKNOWN = "unknown";

	private GhidraEnvironment() {
	}

	public static String versionString() {
		try {
			String version = Application.getApplicationVersion();
			String release = Application.getApplicationReleaseName();
			String buildDate = Application.getBuildDate();
			StringBuilder value = new StringBuilder(
				version == null || version.isBlank() ? UNKNOWN : version);
			if (release != null && !release.isBlank()) {
				value.append(" (").append(release);
				if (buildDate != null && !buildDate.isBlank()) {
					value.append(" ").append(buildDate);
				}
				value.append(")");
			}
			return value.toString();
		}
		catch (RuntimeException | LinkageError e) {
			return UNKNOWN;
		}
	}
}
