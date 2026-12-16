#!/usr/bin/env bash
# End-to-end check against a real Ghidra installation.
#
# Temporarily installs the built extension archive into
# $GHIDRA_INSTALL_DIR/Ghidra/Extensions/fission-ghidra, imports the ELF fixture
# headlessly, and verifies plugin-package discovery, session creation, address
# mapping and decompilation. The temporary extension is removed on exit, and
# the script refuses to run if that extension directory already exists.
#
# Usage:
#   GHIDRA_INSTALL_DIR=/path/to/ghidra \
#   FISSION_TEST_PYTHON=/path/to/python \
#   scripts/test-ghidra-headless.sh
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -z "${GHIDRA_INSTALL_DIR:-}" ]]; then
	echo "GHIDRA_INSTALL_DIR must be set to a Ghidra installation." >&2
	exit 1
fi
python_bin="${FISSION_TEST_PYTHON:-python3}"

if [[ -n "${FISSION_EXTENSION_ZIP:-}" ]]; then
	zip_path="$FISSION_EXTENSION_ZIP"
else
	zip_path="$(ls -t "$repo_root"/dist/*fission-ghidra.zip 2>/dev/null | head -n 1 || true)"
fi
if [[ -z "$zip_path" || ! -f "$zip_path" ]]; then
	echo "No extension archive found. Build it first with gradlew -p . buildExtension." >&2
	exit 1
fi

ext_dir="$GHIDRA_INSTALL_DIR/Ghidra/Extensions/fission-ghidra"
if [[ -e "$ext_dir" ]]; then
	echo "Refusing to overwrite existing extension at $ext_dir" >&2
	exit 1
fi

tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/fission-ghidra-headless.XXXXXX")"
cleanup() {
	rm -rf "$ext_dir" "$tmp_dir"
}
trap cleanup EXIT

mkdir -p "$tmp_dir/extract" "$tmp_dir/scripts" "$tmp_dir/project" "$tmp_dir/fixture"
unzip -q "$zip_path" -d "$tmp_dir/extract"
source_dir="$(find "$tmp_dir/extract" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
mkdir -p "$(dirname "$ext_dir")"
cp -R "$source_dir" "$ext_dir"
# Import a temporary copy so the identity-mismatch check can modify the file
# without touching the checked-in fixture.
cp "$repo_root/tests/fixtures/elf_x64_ground_truth.elf" "$tmp_dir/fixture/sample.elf"

cat > "$tmp_dir/scripts/VerifyFission.java" <<'JAVA'
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

import ghidra.app.script.GhidraScript;
import ghidra.framework.plugintool.Plugin;
import ghidra.framework.plugintool.util.PluginPackage;
import ghidra.util.classfinder.ClassSearcher;
import fission.ghidra.client.BridgeException;
import fission.ghidra.client.DecompilationResult;
import fission.ghidra.compare.ComparisonMetadata;
import fission.ghidra.compare.ComparisonResult;
import fission.ghidra.compare.FunctionIdentity;
import fission.ghidra.compare.SourceLines;
import fission.ghidra.host.GhidraDecompilation;
import fission.ghidra.host.GhidraEnvironment;
import fission.ghidra.host.GhidraFissionSession;
import fission.ghidra.plugin.FissionPluginPackage;

public class VerifyFission extends GhidraScript {
    @Override
    public void run() throws Exception {
        println("PROGRAM=" + currentProgram.getName());
        println("EXEC=" + currentProgram.getExecutablePath());
        println("IMAGE_BASE=" + currentProgram.getImageBase());
        println("PLUGIN_PACKAGE_EXISTS=" + PluginPackage.exists(FissionPluginPackage.NAME));
        boolean pluginFound = ClassSearcher.getClasses(Plugin.class).stream()
            .anyMatch(type -> type.getName().equals("fission.ghidra.plugin.FissionPlugin"));
        println("PLUGIN_CLASS_FOUND=" + pluginFound);
        long hostAddress = currentProgram.getImageBase().getOffset() + 0x1470L;
        println("HOST_ADDRESS=0x" + Long.toHexString(hostAddress));
        try (GhidraFissionSession session = GhidraFissionSession.open(currentProgram)) {
            println("SESSION_IMAGE_BASE=0x" + Long.toHexString(session.info().imageBase()));
            println("SESSION_FORMAT=" + session.info().format());
            DecompilationResult result = session.decompileHostAddress(hostAddress);
            println("RESULT_NAME=" + result.name());
            println("RESULT_ADDRESS=0x" + Long.toHexString(result.address()));
            println("RESULT_LANGUAGE=" + result.codeLanguage());
            println("RESULT_CODE_HAS_NAME=" + result.code().contains("sum_bytes"));
            println("RESULT_LINE_MAPPINGS=" + !result.lineMappings().isEmpty());

            GhidraDecompilation ghidra = session.decompileGhidraHostAddress(hostAddress);
            println("GHIDRA_DECOMPILE_OK=" + ghidra.success());
            println("GHIDRA_DECOMPILE_ERROR=" + (ghidra.errorMessage() == null ? "" : ghidra.errorMessage()));
            println("GHIDRA_DECOMPILE_HAS_NAME=" + ghidra.code().contains("sum_bytes"));
            println("GHIDRA_LINE_ADDRESSES="
                + ghidra.lines().stream().anyMatch(line -> !line.addresses().isEmpty()));

            var fissionLines = SourceLines.fromCode(result.code(),
                SourceLines.fromFissionMappings(result.lineMappings()));
            long mappedEntry = session.mapper().toFission(hostAddress);
            var identity = FunctionIdentity.evaluate(
                "sum_bytes", hostAddress, ghidra.functionSize(),
                result.name(), result.address(), result.size(), mappedEntry,
                ghidra.success() ? null : ghidra.errorMessage());
            var metadata = new ComparisonMetadata(
                currentProgram.getName(), session.info().format(), session.info().arch(),
                session.info().bits(), session.binarySha256(), GhidraEnvironment.versionString(),
                session.info().sdkVersion(), session.info().engineVersion(),
                session.info().engineCommit(), result.codeLanguage(),
                result.engineUsed(), result.fellBack(), result.fallbackReason());
            var comparison = ComparisonResult.create(
                identity, hostAddress, mappedEntry,
                session.mapper().hostImageBase(), session.mapper().fissionImageBase(),
                metadata, ghidra.code(), result.code(),
                ghidra.success() ? null : ghidra.errorMessage(), null,
                ghidra.success() ? ghidra.lines() : java.util.List.of(), fissionLines);
            println("COMPARISON_ROWS=" + comparison.rows().size());
            println("COMPARISON_STATS=" + comparison.stats().summary());
            println("COMPARISON_ADDRESS_MAPS="
                + (comparison.rowForHostAddress(hostAddress, session.mapper()) >= 0));
            println("GHIDRA_FUNCTION_SIZE=" + ghidra.functionSize());
            println("FISSION_FUNCTION_SIZE=" + result.size());
            println("FUNCTION_IDENTITY_CONSISTENT=" + comparison.identity().consistent());
            println("FUNCTION_IDENTITY_WARNINGS=" + comparison.identity().warnings());
            println("BINARY_SHA256_PRESENT="
                + (comparison.binarySha256() != null && comparison.binarySha256().length() == 64));
            println("GHIDRA_VERSION_PRESENT="
                + (comparison.ghidraVersion() != null && !comparison.ghidraVersion().equals("unknown")));
            println("ALIGNMENT_ALGORITHM=" + comparison.alignmentAlgorithm());
            println("FISSION_FALLBACK_INFO="
                + (result.engineUsed() != null && !result.engineUsed().isBlank()));
            var monitorToken = new fission.ghidra.host.CancellationToken();
            var monitor = fission.ghidra.host.GhidraDecompilerService
                .cancellationMonitor(monitorToken);
            println("GHIDRA_CANCEL_MONITOR_BEFORE=" + monitor.isCancelled());
            monitorToken.cancel();
            println("GHIDRA_CANCEL_MONITOR_AFTER=" + monitor.isCancelled());
            var cancelledToken = new fission.ghidra.host.CancellationToken();
            cancelledToken.cancel();
            var cancelled = session.decompileGhidraHostAddress(hostAddress, cancelledToken);
            println("GHIDRA_CANCEL_SUPPORTED="
                + (!cancelled.success() && cancelled.errorMessage().contains("cancelled")));
        }

        Path executable = Path.of(currentProgram.getExecutablePath());
        byte[] original = Files.readAllBytes(executable);
        String mismatchCode = "none";
        try {
            Files.write(executable, new byte[] { 0 }, StandardOpenOption.APPEND);
            try (GhidraFissionSession ignored = GhidraFissionSession.open(currentProgram)) {
                mismatchCode = "none";
            }
            catch (BridgeException error) {
                mismatchCode = error.code();
            }
        }
        finally {
            Files.write(executable, original);
        }
        println("FILE_MISMATCH_CODE=" + mismatchCode);
    }
}
JAVA

log="$tmp_dir/headless.log"
if ! FISSION_GHIDRA_PYTHON="$python_bin" "$GHIDRA_INSTALL_DIR/support/analyzeHeadless" \
	"$tmp_dir/project" TestProj \
	-import "$tmp_dir/fixture/sample.elf" \
	-scriptPath "$tmp_dir/scripts" \
	-postScript VerifyFission.java \
	-deleteproject > "$log" 2>&1; then
	cat "$log" >&2
	exit 1
fi

grep -E 'PROGRAM=|EXEC=|IMAGE_BASE=|PLUGIN_PACKAGE_EXISTS=|PLUGIN_CLASS_FOUND=|HOST_ADDRESS=|SESSION_|RESULT_|GHIDRA_DECOMPILE_|GHIDRA_LINE_|COMPARISON_|FUNCTION_IDENTITY_|BINARY_SHA256_|GHIDRA_VERSION_|ALIGNMENT_|FISSION_FALLBACK_|GHIDRA_CANCEL_|GHIDRA_CANCEL_MONITOR_|FILE_MISMATCH_CODE=' "$log" \
	| sed -E 's/^.*VerifyFission\.java> //; s/ \(GhidraScript\).*$//'

for expected in \
	'PLUGIN_PACKAGE_EXISTS=true' \
	'PLUGIN_CLASS_FOUND=true' \
	'SESSION_IMAGE_BASE=0x200000' \
	'SESSION_FORMAT=ELF64' \
	'RESULT_NAME=sum_bytes' \
	'RESULT_ADDRESS=0x201470' \
	'RESULT_LANGUAGE=c' \
	'RESULT_CODE_HAS_NAME=true' \
	'RESULT_LINE_MAPPINGS=true' \
	'GHIDRA_DECOMPILE_OK=true' \
	'GHIDRA_DECOMPILE_HAS_NAME=true' \
	'GHIDRA_LINE_ADDRESSES=true' \
	'COMPARISON_ADDRESS_MAPS=true' \
	'FUNCTION_IDENTITY_CONSISTENT=true' \
	'BINARY_SHA256_PRESENT=true' \
	'GHIDRA_VERSION_PRESENT=true' \
	'ALIGNMENT_ALGORITHM=myers' \
	'FISSION_FALLBACK_INFO=true' \
	'GHIDRA_CANCEL_MONITOR_BEFORE=false' \
	'GHIDRA_CANCEL_MONITOR_AFTER=true' \
	'GHIDRA_CANCEL_SUPPORTED=true' \
	'FILE_MISMATCH_CODE=program_file_changed'; do
	if ! grep -q "$expected" "$log"; then
		echo "Missing expected headless result: $expected" >&2
		cat "$log" >&2
		exit 1
	fi
done
echo "Ghidra headless integration test passed."
