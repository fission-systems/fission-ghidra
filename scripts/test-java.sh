#!/usr/bin/env bash
# Runs the dependency-free Java client integration tests against the local
# Python bridge. Requires a Python interpreter with fission-python installed:
#
#   GHIDRA_INSTALL_DIR=/path/to/ghidra \
#   FISSION_TEST_PYTHON=/path/to/python \
#   scripts/test-java.sh
#
# Build the Java classes first with: gradlew -p . buildExtension
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -z "${GHIDRA_INSTALL_DIR:-}" ]]; then
	echo "GHIDRA_INSTALL_DIR must be set to a Ghidra installation." >&2
	exit 1
fi
python_bin="${FISSION_TEST_PYTHON:-python3}"
java_bin="${JAVA_HOME:+$JAVA_HOME/bin/}java"
javac_bin="${JAVA_HOME:+$JAVA_HOME/bin/}javac"

gson_jar="$(find "$GHIDRA_INSTALL_DIR" -name 'gson-*.jar' | head -n 1)"
if [[ -z "$gson_jar" ]]; then
	echo "gson jar not found under $GHIDRA_INSTALL_DIR" >&2
	exit 1
fi

out_dir="$(mktemp -d "${TMPDIR:-/tmp}/fission-ghidra-java-test.XXXXXX")"
trap 'rm -rf "$out_dir"' EXIT

"$javac_bin" -d "$out_dir/classes" \
	-cp "$repo_root/build/classes/java/main:$gson_jar" \
	$(find "$repo_root/tests/java" -name '*.java')

FISSION_GHIDRA_PYTHON="$python_bin" \
FISSION_GHIDRA_BRIDGE_HOME="$repo_root/python" \
"$java_bin" -cp "$out_dir/classes:$repo_root/build/classes/java/main:$gson_jar" \
	fission.ghidra.plugin.ExecutorPolicyTest

FISSION_GHIDRA_PYTHON="$python_bin" \
FISSION_GHIDRA_BRIDGE_HOME="$repo_root/python" \
"$java_bin" -cp "$out_dir/classes:$repo_root/build/classes/java/main:$gson_jar" \
	fission.ghidra.compare.ComparisonTest

FISSION_GHIDRA_PYTHON="$python_bin" \
FISSION_GHIDRA_BRIDGE_HOME="$repo_root/python" \
"$java_bin" -cp "$out_dir/classes:$repo_root/build/classes/java/main:$gson_jar" \
	fission.ghidra.client.ClientIntegrationTest "$repo_root/tests/fixtures/elf_x64_ground_truth.elf"
