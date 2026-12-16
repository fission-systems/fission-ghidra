package fission.ghidra.client;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicLong;
import java.util.logging.Level;
import java.util.logging.Logger;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * Owns one Python bridge process and speaks the JSON-lines protocol.
 *
 * <p>This class has no Ghidra dependencies and contains no analysis logic: it
 * only transports requests to the bridge and maps process/protocol failures to
 * {@link BridgeException}. Process failures are isolated from the host.
 */
public final class FissionBridge implements AutoCloseable {
	private static final Logger LOG = Logger.getLogger(FissionBridge.class.getName());
	private static final int STDERR_TAIL_LIMIT = 80;
	private static final long PROCESS_STOP_WAIT_MS = 500;

	private final Object lifecycleLock = new Object();
	private final Object writeLock = new Object();
	private final Object stderrLock = new Object();
	private final AtomicLong nextId = new AtomicLong();
	private final Map<Long, CompletableFuture<JsonObject>> pending = new ConcurrentHashMap<>();
	private final Deque<String> stderrTail = new ArrayDeque<>();

	private volatile Process process;
	private boolean started;
	private BufferedWriter writer;
	private Thread stdoutThread;
	private Thread stderrThread;

	public void start() throws BridgeException {
		synchronized (lifecycleLock) {
			if (process != null && process.isAlive()) {
				return;
			}
			if (started) {
				throw new BridgeException("bridge_closed",
					"Fission bridge process is no longer running" + stderrHint());
			}
			BridgeEnvironment environment = BridgeEnvironment.resolve();
			ProcessBuilder builder = environment.newProcessBuilder();
			Process started;
			try {
				started = builder.start();
			}
			catch (IOException e) {
				throw new BridgeException("python_unavailable",
					"Failed to start Python bridge with '" + environment.pythonExecutable()
						+ "' (set FISSION_GHIDRA_PYTHON to a Python with fission-python installed): "
						+ e.getMessage(),
					e);
			}
			writer = new BufferedWriter(
				new OutputStreamWriter(started.getOutputStream(), StandardCharsets.UTF_8));
			process = started;
			this.started = true;

			Thread out = new Thread(() -> readResponses(started), "Fission-Bridge-Stdout");
			out.setDaemon(true);
			Thread err = new Thread(() -> drainStderr(started), "Fission-Bridge-Stderr");
			err.setDaemon(true);
			stdoutThread = out;
			stderrThread = err;
			out.start();
			err.start();
		}
	}

	public boolean isAlive() {
		Process current = process;
		return current != null && current.isAlive();
	}

	public boolean hasInFlightRequests() {
		return !pending.isEmpty();
	}

	public JsonObject request(String method, JsonObject params, long timeoutMs)
			throws BridgeException {
		start();
		long id = nextId.incrementAndGet();
		CompletableFuture<JsonObject> future = new CompletableFuture<>();
		pending.put(id, future);

		JsonObject request = new JsonObject();
		request.addProperty("id", id);
		request.addProperty("method", method);
		request.add("params", params == null ? new JsonObject() : params);

		synchronized (writeLock) {
			BufferedWriter currentWriter = writer;
			Process currentProcess = process;
			if (currentWriter == null || currentProcess == null || !currentProcess.isAlive()) {
				pending.remove(id);
				throw new BridgeException("bridge_closed", "Fission bridge process is not running");
			}
			try {
				currentWriter.write(request.toString());
				currentWriter.newLine();
				currentWriter.flush();
			}
			catch (IOException e) {
				pending.remove(id);
				closeProcess("failed to write request '" + method + "': " + e.getMessage());
				throw new BridgeException("bridge_io_error",
					"Failed to write to Fission bridge: " + e.getMessage(), e);
			}
		}

		try {
			JsonObject response = future.get(timeoutMs, TimeUnit.MILLISECONDS);
			return parseResponse(response);
		}
		catch (TimeoutException e) {
			pending.remove(id);
			String message = "Fission bridge request '" + method + "' timed out after "
				+ timeoutMs + " ms";
			// A late response could desynchronise the session; restart on next use.
			closeProcess(message);
			throw new BridgeException("timeout", message);
		}
		catch (InterruptedException e) {
			pending.remove(id);
			Thread.currentThread().interrupt();
			throw new BridgeException("interrupted",
				"Interrupted while waiting for Fission bridge response to '" + method + "'", e);
		}
		catch (ExecutionException e) {
			Throwable cause = e.getCause();
			if (cause instanceof BridgeException bridgeException) {
				throw bridgeException;
			}
			throw new BridgeException("bridge_error",
				"Fission bridge request '" + method + "' failed: " + cause, cause);
		}
	}

	private JsonObject parseResponse(JsonObject response) throws BridgeException {
		JsonElement ok = response.get("ok");
		if (ok == null || !ok.isJsonPrimitive() || !ok.getAsBoolean()) {
			JsonElement errorElement = response.get("error");
			if (errorElement != null && errorElement.isJsonObject()) {
				JsonObject error = errorElement.getAsJsonObject();
				String code = getString(error, "code", "bridge_error");
				String message = getString(error, "message", "Fission bridge reported an error");
				throw new BridgeException(code, message);
			}
			throw new BridgeException("bridge_error",
				"Fission bridge returned a malformed response: " + response);
		}
		JsonElement result = response.get("result");
		if (result == null || result.isJsonNull()) {
			return new JsonObject();
		}
		if (!result.isJsonObject()) {
			throw new BridgeException("bridge_error",
				"Fission bridge returned a non-object result");
		}
		return result.getAsJsonObject();
	}

	private void readResponses(Process source) {
		try (BufferedReader reader = new BufferedReader(
			new InputStreamReader(source.getInputStream(), StandardCharsets.UTF_8))) {
			String line;
			while ((line = reader.readLine()) != null) {
				if (line.isBlank()) {
					continue;
				}
				handleResponseLine(line);
			}
		}
		catch (IOException e) {
			LOG.log(Level.FINE, "Fission bridge stdout closed: " + e.getMessage());
		}
		finally {
			failPendingIfCurrent(source,
				"Fission bridge process exited unexpectedly" + stderrHint());
		}
	}

	private void handleResponseLine(String line) {
		JsonObject response;
		try {
			JsonElement element = JsonParser.parseString(line);
			if (!element.isJsonObject()) {
				LOG.warning("Ignoring non-object line from Fission bridge: " + line);
				return;
			}
			response = element.getAsJsonObject();
		}
		catch (RuntimeException e) {
			LOG.warning("Ignoring malformed line from Fission bridge: " + e.getMessage());
			return;
		}
		JsonElement idElement = response.get("id");
		if (idElement == null || !idElement.isJsonPrimitive()) {
			LOG.warning("Ignoring response without id from Fission bridge");
			return;
		}
		long id;
		try {
			id = idElement.getAsLong();
		}
		catch (NumberFormatException e) {
			LOG.warning("Ignoring response with non-numeric id from Fission bridge");
			return;
		}
		CompletableFuture<JsonObject> future = pending.remove(id);
		if (future != null) {
			future.complete(response);
		}
	}

	private void drainStderr(Process source) {
		try (BufferedReader reader = new BufferedReader(
			new InputStreamReader(source.getErrorStream(), StandardCharsets.UTF_8))) {
			String line;
			while ((line = reader.readLine()) != null) {
				synchronized (stderrLock) {
					stderrTail.addLast(line);
					while (stderrTail.size() > STDERR_TAIL_LIMIT) {
						stderrTail.removeFirst();
					}
				}
				LOG.fine("Fission bridge stderr: " + line);
			}
		}
		catch (IOException e) {
			LOG.log(Level.FINE, "Fission bridge stderr closed: " + e.getMessage());
		}
	}

	private void failPendingIfCurrent(Process source, String message) {
		if (process != source) {
			return;
		}
		BridgeException error = new BridgeException("bridge_closed", message);
		for (Long id : pending.keySet()) {
			CompletableFuture<JsonObject> future = pending.remove(id);
			if (future != null) {
				future.completeExceptionally(error);
			}
		}
	}

	private void closeProcess(String reason) {
		Process current;
		BufferedWriter currentWriter;
		synchronized (lifecycleLock) {
			current = process;
			process = null;
			currentWriter = writer;
			writer = null;
		}
		if (currentWriter != null) {
			try {
				currentWriter.close();
			}
			catch (IOException ignored) {
				// Process is being torn down.
			}
		}
		if (current != null) {
			current.destroy();
			try {
				if (!current.waitFor(PROCESS_STOP_WAIT_MS, TimeUnit.MILLISECONDS)) {
					current.destroyForcibly();
				}
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				current.destroyForcibly();
			}
		}
		BridgeException error = new BridgeException("bridge_closed", reason);
		for (Long id : pending.keySet()) {
			CompletableFuture<JsonObject> future = pending.remove(id);
			if (future != null) {
				future.completeExceptionally(error);
			}
		}
	}

	private String stderrHint() {
		synchronized (stderrLock) {
			if (stderrTail.isEmpty()) {
				return "";
			}
			return ": " + String.join(" | ", stderrTail);
		}
	}

	static String getString(JsonObject object, String key, String defaultValue) {
		JsonElement value = object.get(key);
		if (value == null || value.isJsonNull() || !value.isJsonPrimitive()) {
			return defaultValue;
		}
		return value.getAsString();
	}

	static long getLong(JsonObject object, String key, long defaultValue) {
		JsonElement value = object.get(key);
		if (value == null || value.isJsonNull() || !value.isJsonPrimitive()) {
			return defaultValue;
		}
		return value.getAsLong();
	}

	static boolean getBoolean(JsonObject object, String key, boolean defaultValue) {
		JsonElement value = object.get(key);
		if (value == null || value.isJsonNull() || !value.isJsonPrimitive()) {
			return defaultValue;
		}
		return value.getAsBoolean();
	}

	@Override
	public void close() {
		closeProcess("Fission bridge closed");
		synchronized (lifecycleLock) {
			Thread out = stdoutThread;
			Thread err = stderrThread;
			stdoutThread = null;
			stderrThread = null;
			if (out != null) {
				out.interrupt();
			}
			if (err != null) {
				err.interrupt();
			}
		}
	}
}
