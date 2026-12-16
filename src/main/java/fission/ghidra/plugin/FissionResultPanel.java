package fission.ghidra.plugin;

import java.awt.BorderLayout;
import java.awt.Font;
import java.awt.Insets;

import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.ScrollPaneConstants;

import fission.ghidra.client.AddressMapper;
import fission.ghidra.client.DecompilationResult;
import fission.ghidra.client.SessionInfo;

/** Swing view for Fission status and decompiled output. */
public final class FissionResultPanel extends JPanel {
	private static final long serialVersionUID = 1L;

	private final JLabel titleLabel = new JLabel(" ");
	private final JLabel statusLabel = new JLabel(" ");
	private final JTextArea codeArea = new JTextArea();

	public FissionResultPanel() {
		super(new BorderLayout());
		setBorder(BorderFactory.createEmptyBorder());

		titleLabel.setBorder(BorderFactory.createEmptyBorder(6, 8, 4, 8));
		statusLabel.setBorder(BorderFactory.createEmptyBorder(4, 8, 6, 8));

		codeArea.setEditable(false);
		codeArea.setLineWrap(false);
		codeArea.setWrapStyleWord(false);
		codeArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
		codeArea.setMargin(new Insets(8, 8, 8, 8));
		codeArea.setCaretPosition(0);

		JScrollPane scrollPane = new JScrollPane(codeArea,
			ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED,
			ScrollPaneConstants.HORIZONTAL_SCROLLBAR_AS_NEEDED);

		add(titleLabel, BorderLayout.NORTH);
		add(scrollPane, BorderLayout.CENTER);
		add(statusLabel, BorderLayout.SOUTH);

		showMessage("Fission", "Open a program to start a Fission analysis session.");
	}

	public void showMessage(String title, String message) {
		titleLabel.setText(title == null ? " " : title);
		statusLabel.setText(" ");
		setCode(message, true);
	}

	public void showLoading(String title, String message) {
		titleLabel.setText(title == null ? " " : title);
		statusLabel.setText("Working...");
		setCode(message, true);
	}

	public void showReady(SessionInfo info, String programName) {
		titleLabel.setText("Fission session ready: " + programName);
		statusLabel.setText(info.format() + " | " + info.arch() + " " + info.bits() + "-bit | "
			+ "image base " + AddressMapper.toHex(info.imageBase()) + " | "
			+ info.functionCount() + " functions | engine " + info.engineVersion()
			+ " (" + FissionPluginPackage.formatCommit(info.engineCommit()) + ") | SDK "
			+ info.sdkVersion());
		setCode("Select a function in the listing to decompile it with Fission.\n"
			+ "Use the Fission toolbar action (F8) to refresh the current function.", true);
	}

	public void showDecompilation(String functionName, long hostEntry,
			DecompilationResult result, SessionInfo info) {
		String title = functionName + " @ " + AddressMapper.toHex(hostEntry);
		if (result.address() != hostEntry) {
			title += "  ->  Fission " + AddressMapper.toHex(result.address());
		}
		titleLabel.setText(title);

		StringBuilder status = new StringBuilder();
		status.append(result.codeLanguage()).append(" | engine ")
			.append(info.engineVersion()).append(" (")
			.append(FissionPluginPackage.formatCommit(info.engineCommit())).append(") | SDK ")
			.append(info.sdkVersion());
		if (result.engineUsed() != null && !result.engineUsed().isBlank()) {
			status.append(" | ").append(result.engineUsed());
		}
		if (result.fellBack()) {
			status.append(" | fallback");
			if (result.fallbackReason() != null && !result.fallbackReason().isBlank()) {
				status.append(": ").append(result.fallbackReason());
			}
		}
		statusLabel.setText(status.toString());
		setCode(result.code(), false);
	}

	public void showError(String title, String message) {
		titleLabel.setText(title == null ? "Fission error" : title);
		statusLabel.setText("Fission error");
		setCode(message, true);
	}

	private void setCode(String text, boolean atTop) {
		codeArea.setText(text == null ? "" : text);
		if (atTop) {
			codeArea.setCaretPosition(0);
		}
	}
}
