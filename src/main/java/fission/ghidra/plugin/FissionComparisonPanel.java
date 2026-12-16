package fission.ghidra.plugin;

import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Color;
import java.awt.Font;
import java.awt.Insets;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.ScrollPaneConstants;

import fission.ghidra.client.AddressMapper;
import fission.ghidra.client.SessionInfo;
import fission.ghidra.compare.AlignedRow;
import fission.ghidra.compare.ComparisonExporter;
import fission.ghidra.compare.ComparisonResult;

/** Side-by-side Ghidra/Fission comparison view with aligned diff and address navigation. */
public final class FissionComparisonPanel extends JPanel {
	private static final long serialVersionUID = 1L;

	@FunctionalInterface
	public interface RowSelectionListener {
		void rowSelected(int rowIndex, boolean fromLeft);
	}

	private final CardLayout cardLayout = new CardLayout();
	private final JPanel cards = new JPanel(cardLayout);
	private final JTextArea messageArea = new JTextArea();
	private final JLabel titleLabel = new JLabel("Fission");
	private final JLabel statsLabel = new JLabel(" ");
	private final JLabel warningLabel = new JLabel(" ");
	private final JLabel statusLabel = new JLabel(" ");
	private final JLabel ghidraHeaderLabel = new JLabel("Ghidra Decompiler");
	private final JLabel fissionHeaderLabel = new JLabel("Fission Decompiler");
	private final DiffCodeView ghidraView = new DiffCodeView(true);
	private final DiffCodeView fissionView = new DiffCodeView(false);
	private final LineNumberGutter ghidraGutter = new LineNumberGutter(true);
	private final LineNumberGutter fissionGutter = new LineNumberGutter(false);
	private final JScrollPane ghidraScroll;
	private final JScrollPane fissionScroll;
	private final JSplitPane splitPane;

	private ComparisonResult currentResult;
	private RowSelectionListener rowSelectionListener;
	private boolean syncingScroll;

	public FissionComparisonPanel() {
		super(new BorderLayout());

		messageArea.setEditable(false);
		messageArea.setLineWrap(true);
		messageArea.setWrapStyleWord(true);
		messageArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
		messageArea.setMargin(new Insets(8, 8, 8, 8));
		JScrollPane messageScroll = new JScrollPane(messageArea,
			ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED,
			ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
		messageScroll.setBorder(BorderFactory.createEmptyBorder());

		ghidraScroll = createScroll(ghidraView, ghidraGutter);
		fissionScroll = createScroll(fissionView, fissionGutter);
		syncVerticalScroll(ghidraScroll, fissionScroll);
		syncVerticalScroll(fissionScroll, ghidraScroll);

		splitPane = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
			createSide(ghidraHeaderLabel, ghidraScroll),
			createSide(fissionHeaderLabel, fissionScroll));
		splitPane.setResizeWeight(0.5);
		splitPane.setContinuousLayout(true);
		splitPane.setDividerSize(3);
		splitPane.setBorder(null);

		cards.add(messageScroll, "message");
		cards.add(splitPane, "comparison");

		JPanel headerPanel = new JPanel();
		headerPanel.setLayout(new BoxLayout(headerPanel, BoxLayout.Y_AXIS));
		titleLabel.setBorder(BorderFactory.createEmptyBorder(6, 8, 2, 8));
		statsLabel.setBorder(BorderFactory.createEmptyBorder(0, 8, 4, 8));
		statsLabel.setFont(statsLabel.getFont().deriveFont(Font.PLAIN, 11f));
		warningLabel.setBorder(BorderFactory.createEmptyBorder(0, 8, 4, 8));
		warningLabel.setFont(warningLabel.getFont().deriveFont(Font.BOLD, 11f));
		warningLabel.setForeground(new Color(170, 80, 0));
		warningLabel.setVisible(false);
		statusLabel.setBorder(BorderFactory.createEmptyBorder(4, 8, 6, 8));
		statusLabel.setFont(statusLabel.getFont().deriveFont(Font.PLAIN, 11f));
		headerPanel.add(titleLabel);
		headerPanel.add(statsLabel);
		headerPanel.add(warningLabel);

		add(headerPanel, BorderLayout.NORTH);
		add(cards, BorderLayout.CENTER);
		add(statusLabel, BorderLayout.SOUTH);

		ghidraView.setRowClickListener((row, left) -> handleRowClicked(row, left));
		fissionView.setRowClickListener((row, left) -> handleRowClicked(row, left));
		showMessage("Fission", "Open a program to start a Fission analysis session.");
	}

	private static JScrollPane createScroll(DiffCodeView view, LineNumberGutter gutter) {
		JScrollPane scroll = new JScrollPane(view,
			ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED,
			ScrollPaneConstants.HORIZONTAL_SCROLLBAR_AS_NEEDED);
		scroll.setRowHeaderView(gutter);
		scroll.setBorder(BorderFactory.createMatteBorder(0, 0, 0, 1, new Color(200, 200, 200)));
		return scroll;
	}

	private static JPanel createSide(JLabel headerLabel, JScrollPane scroll) {
		JPanel panel = new JPanel(new BorderLayout());
		headerLabel.setBorder(BorderFactory.createEmptyBorder(5, 8, 5, 8));
		headerLabel.setFont(headerLabel.getFont().deriveFont(Font.BOLD));
		panel.add(headerLabel, BorderLayout.NORTH);
		panel.add(scroll, BorderLayout.CENTER);
		return panel;
	}

	private void syncVerticalScroll(JScrollPane source, JScrollPane target) {
		source.getVerticalScrollBar().addAdjustmentListener(event -> {
			if (syncingScroll) {
				return;
			}
			syncingScroll = true;
			try {
				target.getVerticalScrollBar().setValue(source.getVerticalScrollBar().getValue());
			}
			finally {
				syncingScroll = false;
			}
		});
	}

	public void setRowSelectionListener(RowSelectionListener listener) {
		this.rowSelectionListener = listener;
	}

	public ComparisonResult currentResult() {
		return currentResult;
	}

	public String suggestedExportFileName() {
		return currentResult == null ? "fission-comparison.json"
			: ComparisonExporter.suggestedFileName(currentResult);
	}

	public void showMessage(String title, String message) {
		currentResult = null;
		titleLabel.setText(title == null ? " " : title);
		statsLabel.setText(" ");
		warningLabel.setVisible(false);
		statusLabel.setText(" ");
		messageArea.setText(message == null ? "" : message);
		messageArea.setCaretPosition(0);
		cardLayout.show(cards, "message");
	}

	public void showLoading(String title, String message) {
		currentResult = null;
		titleLabel.setText(title == null ? " " : title);
		statsLabel.setText(" ");
		warningLabel.setVisible(false);
		statusLabel.setText("Working...");
		messageArea.setText(message == null ? "" : message);
		messageArea.setCaretPosition(0);
		cardLayout.show(cards, "message");
	}

	public void showError(String title, String message) {
		currentResult = null;
		titleLabel.setText(title == null ? "Fission error" : title);
		statsLabel.setText(" ");
		warningLabel.setVisible(false);
		statusLabel.setText("Fission error");
		messageArea.setText(message == null ? "" : message);
		messageArea.setCaretPosition(0);
		cardLayout.show(cards, "message");
	}

	public void showReady(SessionInfo info, String programName) {
		titleLabel.setText("Fission session ready: " + programName);
		statsLabel.setText(info.format() + " | " + info.arch() + " " + info.bits() + "-bit | "
			+ "image base " + AddressMapper.toHex(info.imageBase()) + " | "
			+ info.functionCount() + " functions | engine " + info.engineVersion()
			+ " (" + FissionPluginPackage.formatCommit(info.engineCommit()) + ") | SDK "
			+ info.sdkVersion());
		warningLabel.setVisible(false);
		statusLabel.setText("Select a function to compare Ghidra and Fission decompilation.");
		messageArea.setText("Select a function in the listing to compare Ghidra and Fission.\n"
			+ "Use the Fission toolbar action (F8) to refresh the current function.");
		messageArea.setCaretPosition(0);
		currentResult = null;
		cardLayout.show(cards, "message");
	}

	public void showComparison(ComparisonResult result) {
		this.currentResult = result;
		titleLabel.setText("Fission Comparison: " + result.functionName()
			+ " @ " + AddressMapper.toHex(result.hostEntry()));
		statsLabel.setText(result.stats().summary(result.similarityAvailable()));
		ghidraHeaderLabel.setText("Ghidra Decompiler (" + result.ghidraLines().size()
			+ (result.ghidraError() != null ? " lines, failed)" : " lines)"));
		fissionHeaderLabel.setText("Fission " + safe(result.engineVersion())
			+ " (" + result.fissionLines().size()
			+ (result.fissionError() != null ? " lines, failed)" : " lines)"));
		java.util.List<String> warnings = new java.util.ArrayList<>();
		if (result.identity() != null && !result.identity().consistent()) {
			warnings.addAll(result.identity().warnings());
		}
		if (result.fissionFellBack()) {
			String reason = result.fissionFallbackReason();
			warnings.add("Fission fell back" + (reason == null || reason.isBlank()
				? ""
				: ": " + reason));
		}
		if (!warnings.isEmpty()) {
			warningLabel.setText("Warning: " + String.join("; ", warnings));
			warningLabel.setVisible(true);
		}
		else {
			warningLabel.setVisible(false);
		}
		ghidraView.setRows(result.rows());
		fissionView.setRows(result.rows());
		int columns = Math.max(ghidraView.getColumns(), fissionView.getColumns());
		ghidraView.setColumnsWidth(columns);
		fissionView.setColumnsWidth(columns);
		updateGutters(result.rows());
		java.util.List<String> errors = new java.util.ArrayList<>();
		if (result.ghidraError() != null) {
			errors.add("Ghidra failed: " + result.ghidraError());
		}
		if (result.fissionError() != null) {
			errors.add("Fission failed: " + result.fissionError());
		}
		if (!errors.isEmpty()) {
			statusLabel.setText(String.join(" | ", errors));
		}
		else {
			statusLabel.setText(
				"Click a line to jump between Ghidra and Fission addresses. "
					+ "Yellow = changed, red = Ghidra-only, green = Fission-only.");
		}
		ghidraScroll.getVerticalScrollBar().setValue(0);
		fissionScroll.getVerticalScrollBar().setValue(0);
		ghidraScroll.getHorizontalScrollBar().setValue(0);
		fissionScroll.getHorizontalScrollBar().setValue(0);
		cardLayout.show(cards, "comparison");
		revalidate();
		repaint();
		javax.swing.SwingUtilities.invokeLater(() -> splitPane.setDividerLocation(0.5));
	}

	private void updateGutters(java.util.List<AlignedRow> rows) {
		int rowHeight = ghidraView.rowHeight();
		ghidraGutter.setRows(rows, ghidraView.getFont(), rowHeight, ghidraView.getInsets().top);
		fissionGutter.setRows(rows, fissionView.getFont(), rowHeight, fissionView.getInsets().top);
	}

	public void selectRow(int row) {
		ghidraView.setSelectedRow(row);
		fissionView.setSelectedRow(row);
		ghidraGutter.setSelectedRow(row);
		fissionGutter.setSelectedRow(row);
		ghidraGutter.repaint();
		fissionGutter.repaint();
	}

	public void setStatusText(String text) {
		statusLabel.setText(text == null || text.isBlank() ? " " : text);
	}

	public void highlightHostAddress(long hostAddress, AddressMapper mapper) {
		if (currentResult == null || mapper == null) {
			return;
		}
		int row = currentResult.rowForHostAddress(hostAddress, mapper);
		if (row >= 0) {
			selectRow(row);
			ghidraView.scrollToRow(row);
			setStatusText(currentResult.addressSummary(row, mapper));
		}
	}

	private void handleRowClicked(int row, boolean fromLeft) {
		if (currentResult == null) {
			return;
		}
		selectRow(row);
		if (rowSelectionListener != null) {
			rowSelectionListener.rowSelected(row, fromLeft);
		}
	}

	private static String safe(String value) {
		return value == null || value.isBlank() ? "unknown" : value;
	}
}
