package fission.ghidra.plugin;

import java.awt.Color;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Insets;
import java.awt.Rectangle;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.List;

import javax.swing.JTextArea;
import javax.swing.SwingUtilities;

import fission.ghidra.compare.AlignedRow;
import fission.ghidra.compare.RowKind;

/**
 * Read-only code view that paints aligned diff row backgrounds and paired
 * inline change ranges for one side of the comparison.
 */
public final class DiffCodeView extends JTextArea {
	private static final long serialVersionUID = 1L;

	@FunctionalInterface
	public interface RowClickListener {
		void rowClicked(int rowIndex, boolean leftSide);
	}

	private List<AlignedRow> rows = List.of();
	private final boolean leftSide;
	private int selectedRow = -1;
	private RowClickListener clickListener;

	public DiffCodeView(boolean leftSide) {
		super();
		this.leftSide = leftSide;
		setEditable(false);
		setLineWrap(false);
		setWrapStyleWord(false);
		setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
		setMargin(new Insets(8, 8, 8, 8));
		setBorder(null);
		addMouseListener(new MouseAdapter() {
			@Override
			public void mouseClicked(MouseEvent event) {
				if (!SwingUtilities.isLeftMouseButton(event) || event.getClickCount() != 1) {
					return;
				}
				int row = rowAtPoint(event.getY());
				if (row >= 0 && row < rows.size()) {
					selectedRow = row;
					repaint();
					if (clickListener != null) {
						clickListener.rowClicked(row, DiffCodeView.this.leftSide);
					}
				}
			}
		});
	}

	public void setRows(List<AlignedRow> rows) {
		this.rows = rows == null ? List.of() : rows;
		this.selectedRow = -1;
		StringBuilder text = new StringBuilder();
		int maxColumns = 40;
		for (int i = 0; i < this.rows.size(); i++) {
			AlignedRow row = this.rows.get(i);
			String line = leftSide ? row.leftText() : row.rightText();
			if (i > 0) {
				text.append('\n');
			}
			text.append(line);
			if (line.length() > maxColumns) {
				maxColumns = line.length();
			}
		}
		setText(text.toString());
		setCaretPosition(0);
		setColumns(Math.min(maxColumns + 2, 200));
		revalidate();
		repaint();
	}

	public void setColumnsWidth(int columns) {
		setColumns(Math.min(Math.max(columns, 20), 200));
		revalidate();
	}

	public void setRowClickListener(RowClickListener listener) {
		this.clickListener = listener;
	}

	public void setSelectedRow(int row) {
		int next = row >= 0 && row < rows.size() ? row : -1;
		if (next != selectedRow) {
			selectedRow = next;
			repaint();
		}
	}

	public int getSelectedRow() {
		return selectedRow;
	}

	public int alignedRowCount() {
		return rows.size();
	}

	public List<AlignedRow> alignedRows() {
		return rows;
	}

	public boolean isLeftSide() {
		return leftSide;
	}

	public int rowHeight() {
		int height = getRowHeight();
		return height > 0 ? height : getFontMetrics(getFont()).getHeight();
	}

	public int rowAtPoint(int y) {
		int height = rowHeight();
		if (height <= 0) {
			return -1;
		}
		return (y - getInsets().top) / height;
	}

	public void scrollToRow(int row) {
		if (row < 0 || row >= rows.size()) {
			return;
		}
		int height = rowHeight();
		int y = getInsets().top + row * height;
		scrollRectToVisible(new Rectangle(0, y, 1, Math.max(1, height)));
	}

	@Override
	public boolean getScrollableTracksViewportWidth() {
		return getParent() != null
			&& getParent().getWidth() >= getPreferredSize().width;
	}

	@Override
	protected void paintComponent(Graphics graphics) {
		super.paintComponent(graphics);
		if (rows.isEmpty()) {
			return;
		}
		Graphics2D g = (Graphics2D) graphics.create();
		int rowHeight = rowHeight();
		int top = getInsets().top;
		int left = getInsets().left;
		FontMetrics metrics = getFontMetrics(getFont());
		int width = getWidth();

		for (int i = 0; i < rows.size(); i++) {
			int y = top + i * rowHeight;
			if (y > getHeight() || y + rowHeight <= 0) {
				continue;
			}
			AlignedRow row = rows.get(i);
			Color background = rowColor(row.kind());
			if (background != null) {
				g.setColor(background);
				g.fillRect(0, y, width, rowHeight);
			}
			if (row.kind() == RowKind.CHANGED) {
				int start = leftSide ? row.leftChangeStart() : row.rightChangeStart();
				int end = leftSide ? row.leftChangeEnd() : row.rightChangeEnd();
				String line = leftSide ? row.leftText() : row.rightText();
				if (start >= 0 && end > start && end <= line.length()) {
					int x1 = left + metrics.charsWidth(line.toCharArray(), 0, start);
					int x2 = left + metrics.charsWidth(line.toCharArray(), 0, end);
					g.setColor(new Color(255, 145, 0, 120));
					g.fillRect(x1, y, Math.max(1, x2 - x1), rowHeight);
				}
			}
			if (i == selectedRow) {
				g.setColor(new Color(70, 130, 230, 70));
				g.fillRect(0, y, width, rowHeight);
				g.setColor(new Color(50, 110, 210));
				g.drawRect(0, y, Math.max(1, width - 1), Math.max(1, rowHeight - 1));
			}
		}
		g.dispose();
	}

	private static Color rowColor(RowKind kind) {
		return switch (kind) {
			case EQUAL -> null;
			case CHANGED -> new Color(255, 220, 90, 85);
			case LEFT_ONLY -> new Color(255, 90, 90, 75);
			case RIGHT_ONLY -> new Color(80, 200, 120, 75);
		};
	}
}
