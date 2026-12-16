package fission.ghidra.plugin;

import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.util.List;

import javax.swing.JComponent;

import fission.ghidra.compare.AlignedRow;
import fission.ghidra.compare.SourceLine;

/** Row-number gutter for one side of the comparison view. */
final class LineNumberGutter extends JComponent {
	private static final long serialVersionUID = 1L;

	private List<AlignedRow> rows = List.of();
	private final boolean leftSide;
	private int selectedRow = -1;
	private int rowHeight = 16;
	private int topInset = 8;
	private String widest = "999";

	LineNumberGutter(boolean leftSide) {
		this.leftSide = leftSide;
		setOpaque(false);
	}

	void setRows(List<AlignedRow> rows, Font font, int rowHeight, int topInset) {
		this.rows = rows == null ? List.of() : rows;
		this.selectedRow = -1;
		this.rowHeight = Math.max(1, rowHeight);
		this.topInset = topInset;
		setFont(font);
		int maxNumber = 0;
		for (AlignedRow row : this.rows) {
			SourceLine line = leftSide ? row.left() : row.right();
			if (line != null) {
				maxNumber = Math.max(maxNumber, line.lineNumber());
			}
		}
		this.widest = Integer.toString(Math.max(9, maxNumber));
		revalidate();
		repaint();
	}

	void setSelectedRow(int row) {
		if (row != selectedRow) {
			selectedRow = row;
			repaint();
		}
	}

	@Override
	public Dimension getPreferredSize() {
		FontMetrics metrics = getFontMetrics(getFont());
		int width = metrics.stringWidth(widest) + 16;
		int height = topInset + rows.size() * rowHeight + topInset;
		return new Dimension(width, height);
	}

	@Override
	protected void paintComponent(Graphics graphics) {
		if (rows.isEmpty()) {
			return;
		}
		FontMetrics metrics = getFontMetrics(getFont());
		int baselineOffset = metrics.getAscent() + Math.max(0, (rowHeight - metrics.getHeight()) / 2);
		Color base = getForeground();
		Color dim = new Color(base.getRed(), base.getGreen(), base.getBlue(), 150);
		if (base.getAlpha() == 0) {
			dim = new Color(120, 120, 120);
		}
		for (int i = 0; i < rows.size(); i++) {
			AlignedRow row = rows.get(i);
			SourceLine line = leftSide ? row.left() : row.right();
			if (line == null) {
				continue;
			}
			String number = Integer.toString(line.lineNumber());
			int y = topInset + i * rowHeight;
			graphics.setFont(getFont());
			graphics.setColor(i == selectedRow ? Color.DARK_GRAY : dim);
			int x = getWidth() - 8 - metrics.stringWidth(number);
			graphics.drawString(number, x, y + baselineOffset);
		}
	}
}
