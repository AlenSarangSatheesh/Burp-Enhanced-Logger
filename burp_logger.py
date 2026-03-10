# -*- coding: utf-8 -*-
# Burp Suite Request/Response Logger Extension - Proxy Style
# Save this file as burp_logger_proxy_style.py

from burp import IBurpExtender, IHttpListener, ITab
# --- Imports ---
from javax.swing import (JPanel, JButton, JTable, JScrollPane, JSplitPane, 
                         JTextArea, JTextPane, JOptionPane, JTextField, JLabel, Box, 
                         BoxLayout, BorderFactory, SwingUtilities, ListSelectionModel, 
                         RowFilter, JDialog, JCheckBox, JTabbedPane,
                         JComponent, KeyStroke, AbstractAction, JComboBox, DefaultComboBoxModel,
                         SpinnerNumberModel, JSpinner, SwingConstants, JPopupMenu, JMenuItem,
                         JFileChooser)
from javax.swing.text import StyleConstants, SimpleAttributeSet, StyleContext, DefaultHighlighter
from javax.swing.table import AbstractTableModel, TableRowSorter
from javax.swing.event import ListSelectionListener
from java.awt import (BorderLayout, Font, GridBagLayout, GridBagConstraints, 
                      Insets, FlowLayout, Dimension, GridLayout, Color)
from java.awt.event import MouseAdapter, ActionListener, KeyEvent
from java.awt.datatransfer import StringSelection
from java.awt import Toolkit
from java.io import File, BufferedWriter, FileWriter
from java.util import ArrayList
from java.net import URL
from java.lang import String, Integer
import datetime
import re
import json
import base64
import math
import hashlib

# --- Configuration Storage ---
class FilterConfig:
    def __init__(self):
        # PROXY BEHAVIOR: Default to False (Show everything).
        self.in_scope_only = False 
        
        # Status Code Defaults
        self.show_2xx = True
        self.show_3xx = True
        self.show_4xx = True
        self.show_5xx = True
        
        # MIME Defaults
        self.mime_html = True
        self.mime_script = True
        self.mime_xml = True
        self.mime_json = True
        self.mime_css = True
        self.mime_image = False
        self.mime_other = True
        
        # Search / Extensions
        self.hide_extensions = "jpg,jpeg,png,gif,ico,svg,woff,woff2,mp4"
        self.search_term = ""
        self.use_regex = False
        self.case_sensitive = False
        
        # Advanced Filtering
        self.param_filter = ""
        self.header_filter = ""
        self.body_search = ""
        self.negative_filter = ""
        
        self.saved_filters = {}
        self.active_filter_name = None

# --- JTextPane with toggleable word wrap ---
class WrapTextPane(JTextPane):
    def __init__(self):
        JTextPane.__init__(self)
        self._line_wrap = False
    
    def isLineWrap(self):
        return self._line_wrap
    
    def setLineWrap(self, wrap):
        self._line_wrap = wrap
        # Update parent JScrollPane horizontal scrollbar policy
        parent = self.getParent()
        if parent is not None:
            scroll = parent.getParent()
            if scroll is not None and isinstance(scroll, JScrollPane):
                from javax.swing import ScrollPaneConstants
                if wrap:
                    scroll.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER)
                else:
                    scroll.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_AS_NEEDED)
        self.revalidate()
        self.repaint()
    
    def getWrapWidth(self):
        """Return the max characters per line based on viewport width."""
        parent = self.getParent()
        if parent is not None and parent.getWidth() > 0:
            fm = self.getFontMetrics(self.getFont())
            char_w = fm.charWidth('M')
            if char_w > 0:
                return max(40, parent.getWidth() // char_w - 1)
        return 120

# --- Main Extender ---
class BurpExtender(IBurpExtender, IHttpListener, ITab):
    
    DEFAULT_EXPORT_DIR = r"C:\Users\pc\Desktop\Kali Folder"
    MAX_LOG_ENTRIES = 5000  # PREVENT CRASH: Limit memory usage

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        self.log_entries = []
        self.total_requests = 0  # FIX: Track absolute ID correctly
        self.filter_config = FilterConfig()
        self.export_dir = self.DEFAULT_EXPORT_DIR
        
        # Load saved export directory if available
        saved_path = callbacks.loadExtensionSetting("export_dir")
        if saved_path:
            self.export_dir = saved_path

        self.export_count = 0
        
        callbacks.setExtensionName("Request/Response Logger Enhanced")
        
        # Pre-build cached text styles (created once, reused on every click)
        self._style_request_line = SimpleAttributeSet()
        StyleConstants.setForeground(self._style_request_line, Color(120, 220, 120))
        StyleConstants.setBold(self._style_request_line, True)

        self._style_header_name = SimpleAttributeSet()
        StyleConstants.setForeground(self._style_header_name, Color(255, 179, 71))
        StyleConstants.setBold(self._style_header_name, True)

        self._style_header_value = SimpleAttributeSet()
        StyleConstants.setForeground(self._style_header_value, Color(130, 210, 255))

        self._style_body = SimpleAttributeSet()
        StyleConstants.setForeground(self._style_body, Color(210, 210, 210))

        # Body-specific styles
        self._style_json_key = SimpleAttributeSet()
        StyleConstants.setForeground(self._style_json_key, Color(255, 179, 71))  # orange
        StyleConstants.setBold(self._style_json_key, True)

        self._style_json_string = SimpleAttributeSet()
        StyleConstants.setForeground(self._style_json_string, Color(130, 210, 255))  # cyan

        self._style_json_number = SimpleAttributeSet()
        StyleConstants.setForeground(self._style_json_number, Color(200, 150, 255))  # purple

        self._style_json_bool = SimpleAttributeSet()
        StyleConstants.setForeground(self._style_json_bool, Color(255, 120, 120))  # red-ish
        StyleConstants.setBold(self._style_json_bool, True)

        self._style_json_punct = SimpleAttributeSet()
        StyleConstants.setForeground(self._style_json_punct, Color(150, 150, 150))  # dim

        self._style_param_name = SimpleAttributeSet()
        StyleConstants.setForeground(self._style_param_name, Color(255, 179, 71))  # orange
        StyleConstants.setBold(self._style_param_name, True)

        self._style_param_value = SimpleAttributeSet()
        StyleConstants.setForeground(self._style_param_value, Color(130, 210, 255))  # cyan

        self._style_xml_tag = SimpleAttributeSet()
        StyleConstants.setForeground(self._style_xml_tag, Color(120, 220, 120))  # green

        self._style_xml_content = SimpleAttributeSet()
        StyleConstants.setForeground(self._style_xml_content, Color(210, 210, 210))  # white
        
        self.create_ui()
        callbacks.registerHttpListener(self)
        callbacks.addSuiteTab(self)
        
        self._initialize_export_count()
        
        print("[+] Enhanced Logger ready. (Proxy Mode: Captures all, optional Scope filter)")
    
    def create_ui(self):
        # Root container: a JTabbedPane holding Logger + Sessions
        self.tabs = JTabbedPane()
        self.logger_panel = self.create_main_log_panel()
        self.tabs.addTab("Logger", self.logger_panel)

        # Build the Sessions tab
        self.session_entries = []          # list of SessionEvent objects
        self.session_hosts = {}            # host -> {cookie_name -> [values]}
        self.session_token_names = set()   # track known token/cookie names
        self.sessions_panel = self.create_sessions_panel()
        self.tabs.addTab("Sessions", self.sessions_panel)

        self.main_panel = self.tabs
    
    def create_main_log_panel(self):
        panel = JPanel(BorderLayout())
        
        # --- Toolbar ---
        toolbar = JPanel()
        toolbar.setLayout(BoxLayout(toolbar, BoxLayout.X_AXIS))
        toolbar.setBorder(BorderFactory.createEmptyBorder(5, 5, 5, 5))
        
        clear_btn = JButton("Clear All", actionPerformed=self.clear_logs)
        dedupe_btn = JButton("Remove Duplicates", actionPerformed=self.remove_duplicates)
        delete_btn = JButton("Delete", actionPerformed=self.delete_selected)
        
        self.filter_btn = JButton("Filter", actionPerformed=self.open_filter_dialog)
        
        # Stats Labels
        self.stats_lbl = JLabel(" [Export Size: 0 B]")
        self.stats_lbl.setBorder(BorderFactory.createEmptyBorder(0, 10, 0, 10))
        
        self.filter_status_lbl = JLabel(" (Showing All)")
        
        export_btn = JButton("Export", actionPerformed=self.export_selected)
        export_all_btn = JButton("Export All", actionPerformed=self.export_all)
        
        toolbar.add(clear_btn)
        toolbar.add(Box.createHorizontalStrut(5))
        toolbar.add(dedupe_btn)
        toolbar.add(Box.createHorizontalStrut(5))
        toolbar.add(delete_btn)
        toolbar.add(Box.createHorizontalStrut(15))
        
        toolbar.add(self.filter_btn)
        toolbar.add(self.filter_status_lbl)
        toolbar.add(self.stats_lbl) 
        toolbar.add(Box.createHorizontalGlue()) 
        
        self.wrap_checkbox = JCheckBox("Line Wrap", False, actionPerformed=self.toggle_word_wrap)
        toolbar.add(self.wrap_checkbox)
        toolbar.add(Box.createHorizontalStrut(10))
        
        toolbar.add(export_btn)
        toolbar.add(Box.createHorizontalStrut(5))
        toolbar.add(export_all_btn)
        toolbar.add(Box.createHorizontalStrut(10))
        
        settings_btn = JButton("Settings", actionPerformed=self.open_settings_dialog)
        toolbar.add(settings_btn)
        
        # --- Table ---
        self.table_model = LogTableModel(self.log_entries)
        self.log_table = JTable(self.table_model)
        self.sorter = TableRowSorter(self.table_model)
        self.log_table.setRowSorter(self.sorter)
        self.log_table.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION)
        self.log_table.setAutoResizeMode(JTable.AUTO_RESIZE_NEXT_COLUMN)
        
        # Column widths: keep non-URL columns tight but fully readable
        # Columns: #(0) Time(1) Host(2) Method(3) URL(4) Status(5) MIME(6) Ext(7)
        col_model = self.log_table.getColumnModel()
        col_widths = {0: 35, 1: 70, 2: 140, 3: 55, 5: 55, 6: 65, 7: 45}
        for ci, w in col_widths.items():
            col = col_model.getColumn(ci)
            col.setPreferredWidth(w)
            col.setMaxWidth(w + 20)
        # URL column (4) gets remaining space
        col_model.getColumn(4).setPreferredWidth(600)
        
        self.sorter.setRowFilter(AdvancedRowFilter(self))

        # Mouse Listener (context menu only)
        class TableMouseListener(MouseAdapter):
            def __init__(self, extender):
                self.extender = extender

            def mouseReleased(self, event):
                self.checkPopup(event)

            def mousePressed(self, event):
                self.checkPopup(event)

            def checkPopup(self, event):
                if event.isPopupTrigger():
                    row = self.extender.log_table.rowAtPoint(event.getPoint())
                    if row != -1:
                        if not self.extender.log_table.isRowSelected(row):
                            self.extender.log_table.setRowSelectionInterval(row, row)
                        self.extender.show_context_menu(event)
                        
        # Selection Listener — fires on BOTH mouse click and keyboard arrow keys
        class TableSelectionListener(ListSelectionListener):
            def __init__(self, extender):
                self.extender = extender
                
            def valueChanged(self, event):
                if not event.getValueIsAdjusting():
                    self.extender.update_stats_label()
                    row = self.extender.log_table.getSelectedRow()
                    if row != -1:
                        model_row = self.extender.log_table.convertRowIndexToModel(row)
                        self.extender.show_details(model_row)

        self.log_table.addMouseListener(TableMouseListener(self))
        self.log_table.getSelectionModel().addListSelectionListener(TableSelectionListener(self))
        
        table_scroll = JScrollPane(self.log_table)
        
        # --- Highlighter painters (shared) ---
        self._highlight_painter = DefaultHighlighter.DefaultHighlightPainter(Color(180, 180, 0))  # yellow
        self._highlight_current_painter = DefaultHighlighter.DefaultHighlightPainter(Color(255, 140, 0))  # orange
        
        # --- Request / Response Side-by-Side (Styled with Colors) ---
        self.request_area = WrapTextPane()
        self.request_area.setEditable(False)
        self.request_area.setFont(Font("Monospaced", Font.PLAIN, 12))
        self.request_area.setBackground(Color(30, 30, 30))
        request_scroll = JScrollPane(self.request_area)
        request_scroll.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 1, Color(80, 80, 80)))
        
        req_panel = JPanel(BorderLayout())
        req_header = self._create_pane_header("Request", self.request_area)
        req_panel.add(req_header, BorderLayout.NORTH)
        req_panel.add(request_scroll, BorderLayout.CENTER)
        self.request_area.addMouseListener(self._PaneMouseListener(self, self.request_area))
        
        self.response_area = WrapTextPane()
        self.response_area.setEditable(False)
        self.response_area.setFont(Font("Monospaced", Font.PLAIN, 12))
        self.response_area.setBackground(Color(30, 30, 30))
        response_scroll = JScrollPane(self.response_area)
        response_scroll.setBorder(BorderFactory.createMatteBorder(1, 1, 0, 0, Color(80, 80, 80)))
        
        res_panel = JPanel(BorderLayout())
        res_header = self._create_pane_header("Response", self.response_area)
        res_panel.add(res_header, BorderLayout.NORTH)
        res_panel.add(response_scroll, BorderLayout.CENTER)
        self.response_area.addMouseListener(self._PaneMouseListener(self, self.response_area))
        
        req_res_split_pane = JSplitPane(JSplitPane.HORIZONTAL_SPLIT, req_panel, res_panel)
        req_res_split_pane.setResizeWeight(0.5) # Balance it 50/50
        
        split_pane = JSplitPane(JSplitPane.VERTICAL_SPLIT, table_scroll, req_res_split_pane)
        split_pane.setDividerLocation(300)
        
        panel.add(toolbar, BorderLayout.NORTH)
        panel.add(split_pane, BorderLayout.CENTER)
        
        return panel

    def _create_pane_header(self, title, text_pane):
        """Build a compact header row with title + inline search for a text pane."""
        header = JPanel()
        header.setLayout(BoxLayout(header, BoxLayout.X_AXIS))
        header.setOpaque(False)
        header.setBorder(BorderFactory.createEmptyBorder(1, 2, 1, 2))
        
        lbl = JLabel(" " + title)
        lbl.setFont(Font("SansSerif", Font.BOLD, 11))
        header.add(lbl)
        header.add(Box.createHorizontalGlue())
        
        # Search components — small font, transparent
        small_font = Font("SansSerif", Font.PLAIN, 10)
        
        search_field = JTextField(10)
        search_field.setMaximumSize(Dimension(140, 20))
        search_field.setPreferredSize(Dimension(100, 20))
        search_field.setFont(small_font)
        search_field.setToolTipText("Search in " + title)
        
        case_cb = JCheckBox("Aa", False)
        case_cb.setOpaque(False)
        case_cb.setFont(small_font)
        case_cb.setToolTipText("Case sensitive")
        case_cb.setMargin(Insets(0, 0, 0, 0))
        
        match_lbl = JLabel("0")
        match_lbl.setFont(small_font)
        
        # Store search state on the text pane itself
        text_pane._search_field = search_field
        text_pane._case_cb = case_cb
        text_pane._match_lbl = match_lbl
        text_pane._search_matches = []
        text_pane._search_current = -1
        
        prev_btn = JButton(u"\u25C0")
        next_btn = JButton(u"\u25B6")
        for btn in (prev_btn, next_btn):
            btn.setMargin(Insets(0, 2, 0, 2))
            btn.setFont(small_font)
            btn.setOpaque(False)
            btn.setContentAreaFilled(False)
            btn.setBorderPainted(False)
        prev_btn.setToolTipText("Previous match")
        next_btn.setToolTipText("Next match")
        
        # Wire actions
        search_field.addActionListener(lambda e: self._pane_search(text_pane))
        prev_btn.addActionListener(lambda e: self._pane_search_prev(text_pane))
        next_btn.addActionListener(lambda e: self._pane_search_next(text_pane))
        
        header.add(search_field)
        header.add(Box.createHorizontalStrut(2))
        header.add(case_cb)
        header.add(prev_btn)
        header.add(next_btn)
        header.add(Box.createHorizontalStrut(2))
        header.add(match_lbl)
        
        return header

    def toggle_word_wrap(self, event):
        wrap_on = self.wrap_checkbox.isSelected()
        self.request_area.setLineWrap(wrap_on)
        self.response_area.setLineWrap(wrap_on)
        # Re-render currently displayed entry with new wrap setting
        if hasattr(self, '_last_displayed_row') and self._last_displayed_row >= 0:
            self.show_details(self._last_displayed_row)

    # --- Per-Pane Search (Find in Request / Response independently) ---

    def _pane_search(self, pane):
        """Find all matches in a single text pane and highlight them."""
        query = pane._search_field.getText()
        pane.getHighlighter().removeAllHighlights()
        pane._search_matches = []
        pane._search_current = -1
        
        if not query:
            pane._match_lbl.setText("0")
            return
        
        case_sensitive = pane._case_cb.isSelected()
        doc = pane.getStyledDocument()
        full_text = doc.getText(0, doc.getLength())
        
        search_text = full_text if case_sensitive else full_text.lower()
        search_query = query if case_sensitive else query.lower()
        
        start = 0
        while True:
            idx = search_text.find(search_query, start)
            if idx == -1:
                break
            end_idx = idx + len(search_query)
            pane._search_matches.append((idx, end_idx))
            pane.getHighlighter().addHighlight(idx, end_idx, self._highlight_painter)
            start = end_idx
        
        total = len(pane._search_matches)
        if total > 0:
            pane._search_current = 0
            self._pane_update_highlight(pane)
            pane._match_lbl.setText("1/%d" % total)
        else:
            pane._match_lbl.setText("0")

    def _pane_search_next(self, pane):
        """Jump to the next match in a single pane."""
        if not pane._search_matches:
            return
        pane._search_current = (pane._search_current + 1) % len(pane._search_matches)
        self._pane_update_highlight(pane)
        pane._match_lbl.setText("%d/%d" % (pane._search_current + 1, len(pane._search_matches)))

    def _pane_search_prev(self, pane):
        """Jump to the previous match in a single pane."""
        if not pane._search_matches:
            return
        pane._search_current = (pane._search_current - 1) % len(pane._search_matches)
        self._pane_update_highlight(pane)
        pane._match_lbl.setText("%d/%d" % (pane._search_current + 1, len(pane._search_matches)))

    def _pane_update_highlight(self, pane):
        """Repaint highlights: current match orange, others yellow."""
        pane.getHighlighter().removeAllHighlights()
        for i, (start, end) in enumerate(pane._search_matches):
            painter = self._highlight_current_painter if i == pane._search_current else self._highlight_painter
            pane.getHighlighter().addHighlight(start, end, painter)
        # Scroll current match into view
        if 0 <= pane._search_current < len(pane._search_matches):
            start, end = pane._search_matches[pane._search_current]
            try:
                rect = pane.modelToView(start)
                if rect is not None:
                    pane.scrollRectToVisible(rect)
            except:
                pass

    def _pane_clear_search(self, pane):
        """Remove all search highlights from a single pane."""
        pane._search_matches = []
        pane._search_current = -1
        pane._match_lbl.setText("0")
        pane.getHighlighter().removeAllHighlights()

    # --- Text Pane Right-Click: Decode Selection ---

    class _PaneMouseListener(MouseAdapter):
        """Right-click listener for request/response text panes."""
        def __init__(self, extender, pane):
            self.extender = extender
            self.pane = pane

        def mousePressed(self, event):
            self._checkPopup(event)

        def mouseReleased(self, event):
            self._checkPopup(event)

        def _checkPopup(self, event):
            if event.isPopupTrigger():
                selected = self.pane.getSelectedText()
                if selected:
                    popup = JPopupMenu()
                    decode_item = JMenuItem("Decode Selection")
                    decode_item.addActionListener(lambda e: self.extender._decode_selection(self.pane))
                    popup.add(decode_item)
                    popup.show(event.getComponent(), event.getX(), event.getY())

    def _copy_text_to_clipboard(self, text):
        """Copy arbitrary text to the system clipboard."""
        clipboard = Toolkit.getDefaultToolkit().getSystemClipboard()
        clipboard.setContents(StringSelection(text), None)

    def _decode_selection(self, pane):
        """Decode the selected text trying URL, base64, HTML entity decoding."""
        selected = pane.getSelectedText()
        if not selected:
            return

        decoded = self._try_decode(selected)

        if decoded == selected:
            JOptionPane.showMessageDialog(
                self.main_panel,
                "No encoding detected — text is already plaintext.",
                "Decode Result",
                JOptionPane.INFORMATION_MESSAGE)
            return

        # Show decoded text in a scrollable dialog
        text_area = JTextArea(decoded)
        text_area.setEditable(False)
        text_area.setFont(Font("Monospaced", Font.PLAIN, 12))
        text_area.setLineWrap(True)
        text_area.setWrapStyleWord(True)
        scroll = JScrollPane(text_area)
        scroll.setPreferredSize(Dimension(550, 300))

        # Also copy to clipboard automatically
        self._copy_text_to_clipboard(decoded)

        JOptionPane.showMessageDialog(
            self.main_panel,
            scroll,
            "Decoded (copied to clipboard)",
            JOptionPane.INFORMATION_MESSAGE)

    def _try_decode(self, text):
        """Attempt to decode text through multiple encoding layers.
        
        Tries: URL-decoding, base64, HTML entities.
        Applies repeatedly until no further decoding is possible.
        """
        result = text
        max_rounds = 5  # prevent infinite loops
        for _ in range(max_rounds):
            prev = result
            # 1. URL decode (%XX sequences)
            result = self._url_decode(result)
            # 2. HTML entities (&amp; &#60; &#x3C; etc.)
            result = self._html_entity_decode(result)
            # 3. Base64 (only if the whole string looks like base64)
            result = self._base64_decode(result)
            if result == prev:
                break
        return result

    def _url_decode(self, text):
        """Decode percent-encoded (%XX) sequences."""
        if '%' not in text:
            return text
        try:
            from java.net import URLDecoder
            return URLDecoder.decode(text, "UTF-8")
        except:
            return text

    def _html_entity_decode(self, text):
        """Decode HTML entities like &amp; &lt; &#60; &#x3C;"""
        if '&' not in text:
            return text
        # Named entities
        entities = {
            '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"',
            '&apos;': "'", '&nbsp;': ' ', '&#39;': "'"
        }
        result = text
        for entity, char in entities.items():
            result = result.replace(entity, char)
        # Numeric decimal &#NNN;
        result = re.sub(r'&#(\d+);', lambda m: chr(int(m.group(1))), result)
        # Numeric hex &#xHHHH;
        result = re.sub(r'&#x([0-9a-fA-F]+);', lambda m: chr(int(m.group(1), 16)), result)
        return result

    def _base64_decode(self, text):
        """Decode base64 if the text looks like valid base64."""
        stripped = text.strip()
        if len(stripped) < 4:
            return text
        # Quick check: only valid base64 characters
        if not re.match(r'^[A-Za-z0-9+/=\r\n]+$', stripped):
            return text
        # Must have reasonable length (multiple of 4 after removing whitespace)
        clean = re.sub(r'\s', '', stripped)
        if len(clean) % 4 != 0:
            return text
        try:
            decoded_bytes = base64.b64decode(clean)
            # Verify result is printable text (not binary)
            decoded_str = decoded_bytes.decode('utf-8')
            # If more than 30% non-printable, it's probably binary, skip
            printable_count = sum(1 for c in decoded_str if c.isprintable() or c in '\n\r\t')
            if printable_count < len(decoded_str) * 0.7:
                return text
            return decoded_str
        except:
            return text

    def open_settings_dialog(self, event):
        """Open a settings dialog to configure export path."""
        dialog = JDialog(SwingUtilities.getWindowAncestor(self.main_panel), "Settings", True)
        dialog.setLayout(BorderLayout())
        dialog.setSize(500, 130)
        dialog.setLocationRelativeTo(self.main_panel)
        
        # Export path row
        path_panel = JPanel(BorderLayout())
        path_panel.setBorder(BorderFactory.createEmptyBorder(15, 15, 10, 15))
        path_lbl = JLabel("Export Path: ")
        path_field = JTextField(self.export_dir)
        browse_btn = JButton("Browse")
        
        def browse_action(evt):
            chooser = JFileChooser(self.export_dir)
            chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY)
            if chooser.showOpenDialog(dialog) == JFileChooser.APPROVE_OPTION:
                path_field.setText(str(chooser.getSelectedFile().getAbsolutePath()))
        
        browse_btn.addActionListener(browse_action)
        path_panel.add(path_lbl, BorderLayout.WEST)
        path_panel.add(path_field, BorderLayout.CENTER)
        path_panel.add(browse_btn, BorderLayout.EAST)
        
        # Save / Cancel buttons
        btn_panel = JPanel()
        def save_action(evt):
            self.export_dir = path_field.getText().strip()
            self._callbacks.saveExtensionSetting("export_dir", self.export_dir)
            self._initialize_export_count()
            dialog.dispose()
        def cancel_action(evt):
            dialog.dispose()
        btn_panel.add(JButton("Save", actionPerformed=save_action))
        btn_panel.add(JButton("Cancel", actionPerformed=cancel_action))
        
        dialog.add(path_panel, BorderLayout.CENTER)
        dialog.add(btn_panel, BorderLayout.SOUTH)
        dialog.setVisible(True)

    def show_context_menu(self, event):
        popup = JPopupMenu()
        
        send_repeater = JMenuItem("Send to Repeater")
        send_repeater.addActionListener(lambda x: self.send_to_tool("repeater"))
        
        send_intruder = JMenuItem("Send to Intruder")
        send_intruder.addActionListener(lambda x: self.send_to_tool("intruder"))
        
        copy_url = JMenuItem("Copy URL")
        copy_url.addActionListener(lambda x: self._copy_selected_url())
        
        popup.add(send_repeater)
        popup.add(send_intruder)
        popup.addSeparator()
        popup.add(copy_url)
        popup.show(event.getComponent(), event.getX(), event.getY())

    def _copy_selected_url(self):
        """Copy the URL (path) of the selected table row to the system clipboard."""
        selected_rows = self.log_table.getSelectedRows()
        if not selected_rows:
            return
        view_row = selected_rows[0]
        model_row = self.log_table.convertRowIndexToModel(view_row)
        entry = self.log_entries[model_row]
        url_str = entry.url if entry.url else ""
        clipboard = Toolkit.getDefaultToolkit().getSystemClipboard()
        clipboard.setContents(StringSelection(url_str), None)

    def send_to_tool(self, tool_name):
        selected_rows = self.log_table.getSelectedRows()
        if not selected_rows: return
        
        view_row = selected_rows[0]
        model_row = self.log_table.convertRowIndexToModel(view_row)
        entry = self.log_entries[model_row]
        
        if entry.host == "Unknown" or entry.host is None:
            JOptionPane.showMessageDialog(self.main_panel, "Cannot send: Invalid Host/URL (Parse Error).", "Error", JOptionPane.ERROR_MESSAGE)
            return

        host = entry.host
        port = entry.url_obj.getPort()
        if port == -1:
            port = 443 if entry.url_obj.getProtocol() == "https" else 80
            
        use_https = (entry.url_obj.getProtocol() == "https")
        
        try:
            full_req_str = entry.request_headers + "\r\n\r\n" + entry.request_body
            request_bytes = self._helpers.stringToBytes(full_req_str)
        except:
            request_bytes = entry.message_info.getRequest()

        if tool_name == "repeater":
            self._callbacks.sendToRepeater(host, port, use_https, request_bytes, None)
        elif tool_name == "intruder":
            self._callbacks.sendToIntruder(host, port, use_https, request_bytes)

    def open_filter_dialog(self, event):
        dialog = FilterDialog(SwingUtilities.getWindowAncestor(self.main_panel), self)
        dialog.setVisible(True)
    
    def apply_filters(self):
        self.table_model.fireTableDataChanged()
        
        active_filters = []
        if self.filter_config.in_scope_only: active_filters.append("In-Scope")
        if self.filter_config.param_filter: active_filters.append("Params")
        if self.filter_config.header_filter: active_filters.append("Headers")
        if self.filter_config.body_search: active_filters.append("Body")
        if self.filter_config.negative_filter: active_filters.append("Negative")
        
        if active_filters:
            self.filter_status_lbl.setText(" (Filtered: %s)" % ", ".join(active_filters))
        else:
            self.filter_status_lbl.setText(" (Showing All)")
        
        self.update_stats_label()

    def update_stats_label(self):
        # Calculate size of ONLY SELECTED logs
        total_bytes = 0
        selected_rows = self.log_table.getSelectedRows()
        separator_size = 84 
        
        if selected_rows and len(selected_rows) > 0:
            for view_row_idx in selected_rows:
                try:
                    model_row_idx = self.log_table.convertRowIndexToModel(view_row_idx)
                    if 0 <= model_row_idx < len(self.log_entries):
                        entry = self.log_entries[model_row_idx]
                        total_bytes += len(entry.get_full_details()) + separator_size
                except Exception:
                    pass # Ignore asynchronous table state issues during mass-deletions
        
        if total_bytes < 1024:
            size_str = "%d B" % total_bytes
        elif total_bytes < 1048576: 
            size_str = "%.2f KB" % (total_bytes / 1024.0)
        else:
            size_str = "%.2f MB" % (total_bytes / 1048576.0)
            
        self.stats_lbl.setText(" [Export Size: %s]" % size_str)

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        if not messageIsRequest:
            msg_copy = self._callbacks.saveBuffersToTempFiles(messageInfo)
            pre_calculated_entry = LogEntry(msg_copy, self._helpers, 0, self._callbacks)
            
            # Extract session events from request cookies + response Set-Cookie
            session_events = self._extract_session_events(pre_calculated_entry)
            
            def update_ui():
                try:
                    # FIX: Correct table model sync when deleting old rows
                    if len(self.log_entries) >= self.MAX_LOG_ENTRIES:
                        del self.log_entries[0]
                        self.table_model.fireTableRowsDeleted(0, 0)
                    
                    self.total_requests += 1
                    pre_calculated_entry.entry_id = self.total_requests
                    
                    self.log_entries.append(pre_calculated_entry)
                    row_index = len(self.log_entries) - 1
                    
                    self.table_model.fireTableRowsInserted(row_index, row_index)
                    self.update_stats_label()
                    
                    # Update Sessions tab
                    if session_events:
                        for evt in session_events:
                            self.session_entries.append(evt)
                        if len(self.session_entries) > 5000:
                            excess = len(self.session_entries) - 5000
                            del self.session_entries[:excess]
                        self.session_table_model.fireTableDataChanged()
                        self._update_session_stats()
                except Exception as e:
                    print("[-] Error logging request: " + str(e))
            
            SwingUtilities.invokeLater(update_ui)
            
    def _apply_colored_http(self, text_pane, headers_text, body_text):
        """Render HTTP headers + body with distinct colors into a JTextPane."""
        # Pre-build all (text, style) segments in memory first
        segments = []
        if headers_text:
            lines = headers_text.split('\n')
            for i, line in enumerate(lines):
                if i == 0:
                    segments.append((line + '\n', self._style_request_line))
                elif ':' in line:
                    colon_idx = line.index(':')
                    segments.append((line[:colon_idx + 1], self._style_header_name))
                    segments.append((line[colon_idx + 1:] + '\n', self._style_header_value))
                else:
                    segments.append((line + '\n', self._style_body))
            segments.append(('\n', self._style_body))
        if body_text:
            self._format_body_segments(body_text, segments)

        # Character-level line wrapping when enabled
        if text_pane.isLineWrap():
            max_chars = text_pane.getWrapWidth()
            segments = self._wrap_segments(segments, max_chars)

        # Single batch write: clear then insert all segments
        doc = text_pane.getStyledDocument()
        doc.remove(0, doc.getLength())
        for text, style in segments:
            doc.insertString(doc.getLength(), text, style)

    def _wrap_segments(self, segments, max_chars):
        """Insert newlines into segments at character boundaries for line wrapping."""
        wrapped = []
        col = 0
        for text, style in segments:
            start = 0
            for i in range(len(text)):
                ch = text[i]
                if ch == '\n':
                    wrapped.append((text[start:i + 1], style))
                    col = 0
                    start = i + 1
                else:
                    col += 1
                    if col > max_chars:
                        # Break here
                        wrapped.append((text[start:i], style))
                        wrapped.append(('\n', self._style_body))
                        col = 1
                        start = i
            if start < len(text):
                wrapped.append((text[start:], style))
        return wrapped

    def show_details(self, row):
        self._last_displayed_row = row
        if 0 <= row < len(self.log_entries):
            entry = self.log_entries[row]
            self._apply_colored_http(self.request_area, entry.request_headers, entry.request_body)
            self.request_area.setCaretPosition(0)
            self._apply_colored_http(self.response_area, entry.response_headers, entry.response_body)
            self.response_area.setCaretPosition(0)
            # Re-apply search highlights if a search term is active
            for pane in (self.request_area, self.response_area):
                query = pane._search_field.getText()
                if query:
                    self._pane_search(pane)
                else:
                    self._pane_clear_search(pane)

    def _format_body_segments(self, body, segments):
        """Detect body type and produce colored segments."""
        stripped = body.strip()
        if not stripped:
            return
        # JSON detection
        if (stripped.startswith('{') or stripped.startswith('[')):
            try:
                parsed = json.loads(stripped)  # validate
                pretty_json = json.dumps(parsed, indent=4, ensure_ascii=False)
                self._tokenize_json(pretty_json, segments)
                return
            except:
                pass
        # Form-encoded detection  (key=val&key2=val2)
        if '=' in stripped and '\n' not in stripped and '<' not in stripped:
            self._format_form_encoded(stripped, segments)
            return
        # XML / HTML detection
        if stripped.startswith('<'):
            self._format_xml(stripped, segments)
            return
        # Fallback: plain body
        segments.append((body, self._style_body))

    def _tokenize_json(self, text, segments):
        """Walk through JSON text character by character and colorize."""
        i = 0
        n = len(text)
        # Track whether we are in an object or array context
        context_stack = []
        expect_key = False
        while i < n:
            ch = text[i]
            # Whitespace
            if ch in ' \t\r\n':
                segments.append((ch, self._style_body))
                i += 1
            # Structural characters
            elif ch == '{':
                segments.append((ch, self._style_json_punct))
                context_stack.append('}')
                expect_key = True
                i += 1
            elif ch == '[':
                segments.append((ch, self._style_json_punct))
                context_stack.append(']')
                expect_key = False
                i += 1
            elif ch in '}]':
                segments.append((ch, self._style_json_punct))
                if context_stack and context_stack[-1] == ch:
                    context_stack.pop()
                expect_key = False
                i += 1
            elif ch == ':':
                segments.append((ch, self._style_json_punct))
                expect_key = False
                i += 1
            elif ch == ',':
                segments.append((ch, self._style_json_punct))
                if context_stack and context_stack[-1] == '}':
                    expect_key = True
                else:
                    expect_key = False
                i += 1
            # Strings
            elif ch == '"':
                j = i + 1
                while j < n:
                    if text[j] == '\\' and j + 1 < n:
                        j += 2
                    elif text[j] == '"':
                        j += 1
                        break
                    else:
                        j += 1
                token = text[i:j]
                if expect_key:
                    segments.append((token, self._style_json_key))
                    expect_key = False
                else:
                    segments.append((token, self._style_json_string))
                i = j
            # Numbers
            elif ch == '-' or ch.isdigit():
                j = i + 1
                while j < n and text[j] in '0123456789.eE+-':
                    j += 1
                segments.append((text[i:j], self._style_json_number))
                i = j
            # true / false / null
            elif text[i:i+4] == 'true':
                segments.append(('true', self._style_json_bool))
                i += 4
            elif text[i:i+5] == 'false':
                segments.append(('false', self._style_json_bool))
                i += 5
            elif text[i:i+4] == 'null':
                segments.append(('null', self._style_json_bool))
                i += 4
            else:
                segments.append((ch, self._style_body))
                i += 1

    def _format_form_encoded(self, text, segments):
        """Colorize key=value&key2=value2 form bodies."""
        pairs = text.split('&')
        for idx, pair in enumerate(pairs):
            if '=' in pair:
                eq_pos = pair.index('=')
                segments.append((pair[:eq_pos], self._style_param_name))
                segments.append(('=', self._style_json_punct))
                segments.append((pair[eq_pos + 1:], self._style_param_value))
            else:
                segments.append((pair, self._style_body))
            if idx < len(pairs) - 1:
                segments.append(('&', self._style_json_punct))

    # HTML void elements that never have children
    VOID_ELEMENTS = frozenset([
        'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input',
        'link', 'meta', 'param', 'source', 'track', 'wbr'
    ])

    def _format_xml(self, text, segments):
        """Colorize XML/HTML like Burp's Pretty view with proper indentation."""
        indent = 0
        i = 0
        n = len(text)
        while i < n:
            # Skip whitespace between tags
            while i < n and text[i] in ' \t\r\n':
                i += 1
            if i >= n:
                break

            if text[i] == '<':
                # --- Comment ---
                if text[i:i+4] == '<!--':
                    end = text.find('-->', i)
                    if end == -1:
                        segments.append(('  ' * indent, self._style_body))
                        segments.append((text[i:] + '\n', self._style_json_punct))
                        break
                    comment = text[i:end + 3]
                    segments.append(('  ' * indent, self._style_body))
                    segments.append((comment + '\n', self._style_json_punct))
                    i = end + 3
                    continue

                # --- DOCTYPE ---
                if text[i:i+9].upper() == '<!DOCTYPE':
                    j = text.find('>', i)
                    if j == -1:
                        segments.append((text[i:] + '\n', self._style_json_punct))
                        break
                    segments.append(('  ' * indent, self._style_body))
                    segments.append((text[i:j+1] + '\n', self._style_json_punct))
                    i = j + 1
                    continue

                # Find closing >
                j = text.find('>', i)
                if j == -1:
                    segments.append(('  ' * indent, self._style_body))
                    self._colorize_tag(text[i:], segments)
                    segments.append(('\n', self._style_body))
                    break

                tag_str = text[i:j + 1]
                tag_name_lower = self._extract_tag_name(tag_str).lower()
                is_closing = tag_str.startswith('</')
                is_self_closing = tag_str.endswith('/>') or tag_name_lower in self.VOID_ELEMENTS
                
                # --- Script / Style blocks: keep content raw ---
                if not is_closing and tag_name_lower in ('script', 'style'):
                    # Print opening tag
                    segments.append(('  ' * indent, self._style_body))
                    self._colorize_tag(tag_str, segments)
                    segments.append(('\n', self._style_body))
                    
                    # Find the closing tag
                    close_tag = '</' + tag_name_lower + '>'
                    close_idx = text.lower().find(close_tag, j + 1)
                    if close_idx == -1:
                        # No closing tag found, dump rest as body
                        rest_content = text[j+1:]
                        if rest_content.strip():
                            for sline in rest_content.split('\n'):
                                stripped = sline.strip()
                                if stripped:
                                    segments.append(('  ' * (indent + 1), self._style_body))
                                    segments.append((stripped + '\n', self._style_xml_content))
                        break
                    
                    # Render the script/style content with indent
                    block = text[j+1:close_idx]
                    block_lines = block.split('\n')
                    for bline in block_lines:
                        stripped = bline.strip()
                        if stripped:
                            segments.append(('  ' * (indent + 1), self._style_body))
                            segments.append((stripped + '\n', self._style_xml_content))
                    
                    # Print closing tag
                    actual_close = text[close_idx:close_idx + len(close_tag)]
                    segments.append(('  ' * indent, self._style_body))
                    self._colorize_tag(actual_close, segments)
                    segments.append(('\n', self._style_body))
                    i = close_idx + len(close_tag)
                    continue

                # --- Normal tags ---
                if is_closing:
                    indent = max(0, indent - 1)

                segments.append(('  ' * indent, self._style_body))
                self._colorize_tag(tag_str, segments)

                # Check for short inline text right after this opening tag
                if not is_closing and not is_self_closing and tag_name_lower not in self.VOID_ELEMENTS:
                    # Peek at content until next tag
                    next_tag = text.find('<', j + 1)
                    if next_tag != -1:
                        between = text[j+1:next_tag].strip()
                        # If short text followed by the matching close tag, keep inline
                        close_candidate = text[next_tag:]
                        expected_close = '</' + tag_name_lower + '>'
                        if (between and len(between) < 80
                            and close_candidate.lower().startswith(expected_close)):
                            # Inline: <tag>short text</tag>
                            segments.append((between, self._style_xml_content))
                            close_end = next_tag + len(expected_close)
                            self._colorize_tag(text[next_tag:close_end], segments)
                            segments.append(('\n', self._style_body))
                            i = close_end
                            continue

                    indent += 1

                segments.append(('\n', self._style_body))
                i = j + 1
            else:
                # Text content outside tags
                j = text.find('<', i)
                if j == -1:
                    content = text[i:].strip()
                    if content:
                        segments.append(('  ' * indent, self._style_body))
                        segments.append((content + '\n', self._style_xml_content))
                    break
                content = text[i:j].strip()
                if content:
                    segments.append(('  ' * indent, self._style_body))
                    segments.append((content + '\n', self._style_xml_content))
                i = j

    def _extract_tag_name(self, tag_str):
        """Get tag name from a tag string like '<div class=...'."""
        s = tag_str.lstrip('<').lstrip('/')
        name = []
        for ch in s:
            if ch in ' \t\n\r/>':
                break
            name.append(ch)
        return ''.join(name)

    def _colorize_tag(self, tag_str, segments):
        """Break a tag like <div class="foo" id='bar'> into colored parts."""
        inner = tag_str
        if inner.startswith('</'):
            segments.append(('</', self._style_json_punct))
            inner = inner[2:]
        elif inner.startswith('<'):
            segments.append(('<', self._style_json_punct))
            inner = inner[1:]
        
        if inner.endswith('/>'):
            inner = inner[:-2]
            suffix = '/>'
        elif inner.endswith('>'):
            inner = inner[:-1]
            suffix = '>'
        else:
            suffix = ''
        
        inner = inner.strip()
        if not inner:
            segments.append((suffix, self._style_json_punct))
            return
        
        # Tag name: everything up to first space
        space_idx = -1
        for ci in range(len(inner)):
            if inner[ci] in ' \t\n\r':
                space_idx = ci
                break
        
        if space_idx == -1:
            segments.append((inner, self._style_xml_tag))
            segments.append((suffix, self._style_json_punct))
            return
        
        tag_name = inner[:space_idx]
        segments.append((tag_name, self._style_xml_tag))
        rest = inner[space_idx:]
        
        # Parse attributes
        ai = 0
        rn = len(rest)
        while ai < rn:
            ch = rest[ai]
            if ch in ' \t\n\r':
                segments.append((' ', self._style_body))
                ai += 1
            elif ch == '=':
                segments.append(('=', self._style_json_punct))
                ai += 1
            elif ch in '"\'':
                quote = ch
                ej = ai + 1
                while ej < rn and rest[ej] != quote:
                    ej += 1
                if ej < rn:
                    ej += 1
                segments.append((rest[ai:ej], self._style_json_string))
                ai = ej
            else:
                ej = ai + 1
                while ej < rn and rest[ej] not in ' \t\n\r="\'':
                    ej += 1
                segments.append((rest[ai:ej], self._style_header_name))
                ai = ej
        
        segments.append((suffix, self._style_json_punct))


    def clear_logs(self, event):
        self.log_entries[:] = [] 
        self.total_requests = 0  # FIX: reset counter
        self.table_model.fireTableDataChanged()
        self.request_area.setText("")
        self.response_area.setText("")
        self.update_stats_label()

    def remove_duplicates(self, event):
        if not self.log_entries: return
        seen = set()
        unique = []
        for i in range(len(self.log_entries) - 1, -1, -1):
            entry = self.log_entries[i]
            sig = (entry.method, entry.url, entry.request_body, entry.status_code, entry.response_body)
            if sig not in seen:
                seen.add(sig)
                unique.insert(0, entry)
        removed = len(self.log_entries) - len(unique)
        self.log_entries[:] = unique
        self.table_model.fireTableDataChanged()
        self.update_stats_label()
        JOptionPane.showMessageDialog(self.main_panel, "Removed %d duplicate(s)." % removed)
    
    def delete_selected(self, event):
        selected_rows = self.log_table.getSelectedRows()
        if not selected_rows or len(selected_rows) == 0:
            JOptionPane.showMessageDialog(self.main_panel, "No entries selected.")
            return
        model_rows = []
        for row in selected_rows:
            model_rows.append(self.log_table.convertRowIndexToModel(row))
        model_rows.sort(reverse=True)
        for row in model_rows:
            if 0 <= row < len(self.log_entries): del self.log_entries[row]
        self.table_model.fireTableDataChanged()
        self.request_area.setText("")
        self.response_area.setText("")
        self.update_stats_label()
    
    def export_selected(self, event):
        selected_rows = self.log_table.getSelectedRows()
        if not selected_rows or len(selected_rows) == 0:
            JOptionPane.showMessageDialog(self.main_panel, "No entries selected.")
            return
        model_rows = []
        for row in selected_rows:
            model_rows.append(self.log_table.convertRowIndexToModel(row))
        self.export_count += 1
        timestamp = datetime.datetime.now().strftime("%H-%M-%S")
        filepath = "%s/%d %s.txt" % (self.export_dir, self.export_count, timestamp)
        try:
            file_obj = File(filepath)
            writer = BufferedWriter(FileWriter(file_obj))
            for row_idx in model_rows:
                if 0 <= row_idx < len(self.log_entries):
                    entry = self.log_entries[row_idx]
                    writer.write(entry.get_full_details())
                    writer.write("\n\n" + ("=" * 80) + "\n\n")
            writer.close()
            JOptionPane.showMessageDialog(self.main_panel, "Exported %d entry(ies) to:\n%s" % (len(model_rows), filepath))
        except Exception as e:
            JOptionPane.showMessageDialog(self.main_panel, "Export failed: %s" % str(e), "Error", JOptionPane.ERROR_MESSAGE)

    def export_all(self, event):
        row_count = self.log_table.getRowCount()
        if row_count == 0:
            JOptionPane.showMessageDialog(self.main_panel, "No filtered entries visible to export.")
            return
            
        self.export_count += 1
        timestamp = datetime.datetime.now().strftime("%H-%M-%S")
        filepath = "%s/%d %s.txt" % (self.export_dir, self.export_count, timestamp)
        try:
            file_obj = File(filepath)
            writer = BufferedWriter(FileWriter(file_obj))
            for view_row_idx in range(row_count):
                model_row_idx = self.log_table.convertRowIndexToModel(view_row_idx)
                entry = self.log_entries[model_row_idx]
                writer.write(entry.get_full_details())
                writer.write("\n\n" + ("=" * 80) + "\n\n")
            
            writer.close()
            JOptionPane.showMessageDialog(self.main_panel, "Exported %d filtered entry(ies) to:\n%s" % (row_count, filepath))
        except Exception as e:
            JOptionPane.showMessageDialog(self.main_panel, "Export failed: %s" % str(e), "Error", JOptionPane.ERROR_MESSAGE)

    def _initialize_export_count(self):
        """Scan the export directory to find the last used number."""
        try:
            folder = File(self.export_dir)
            if not folder.exists() or not folder.isDirectory():
                self.export_count = 0
                return

            max_num = 0
            files = folder.listFiles()
            if files:
                for f in files:
                    name = f.getName()
                    # Look for pattern: "[number] [anything].txt"
                    match = re.match(r'^(\d+)\s+.*\.txt$', name)
                    if match:
                        num = int(match.group(1))
                        if num > max_num:
                            max_num = num
            
            self.export_count = max_num
        except Exception as e:
            print("[-] Error initializing export count: " + str(e))
            self.export_count = 0

    # =====================================================================
    #  S E S S I O N S   T A B
    # =====================================================================

    def create_sessions_panel(self):
        """Build the full Sessions analysis UI."""
        panel = JPanel(BorderLayout())

        # --- Styles specific to sessions detail pane ---
        self._style_session_label = SimpleAttributeSet()
        StyleConstants.setForeground(self._style_session_label, Color(180, 180, 180))
        StyleConstants.setBold(self._style_session_label, True)

        self._style_session_value = SimpleAttributeSet()
        StyleConstants.setForeground(self._style_session_value, Color(130, 210, 255))

        self._style_session_warn = SimpleAttributeSet()
        StyleConstants.setForeground(self._style_session_warn, Color(255, 120, 120))
        StyleConstants.setBold(self._style_session_warn, True)

        self._style_session_good = SimpleAttributeSet()
        StyleConstants.setForeground(self._style_session_good, Color(120, 220, 120))
        StyleConstants.setBold(self._style_session_good, True)

        self._style_session_info = SimpleAttributeSet()
        StyleConstants.setForeground(self._style_session_info, Color(255, 179, 71))

        # --- Toolbar ---
        toolbar = JPanel()
        toolbar.setLayout(BoxLayout(toolbar, BoxLayout.X_AXIS))
        toolbar.setBorder(BorderFactory.createEmptyBorder(5, 5, 5, 5))

        clear_sess_btn = JButton("Clear Sessions", actionPerformed=self._clear_sessions)
        toolbar.add(clear_sess_btn)
        toolbar.add(Box.createHorizontalStrut(10))

        export_sess_btn = JButton("Export Report", actionPerformed=self._export_session_report)
        toolbar.add(export_sess_btn)
        toolbar.add(Box.createHorizontalStrut(10))

        # Host filter
        toolbar.add(JLabel("Host Filter: "))
        self.session_host_filter = JTextField(15)
        self.session_host_filter.setMaximumSize(Dimension(200, 25))
        self.session_host_filter.setToolTipText("Filter by host (substring match)")
        self.session_host_filter.addActionListener(lambda e: self._filter_sessions())
        toolbar.add(self.session_host_filter)
        toolbar.add(Box.createHorizontalStrut(5))

        filter_sess_btn = JButton("Apply", actionPerformed=lambda e: self._filter_sessions())
        toolbar.add(filter_sess_btn)
        toolbar.add(Box.createHorizontalStrut(15))

        # Token name filter (combo)
        toolbar.add(JLabel("Token: "))
        self.session_token_combo = JComboBox(DefaultComboBoxModel(["All"]))
        self.session_token_combo.setMaximumSize(Dimension(180, 25))
        self.session_token_combo.addActionListener(lambda e: self._filter_sessions())
        toolbar.add(self.session_token_combo)

        toolbar.add(Box.createHorizontalGlue())

        # Stats label
        self.session_stats_lbl = JLabel("Events: 0 | Hosts: 0 | Tokens: 0")
        self.session_stats_lbl.setBorder(BorderFactory.createEmptyBorder(0, 10, 0, 10))
        toolbar.add(self.session_stats_lbl)

        # --- Table ---
        self.session_table_model = SessionTableModel(self.session_entries)
        self.session_table = JTable(self.session_table_model)
        self.session_sorter = TableRowSorter(self.session_table_model)
        self.session_table.setRowSorter(self.session_sorter)
        self.session_table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION)
        self.session_table.setAutoResizeMode(JTable.AUTO_RESIZE_NEXT_COLUMN)

        # Column widths
        s_col_model = self.session_table.getColumnModel()
        # Columns: #(0) Time(1) Host(2) Event(3) Token Name(4) Token Value(5) Flags(6)
        s_col_widths = {0: 35, 1: 70, 3: 90, 6: 130}
        for ci, w in s_col_widths.items():
            col = s_col_model.getColumn(ci)
            col.setPreferredWidth(w)
            col.setMaxWidth(w + 40)
        s_col_model.getColumn(2).setPreferredWidth(150)
        s_col_model.getColumn(4).setPreferredWidth(120)
        s_col_model.getColumn(5).setPreferredWidth(350)

        class SessionSelectionListener(ListSelectionListener):
            def __init__(self, extender):
                self.extender = extender
            def valueChanged(self, event):
                if not event.getValueIsAdjusting():
                    row = self.extender.session_table.getSelectedRow()
                    if row != -1:
                        model_row = self.extender.session_table.convertRowIndexToModel(row)
                        self.extender._show_session_details(model_row)

        self.session_table.getSelectionModel().addListSelectionListener(SessionSelectionListener(self))
        table_scroll = JScrollPane(self.session_table)

        # --- Detail pane ---
        self.session_detail_pane = WrapTextPane()
        self.session_detail_pane.setEditable(False)
        self.session_detail_pane.setFont(Font("Monospaced", Font.PLAIN, 12))
        self.session_detail_pane.setBackground(Color(30, 30, 30))
        detail_scroll = JScrollPane(self.session_detail_pane)
        detail_scroll.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, Color(80, 80, 80)))

        detail_panel = JPanel(BorderLayout())
        detail_lbl = JLabel("  Session Event Details")
        detail_lbl.setFont(Font("SansSerif", Font.BOLD, 11))
        detail_panel.add(detail_lbl, BorderLayout.NORTH)
        detail_panel.add(detail_scroll, BorderLayout.CENTER)

        split = JSplitPane(JSplitPane.VERTICAL_SPLIT, table_scroll, detail_panel)
        split.setDividerLocation(300)

        panel.add(toolbar, BorderLayout.NORTH)
        panel.add(split, BorderLayout.CENTER)
        return panel

    # --- Session event extraction ---

    def _extract_session_events(self, log_entry):
        """Parse cookies from request Cookie header and response Set-Cookie headers."""
        events = []
        host = log_entry.host or "Unknown"
        url = log_entry.url or ""
        timestamp = log_entry.timestamp

        if host not in self.session_hosts:
            self.session_hosts[host] = {}

        # 1. Request cookies (Cookie: header)
        req_cookies = self._parse_request_cookies(log_entry.request_headers)
        for name, value in req_cookies.items():
            prev_values = self.session_hosts[host].get(name, [])
            event_type = "Sent"
            if not prev_values:
                event_type = "New (Req)"
            elif prev_values and prev_values[-1] != value:
                event_type = "Changed (Req)"
            flags = self._analyze_token(name, value)
            evt = SessionEvent(
                entry_id=0, timestamp=timestamp, host=host,
                event_type=event_type, token_name=name, token_value=value,
                url=url, flags=flags,
                prev_value=prev_values[-1] if prev_values else "",
                raw_header="Cookie", attributes=""
            )
            events.append(evt)
            # Track
            if name not in self.session_hosts[host]:
                self.session_hosts[host][name] = []
            self.session_hosts[host][name].append(value)
            self.session_token_names.add(name)

        # 2. Response Set-Cookie headers
        set_cookies = self._parse_set_cookie_headers(log_entry.response_headers)
        for sc in set_cookies:
            name = sc['name']
            value = sc['value']
            attrs = sc['attributes']
            prev_values = self.session_hosts[host].get(name, [])

            # Determine event type
            if not value or value == '""' or value == "deleted":
                event_type = "Expired/Deleted"
            elif not prev_values:
                event_type = "New"
            elif prev_values[-1] != value:
                event_type = "Renewed"
            else:
                event_type = "Set (unchanged)"

            flags = self._analyze_token(name, value)
            # Append attribute flags
            attr_lower = attrs.lower()
            if 'httponly' in attr_lower:
                flags += " HttpOnly"
            else:
                flags += " !HttpOnly"
            if 'secure' in attr_lower:
                flags += " Secure"
            else:
                flags += " !Secure"
            if 'samesite' in attr_lower:
                ss_match = re.search(r'samesite\s*=\s*(\w+)', attr_lower)
                if ss_match:
                    flags += " SameSite=" + ss_match.group(1).capitalize()
            else:
                flags += " !SameSite"

            evt = SessionEvent(
                entry_id=0, timestamp=timestamp, host=host,
                event_type=event_type, token_name=name, token_value=value,
                url=url, flags=flags.strip(),
                prev_value=prev_values[-1] if prev_values else "",
                raw_header="Set-Cookie", attributes=attrs
            )
            events.append(evt)

            if name not in self.session_hosts[host]:
                self.session_hosts[host][name] = []
            self.session_hosts[host][name].append(value)
            self.session_token_names.add(name)

        # Refresh token combo if new names discovered
        if events:
            self._refresh_token_combo()

        return events

    def _parse_request_cookies(self, headers_text):
        """Extract name=value pairs from the Cookie: header."""
        cookies = {}
        if not headers_text:
            return cookies
        for line in headers_text.split('\n'):
            if line.lower().startswith('cookie:'):
                cookie_str = line.split(':', 1)[1].strip()
                pairs = cookie_str.split(';')
                for pair in pairs:
                    pair = pair.strip()
                    if '=' in pair:
                        n, v = pair.split('=', 1)
                        cookies[n.strip()] = v.strip()
        return cookies

    def _parse_set_cookie_headers(self, headers_text):
        """Extract Set-Cookie headers and parse name, value, attributes."""
        results = []
        if not headers_text:
            return results
        for line in headers_text.split('\n'):
            if line.lower().startswith('set-cookie:'):
                cookie_str = line.split(':', 1)[1].strip()
                parts = cookie_str.split(';')
                if parts:
                    nv = parts[0].strip()
                    attrs = '; '.join(p.strip() for p in parts[1:]).strip()
                    if '=' in nv:
                        name, value = nv.split('=', 1)
                        results.append({
                            'name': name.strip(),
                            'value': value.strip(),
                            'attributes': attrs
                        })
        return results

    def _analyze_token(self, name, value):
        """Produce compact flags string: entropy, length, type heuristic."""
        flags = []
        if not value:
            return "Empty"
        # Length
        vlen = len(value)
        flags.append("len=%d" % vlen)
        # Entropy
        entropy = self._shannon_entropy(value)
        flags.append("H=%.1f" % entropy)
        # Heuristic: JWT?
        if value.count('.') == 2 and len(value) > 40:
            flags.append("JWT?")
        # Heuristic: hex-like?
        if vlen >= 16 and re.match(r'^[0-9a-fA-F]+$', value):
            flags.append("Hex")
        # Heuristic: base64-like?
        elif vlen >= 16 and re.match(r'^[A-Za-z0-9+/=_-]+$', value) and entropy > 3.5:
            flags.append("B64?")
        # Known session names
        name_lower = name.lower()
        session_names = ['sessionid', 'sessid', 'jsessionid', 'phpsessid', 'sid',
                         'aspsessionid', 'connect.sid', 'session', 'token',
                         'access_token', 'refresh_token', 'auth', 'jwt', 'csrf',
                         'xsrf', '_csrf', 'csrftoken', 'anti-forgery']
        for sn in session_names:
            if sn in name_lower:
                flags.append("SessionID")
                break
        return " ".join(flags)

    def _shannon_entropy(self, data):
        """Calculate Shannon entropy of a string."""
        if not data:
            return 0.0
        freq = {}
        for ch in data:
            freq[ch] = freq.get(ch, 0) + 1
        length = float(len(data))
        entropy = 0.0
        for count in freq.values():
            p = count / length
            if p > 0:
                entropy -= p * math.log(p, 2)
        return entropy

    def _refresh_token_combo(self):
        """Update the token filter combo box with discovered token names."""
        model = self.session_token_combo.getModel()
        current = set()
        for i in range(model.getSize()):
            current.add(model.getElementAt(i))
        for name in self.session_token_names:
            if name not in current:
                model.addElement(name)

    def _update_session_stats(self):
        """Update stats label on the sessions toolbar."""
        hosts = set()
        tokens = set()
        for evt in self.session_entries:
            hosts.add(evt.host)
            tokens.add(evt.token_name)
        self.session_stats_lbl.setText(
            "Events: %d | Hosts: %d | Tokens: %d" % (
                len(self.session_entries), len(hosts), len(tokens)))

    # --- Sessions tab UI actions ---

    def _clear_sessions(self, event):
        self.session_entries[:] = []
        self.session_hosts.clear()
        self.session_token_names.clear()
        self.session_table_model.fireTableDataChanged()
        self.session_detail_pane.getStyledDocument().remove(
            0, self.session_detail_pane.getStyledDocument().getLength())
        self._update_session_stats()
        model = self.session_token_combo.getModel()
        model.removeAllElements()
        model.addElement("All")

    def _filter_sessions(self):
        """Apply host and token name filters to the session table."""
        host_filt = self.session_host_filter.getText().strip().lower()
        token_sel = str(self.session_token_combo.getSelectedItem() or "All")

        class SessionRowFilter(RowFilter):
            def __init__(self, host_query, token_query, entries):
                self.host_query = host_query
                self.token_query = token_query
                self.entries = entries

            def include(self, entry):
                idx = entry.getIdentifier()
                if idx < 0 or idx >= len(self.entries):
                    return True
                evt = self.entries[idx]
                if self.host_query and self.host_query not in evt.host.lower():
                    return False
                if self.token_query != "All" and evt.token_name != self.token_query:
                    return False
                return True

        self.session_sorter.setRowFilter(
            SessionRowFilter(host_filt, token_sel, self.session_entries))

    def _show_session_details(self, model_row):
        """Render detailed session event info into the detail pane."""
        if model_row < 0 or model_row >= len(self.session_entries):
            return
        evt = self.session_entries[model_row]
        doc = self.session_detail_pane.getStyledDocument()
        doc.remove(0, doc.getLength())

        def add(text, style):
            doc.insertString(doc.getLength(), text, style)

        add("SESSION EVENT DETAILS\n", self._style_request_line)
        add("=" * 60 + "\n\n", self._style_json_punct)

        add("Host:         ", self._style_session_label)
        add(evt.host + "\n", self._style_session_value)

        add("URL:          ", self._style_session_label)
        add(evt.url + "\n", self._style_session_value)

        add("Time:         ", self._style_session_label)
        add(evt.timestamp + "\n", self._style_session_value)

        add("Header:       ", self._style_session_label)
        add(evt.raw_header + "\n", self._style_session_value)

        add("\nEvent Type:   ", self._style_session_label)
        # Color-code event type
        if "New" in evt.event_type:
            add(evt.event_type + "\n", self._style_session_good)
        elif "Expired" in evt.event_type or "Deleted" in evt.event_type:
            add(evt.event_type + "\n", self._style_session_warn)
        elif "Renewed" in evt.event_type or "Changed" in evt.event_type:
            add(evt.event_type + "\n", self._style_session_info)
        else:
            add(evt.event_type + "\n", self._style_session_value)

        add("\nToken Name:   ", self._style_session_label)
        add(evt.token_name + "\n", self._style_session_value)

        add("\nToken Value:\n", self._style_session_label)
        add(evt.token_value + "\n", self._style_session_value)

        # Previous value comparison
        if evt.prev_value and evt.prev_value != evt.token_value:
            add("\nPrevious Value:\n", self._style_session_label)
            add(evt.prev_value + "\n", self._style_json_string)
            # Show diff summary
            if len(evt.prev_value) == len(evt.token_value):
                diffs = sum(1 for a, b in zip(evt.prev_value, evt.token_value) if a != b)
                add("\nCharacters Changed:  ", self._style_session_label)
                add("%d / %d\n" % (diffs, len(evt.token_value)), self._style_session_info)
            else:
                add("\nLength Change:  ", self._style_session_label)
                add("%d -> %d\n" % (len(evt.prev_value), len(evt.token_value)), self._style_session_info)

        # Attributes (Set-Cookie only)
        if evt.attributes:
            add("\nCookie Attributes:\n", self._style_session_label)
            for attr in evt.attributes.split(';'):
                attr = attr.strip()
                if not attr:
                    continue
                add("  - ", self._style_json_punct)
                attr_lower = attr.lower()
                if attr_lower in ('httponly', 'secure'):
                    add(attr + "\n", self._style_session_good)
                elif attr_lower.startswith('samesite'):
                    if 'none' in attr_lower:
                        add(attr + " (WEAK)\n", self._style_session_warn)
                    else:
                        add(attr + "\n", self._style_session_good)
                elif attr_lower.startswith('max-age') or attr_lower.startswith('expires'):
                    add(attr + "\n", self._style_session_value)
                elif attr_lower.startswith('path') or attr_lower.startswith('domain'):
                    add(attr + "\n", self._style_session_value)
                else:
                    add(attr + "\n", self._style_body)

        # Analysis flags
        add("\nAnalysis Flags:\n", self._style_session_label)
        if evt.flags:
            for flag in evt.flags.split():
                if flag.startswith('!'):
                    add("  [!] " + flag + "\n", self._style_session_warn)
                elif flag in ('JWT?', 'SessionID'):
                    add("  [*] " + flag + "\n", self._style_session_info)
                elif flag.startswith('H='):
                    try:
                        h_val = float(flag.split('=')[1])
                        if h_val < 3.0:
                            add("  [!] Entropy: %.1f (LOW — weak token!)\n" % h_val, self._style_session_warn)
                        elif h_val < 4.5:
                            add("  [~] Entropy: %.1f (moderate)\n" % h_val, self._style_session_info)
                        else:
                            add("  [+] Entropy: %.1f (good)\n" % h_val, self._style_session_good)
                    except:
                        add("  " + flag + "\n", self._style_body)
                else:
                    add("  " + flag + "\n", self._style_body)
        else:
            add("  (none)\n", self._style_body)

        # Token history for this host+name
        hist_key = evt.host
        if hist_key in self.session_hosts and evt.token_name in self.session_hosts[hist_key]:
            history = self.session_hosts[hist_key][evt.token_name]
            unique = []
            seen = set()
            for v in history:
                if v not in seen:
                    unique.append(v)
                    seen.add(v)
            if len(unique) > 1:
                add("\nToken History (%d unique values):\n" % len(unique), self._style_session_label)
                for i, v in enumerate(unique[-10:]):  # show last 10
                    idx_display = len(unique) - 10 + i if len(unique) > 10 else i
                    add("  [%d] " % (idx_display + 1), self._style_json_punct)
                    # Truncate very long values
                    display_v = v if len(v) <= 80 else v[:77] + "..."
                    add(display_v + "\n", self._style_session_value)

        self.session_detail_pane.setCaretPosition(0)

    def _export_session_report(self, event):
        """Export a full session analysis report."""
        if not self.session_entries:
            JOptionPane.showMessageDialog(self.main_panel, "No session events to export.")
            return

        self.export_count += 1
        timestamp = datetime.datetime.now().strftime("%H-%M-%S")
        filepath = "%s/session_report_%s.txt" % (self.export_dir, timestamp)

        try:
            file_obj = File(filepath)
            writer = BufferedWriter(FileWriter(file_obj))
            writer.write("SESSION MANAGEMENT ANALYSIS REPORT\n")
            writer.write("Generated: %s\n" % datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
            writer.write("=" * 70 + "\n\n")

            # Summary
            hosts = set()
            tokens = set()
            for evt in self.session_entries:
                hosts.add(evt.host)
                tokens.add(evt.token_name)

            writer.write("SUMMARY\n")
            writer.write("-" * 40 + "\n")
            writer.write("Total Events: %d\n" % len(self.session_entries))
            writer.write("Unique Hosts: %d\n" % len(hosts))
            writer.write("Unique Tokens: %d\n\n" % len(tokens))

            # Security findings
            writer.write("SECURITY FINDINGS\n")
            writer.write("-" * 40 + "\n")
            for evt in self.session_entries:
                issues = []
                if '!HttpOnly' in evt.flags:
                    issues.append("Missing HttpOnly flag")
                if '!Secure' in evt.flags:
                    issues.append("Missing Secure flag")
                if '!SameSite' in evt.flags:
                    issues.append("Missing SameSite attribute")
                if 'H=' in evt.flags:
                    try:
                        h_str = [f for f in evt.flags.split() if f.startswith('H=')][0]
                        h_val = float(h_str.split('=')[1])
                        if h_val < 3.0:
                            issues.append("Low entropy (%.1f)" % h_val)
                    except:
                        pass
                if issues:
                    writer.write("  [%s] %s @ %s: %s\n" % (
                        evt.event_type, evt.token_name, evt.host, ", ".join(issues)))

            writer.write("\n\nDETAILED EVENTS\n")
            writer.write("=" * 70 + "\n")
            for i, evt in enumerate(self.session_entries):
                writer.write("\n#%d | %s | %s | %s\n" % (i+1, evt.timestamp, evt.host, evt.event_type))
                writer.write("Token: %s = %s\n" % (evt.token_name, evt.token_value))
                writer.write("Flags: %s\n" % evt.flags)
                if evt.attributes:
                    writer.write("Attributes: %s\n" % evt.attributes)
                writer.write("-" * 40 + "\n")

            writer.close()
            JOptionPane.showMessageDialog(self.main_panel,
                "Session report exported to:\n%s" % filepath)
        except Exception as e:
            JOptionPane.showMessageDialog(self.main_panel,
                "Export failed: %s" % str(e), "Error", JOptionPane.ERROR_MESSAGE)

    def getTabCaption(self): return "Enhanced Logger"
    def getUiComponent(self): return self.main_panel

# --- Filter Dialog ---
class FilterDialog(JDialog):
    def __init__(self, parent, extender):
        super(FilterDialog, self).__init__(parent, "Filter Settings", True)
        self.extender = extender
        self.config = extender.filter_config
        self.setLayout(BorderLayout())
        filter_panel = self.create_combined_filters_panel()
        scroll = JScrollPane(filter_panel)
        self.add(scroll, BorderLayout.CENTER)
        
        btn_panel = JPanel(FlowLayout(FlowLayout.RIGHT))
        btn_cancel = JButton("Cancel", actionPerformed=lambda e: self.dispose())
        btn_reset = JButton("Reset All", actionPerformed=self.reset_filters)
        btn_apply = JButton("Apply", actionPerformed=self.apply_action)
        btn_panel.add(btn_reset)
        btn_panel.add(btn_cancel)
        btn_panel.add(btn_apply)
        self.add(btn_panel, BorderLayout.SOUTH)
        self.setSize(750, 650)
        self.setLocationRelativeTo(parent)
    
    def create_combined_filters_panel(self):
        panel = JPanel()
        panel.setLayout(BoxLayout(panel, BoxLayout.Y_AXIS))
        panel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10))
        
        pnl_scope = self._create_titled_panel("Scope")
        pnl_scope.setLayout(BoxLayout(pnl_scope, BoxLayout.Y_AXIS))
        self.chk_scope = JCheckBox("Show In-Scope Only", self.config.in_scope_only)
        pnl_scope.add(self.chk_scope)
        panel.add(pnl_scope)
        panel.add(Box.createVerticalStrut(10))
        
        pnl_status = self._create_titled_panel("Status Codes")
        pnl_status.setLayout(GridLayout(2, 2, 5, 5))
        self.chk_2xx = JCheckBox("2xx (Success)", self.config.show_2xx)
        self.chk_3xx = JCheckBox("3xx (Redirect)", self.config.show_3xx)
        self.chk_4xx = JCheckBox("4xx (Client Error)", self.config.show_4xx)
        self.chk_5xx = JCheckBox("5xx (Server Error)", self.config.show_5xx)
        pnl_status.add(self.chk_2xx); pnl_status.add(self.chk_3xx)
        pnl_status.add(self.chk_4xx); pnl_status.add(self.chk_5xx)
        panel.add(pnl_status)
        panel.add(Box.createVerticalStrut(10))
        
        pnl_mime = self._create_titled_panel("Content Types (MIME)")
        pnl_mime.setLayout(GridLayout(3, 3, 5, 5))
        self.chk_html = JCheckBox("HTML", self.config.mime_html)
        self.chk_script = JCheckBox("Script", self.config.mime_script)
        self.chk_xml = JCheckBox("XML", self.config.mime_xml)
        self.chk_json = JCheckBox("JSON", self.config.mime_json)
        self.chk_css = JCheckBox("CSS", self.config.mime_css)
        self.chk_image = JCheckBox("Images", self.config.mime_image)
        self.chk_other = JCheckBox("Other", self.config.mime_other)
        pnl_mime.add(self.chk_html); pnl_mime.add(self.chk_script); pnl_mime.add(self.chk_xml)
        pnl_mime.add(self.chk_json); pnl_mime.add(self.chk_css); pnl_mime.add(self.chk_image)
        pnl_mime.add(self.chk_other)
        panel.add(pnl_mime)
        panel.add(Box.createVerticalStrut(10))
        
        pnl_search = self._create_titled_panel("Text Search")
        pnl_search.setLayout(GridBagLayout())
        gbc = GridBagConstraints()
        gbc.fill = GridBagConstraints.HORIZONTAL
        gbc.insets = Insets(5, 5, 5, 5)
        gbc.weightx = 1.0
        gbc.gridx = 0; gbc.gridy = 0; gbc.gridwidth = 2
        pnl_search.add(JLabel("URL/Method search:"), gbc)
        gbc.gridy = 1
        self.txt_search = JTextField(self.config.search_term, 30)
        pnl_search.add(self.txt_search, gbc)
        gbc.gridy = 2; gbc.gridwidth = 1
        self.chk_regex = JCheckBox("Use Regex", self.config.use_regex)
        pnl_search.add(self.chk_regex, gbc)
        gbc.gridx = 1
        self.chk_case = JCheckBox("Case Sensitive", self.config.case_sensitive)
        pnl_search.add(self.chk_case, gbc)
        panel.add(pnl_search)
        panel.add(Box.createVerticalStrut(10))
        
        pnl_advanced = self._create_titled_panel("Advanced Filters")
        pnl_advanced.setLayout(GridBagLayout())
        agbc = GridBagConstraints()
        agbc.fill = GridBagConstraints.HORIZONTAL
        agbc.insets = Insets(3, 5, 3, 5)
        agbc.weightx = 1.0
        agbc.gridx = 0; agbc.gridy = 0
        pnl_advanced.add(JLabel("URL Parameter:"), agbc)
        agbc.gridy = 1
        self.txt_param_filter = JTextField(self.config.param_filter)
        pnl_advanced.add(self.txt_param_filter, agbc)
        agbc.gridy = 2
        pnl_advanced.add(JLabel("Header (request/response):"), agbc)
        agbc.gridy = 3
        self.txt_header_filter = JTextField(self.config.header_filter)
        pnl_advanced.add(self.txt_header_filter, agbc)
        agbc.gridy = 4
        pnl_advanced.add(JLabel("Body Content:"), agbc)
        agbc.gridy = 5
        self.txt_body_search = JTextField(self.config.body_search)
        pnl_advanced.add(self.txt_body_search, agbc)
        agbc.gridy = 6
        pnl_advanced.add(JLabel("Negative Filter (exclude):"), agbc)
        agbc.gridy = 7
        self.txt_negative_filter = JTextField(self.config.negative_filter)
        pnl_advanced.add(self.txt_negative_filter, agbc)
        panel.add(pnl_advanced)
        panel.add(Box.createVerticalStrut(10))
        
        pnl_ext = self._create_titled_panel("Hide File Extensions")
        pnl_ext.setLayout(BorderLayout(5, 5))
        pnl_ext.add(JLabel("Comma-separated (e.g., jpg,png,css,js):"), BorderLayout.NORTH)
        self.txt_ext = JTextField(self.config.hide_extensions)
        pnl_ext.add(self.txt_ext, BorderLayout.CENTER)
        panel.add(pnl_ext)
        return panel
    
    def _create_titled_panel(self, title):
        p = JPanel()
        p.setBorder(BorderFactory.createTitledBorder(title))
        return p
    
    def reset_filters(self, event):
        self.chk_scope.setSelected(False)
        self.chk_2xx.setSelected(True); self.chk_3xx.setSelected(True)
        self.chk_4xx.setSelected(True); self.chk_5xx.setSelected(True)
        self.chk_html.setSelected(True); self.chk_script.setSelected(True)
        self.chk_xml.setSelected(True); self.chk_json.setSelected(True)
        self.chk_css.setSelected(True); self.chk_image.setSelected(True)
        self.chk_other.setSelected(True)
        self.txt_search.setText(""); self.chk_regex.setSelected(False)
        self.chk_case.setSelected(False)
        self.txt_param_filter.setText(""); self.txt_header_filter.setText("")
        self.txt_body_search.setText(""); self.txt_negative_filter.setText("")
        self.txt_ext.setText("jpg,jpeg,png,gif,ico,svg,woff,woff2,mp4")

    def apply_action(self, event):
        c = self.config
        c.in_scope_only = self.chk_scope.isSelected()
        c.show_2xx = self.chk_2xx.isSelected(); c.show_3xx = self.chk_3xx.isSelected()
        c.show_4xx = self.chk_4xx.isSelected(); c.show_5xx = self.chk_5xx.isSelected()
        c.mime_html = self.chk_html.isSelected(); c.mime_script = self.chk_script.isSelected()
        c.mime_xml = self.chk_xml.isSelected(); c.mime_json = self.chk_json.isSelected()
        c.mime_css = self.chk_css.isSelected(); c.mime_image = self.chk_image.isSelected()
        c.mime_other = self.chk_other.isSelected()
        c.search_term = self.txt_search.getText()
        c.use_regex = self.chk_regex.isSelected()
        c.case_sensitive = self.chk_case.isSelected()
        c.hide_extensions = self.txt_ext.getText()
        c.param_filter = self.txt_param_filter.getText()
        c.header_filter = self.txt_header_filter.getText()
        c.body_search = self.txt_body_search.getText()
        c.negative_filter = self.txt_negative_filter.getText()
        self.extender.apply_filters()
        self.dispose()

# --- Advanced Row Filter ---
class AdvancedRowFilter(RowFilter):
    def __init__(self, extender):
        self.extender = extender
    
    def include(self, entry):
        row_idx = entry.getIdentifier()
        if row_idx >= len(self.extender.log_entries): return False
        
        log = self.extender.log_entries[row_idx]
        conf = self.extender.filter_config
        
        if conf.in_scope_only:
            if not log.url_obj or not self.extender._callbacks.isInScope(log.url_obj):
                return False
        
        s = log.status_code
        if 200 <= s < 300 and not conf.show_2xx: return False
        if 300 <= s < 400 and not conf.show_3xx: return False
        if 400 <= s < 500 and not conf.show_4xx: return False
        if 500 <= s < 600 and not conf.show_5xx: return False
        
        m = log.mime_type
        if m == "HTML" and not conf.mime_html: return False
        if m == "script" and not conf.mime_script: return False
        if m == "XML" and not conf.mime_xml: return False
        if m == "JSON" and not conf.mime_json: return False
        if m == "CSS" and not conf.mime_css: return False
        if (m == "JPEG" or m == "GIF" or m == "PNG" or m == "image") and not conf.mime_image: return False
        
        known = ["HTML", "script", "XML", "JSON", "CSS", "JPEG", "GIF", "PNG", "image"]
        if m not in known and not conf.mime_other: return False
        
        if conf.hide_extensions:
            exts = [x.strip().lower() for x in conf.hide_extensions.split(',')]
            if log.extension.lower() in exts: return False
        
        if conf.search_term:
            term = conf.search_term
            haystack = "%s %s %s" % (log.url, log.method, str(log.status_code))
            if not conf.use_regex:
                if not conf.case_sensitive:
                    term = term.lower(); haystack = haystack.lower()
                if term not in haystack: return False
            else:
                flags = 0 if conf.case_sensitive else re.IGNORECASE
                try:
                    if not re.search(term, haystack, flags): return False
                except: 
                    return False # FIX: Strict fallback on bad regex
        
        if conf.param_filter:
            param_filter = conf.param_filter.strip()
            if param_filter and '?' in log.url:
                query_string = log.url.split('?', 1)[1]
                if '#' in query_string: query_string = query_string.split('#')[0]
                found = False
                for param_pair in query_string.split('&'):
                    if param_filter.lower() in param_pair.lower():
                        found = True; break
                if not found: return False
            elif param_filter: return False
        
        if conf.header_filter:
            header_filter = conf.header_filter.strip().lower()
            if header_filter:
                found = (header_filter in log.request_headers.lower())
                if not found and log.response_headers:
                    found = (header_filter in log.response_headers.lower())
                if not found: return False
        
        if conf.body_search:
            body_search = conf.body_search.strip().lower()
            if body_search:
                found = (log.request_body and body_search in log.request_body.lower())
                if not found and log.response_body:
                    found = (body_search in log.response_body.lower())
                if not found: return False
        
        if conf.negative_filter:
            negative_filter = conf.negative_filter.strip().lower()
            if negative_filter:
                patterns = [p.strip() for p in negative_filter.split('|')]
                for pattern in patterns:
                    if pattern and pattern in log.url.lower(): return False
        return True

# --- Data Structures ---
class LogTableModel(AbstractTableModel):
    def __init__(self, log_entries):
        self.log_entries = log_entries
        self.column_names = ["#", "Time", "Host", "Method", "URL", "Status", "MIME", "Ext"]
    
    def getRowCount(self): return len(self.log_entries)
    def getColumnCount(self): return len(self.column_names)
    def getColumnName(self, column): return self.column_names[column]
    
    # FIX: Native Java class bindings for proper Sorting
    def getColumnClass(self, column):
        if column == 0 or column == 5:
            return Integer
        return String

    def getValueAt(self, row, column):
        if row >= len(self.log_entries): return None
        entry = self.log_entries[row]
        if column == 0: return entry.entry_id
        elif column == 1: return entry.timestamp
        elif column == 2: return entry.host
        elif column == 3: return entry.method
        elif column == 4: return entry.url
        elif column == 5: return entry.status_code
        elif column == 6: return entry.mime_type
        elif column == 7: return entry.extension
        return None

class LogEntry:
    def __init__(self, message_info, helpers, entry_id, callbacks):
        self.entry_id = entry_id
        self.timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        self.message_info = message_info
        self.helpers = helpers
        
        self.url_obj = message_info.getUrl()
        
        if self.url_obj:
            self.url = str(self.url_obj)
            self.host = self.url_obj.getHost() or "Unknown" # FIX: Stop NullPointerException
            path = self.url_obj.getPath() or ""
            self.extension = path.split('.')[-1] if '.' in path else ""
        else:
            self.url = "Unknown"; self.host = "Unknown"; self.extension = ""

        try:
            req_info = helpers.analyzeRequest(message_info)
            self.method = req_info.getMethod() or "Unknown" # FIX: Prevent Null 
            req_bytes = message_info.getRequest() or []
            req_offset = req_info.getBodyOffset()
            
            self.request_headers = helpers.bytesToString(req_bytes[:req_offset]).strip()
            self.request_body = helpers.bytesToString(req_bytes[req_offset:])
        except Exception:
            self.method = "Unknown"
            self.request_headers = ""
            self.request_body = ""
        
        if message_info.getResponse():
            try:
                res_info = helpers.analyzeResponse(message_info.getResponse())
                self.status_code = res_info.getStatusCode()
                self.mime_type = res_info.getStatedMimeType() or "Unknown" # FIX: Prevent Null
                
                resp_bytes = message_info.getResponse() or []
                resp_offset = res_info.getBodyOffset()
                
                self.response_headers = helpers.bytesToString(resp_bytes[:resp_offset]).strip()
                self.response_body = helpers.bytesToString(resp_bytes[resp_offset:])
            except Exception:
                self.status_code = 0
                self.mime_type = "Unknown"
                self.response_headers = ""
                self.response_body = ""
        else:
            self.status_code = 0
            self.mime_type = "Unknown"
            self.response_headers = ""
            self.response_body = ""
    
    def get_full_details(self):
        lines = ["ENTRY #%d | %s | %s" % (self.entry_id, self.method, self.url)]
        lines.append("-" * 60)
        lines.append(self.request_headers)
        lines.append("")
        lines.append(self.request_body)
        
        if self.response_headers:
            lines.append("\n" + "-" * 60 + "\nRESPONSE\n" + "-" * 60)
            lines.append(self.response_headers)
            lines.append("")
            lines.append(self.response_body)
        return '\n'.join(lines)


# --- Session Data Structures ---

class SessionEvent:
    """Represents a single cookie/token event observed in traffic."""
    def __init__(self, entry_id, timestamp, host, event_type, token_name,
                 token_value, url, flags, prev_value, raw_header, attributes):
        self.entry_id = entry_id
        self.timestamp = timestamp
        self.host = host
        self.event_type = event_type      # New, Renewed, Expired, Sent, Changed, etc.
        self.token_name = token_name
        self.token_value = token_value
        self.url = url
        self.flags = flags                # Analysis flags string
        self.prev_value = prev_value      # Previous token value (for diff)
        self.raw_header = raw_header      # Cookie or Set-Cookie
        self.attributes = attributes      # Raw Set-Cookie attributes


class SessionTableModel(AbstractTableModel):
    """Table model for the sessions tab."""
    def __init__(self, entries):
        self.entries = entries
        self.column_names = ["#", "Time", "Host", "Event", "Token Name", "Token Value", "Flags"]

    def getRowCount(self): return len(self.entries)
    def getColumnCount(self): return len(self.column_names)
    def getColumnName(self, column): return self.column_names[column]

    def getColumnClass(self, column):
        if column == 0:
            return Integer
        return String

    def getValueAt(self, row, column):
        if row < 0 or row >= len(self.entries):
            return ""
        evt = self.entries[row]
        if column == 0: return row + 1
        if column == 1: return evt.timestamp
        if column == 2: return evt.host
        if column == 3: return evt.event_type
        if column == 4: return evt.token_name
        if column == 5:
            v = evt.token_value
            return v if len(v) <= 60 else v[:57] + "..."
        if column == 6: return evt.flags
        return ""