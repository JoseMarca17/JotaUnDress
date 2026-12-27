"""Single-window gothic-dark Visual Lab (PySide6) for interactive stego filters."""

from __future__ import annotations

from pathlib import Path
import sys

from jud.core.filters import FILTER_CATEGORIES, FilterEngine
from jud.ui.theme import build_qt_stylesheet
from jud.utils.io import ensure_output_dir


def launch_viewer(image_path: str | Path) -> None:
    """Open the JotaUndress single-window Visual Lab for an image file.

    Requires the optional `[gui]` extra: `pip install -e ".[gui]"`.
    """
    try:
        import numpy as np
        from PIL import Image
        from PySide6.QtCore import Qt
        from PySide6.QtGui import QImage, QKeySequence, QPixmap, QShortcut
        from PySide6.QtWidgets import (
            QApplication,
            QFileDialog,
            QFrame,
            QGraphicsScene,
            QGraphicsView,
            QHBoxLayout,
            QLabel,
            QListWidget,
            QMainWindow,
            QPushButton,
            QStatusBar,
            QTabWidget,
            QVBoxLayout,
            QWidget,
        )
    except ImportError as exc:
        raise RuntimeError(
            "Visual Lab requires the optional GUI dependencies. "
            'Install with: pip install -e ".[gui]"'
        ) from exc

    class ZoomableCanvas(QGraphicsView):
        """Hardware-accelerated zoom/pan canvas with live pixel inspection."""

        def __init__(self, on_pixel_hover) -> None:
            super().__init__()
            self._scene = QGraphicsScene(self)
            self.setScene(self._scene)
            self._pixmap_item = None
            self._on_pixel_hover = on_pixel_hover
            self._zoom = 1.0
            self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
            self.setMouseTracking(True)

        def set_array(self, rgb_array: np.ndarray) -> None:
            height, width, _ = rgb_array.shape
            contiguous = np.ascontiguousarray(rgb_array)
            qimg = QImage(
                contiguous.data,
                width,
                height,
                width * 3,
                QImage.Format.Format_RGB888,
            ).copy()
            pixmap = QPixmap.fromImage(qimg)
            self._scene.clear()
            self._pixmap_item = self._scene.addPixmap(pixmap)
            self._scene.setSceneRect(0, 0, width, height)

        def wheelEvent(self, event) -> None:  # noqa: N802
            factor = 1.15 if event.angleDelta().y() > 0 else 1 / 1.15
            self._zoom *= factor
            self.scale(factor, factor)

        def mouseMoveEvent(self, event) -> None:  # noqa: N802
            if self._pixmap_item is not None:
                scene_pos = self.mapToScene(event.pos())
                self._on_pixel_hover(int(scene_pos.x()), int(scene_pos.y()), self._zoom)
            super().mouseMoveEvent(event)

    class VisualLabWindow(QMainWindow):
        """Single gothic-dark framed window hosting StegOnline++ filters."""

        def __init__(self, initial_path: Path) -> None:
            super().__init__()
            self.setWindowTitle("† JotaUndress — Visual Lab")
            self.resize(1280, 780)
            self.setAcceptDrops(True)

            self.engine = FilterEngine.from_path(str(initial_path))
            self.current_path = initial_path
            self.current_filter = "Original"

            root = QWidget()
            main_layout = QVBoxLayout(root)
            main_layout.setContentsMargins(12, 12, 12, 8)
            main_layout.setSpacing(10)

            # Top framed bar
            topbar = QFrame()
            topbar.setObjectName("topbar")
            top_layout = QHBoxLayout(topbar)
            title = QLabel("† JOTAUNDRESS // VISUAL LAB")
            title.setObjectName("brandTitle")
            self.file_label = QLabel(initial_path.name)
            btn_open = QPushButton("Open Image")
            btn_open.clicked.connect(self._open_dialog)
            btn_save = QPushButton("Save Filter (S)")
            btn_save.clicked.connect(self._save_current)
            btn_shuffle = QPushButton("Shuffle Palette (R)")
            btn_shuffle.clicked.connect(self._reshuffle)
            top_layout.addWidget(title)
            top_layout.addStretch(1)
            top_layout.addWidget(self.file_label)
            top_layout.addWidget(btn_open)
            top_layout.addWidget(btn_shuffle)
            top_layout.addWidget(btn_save)
            main_layout.addWidget(topbar)

            # Body: sidebar + framed canvas
            body = QHBoxLayout()
            body.setSpacing(10)

            sidebar = QFrame()
            sidebar.setObjectName("sidebar")
            sidebar.setFixedWidth(250)
            side_layout = QVBoxLayout(sidebar)
            self.tabs = QTabWidget()
            self.lists: dict[str, QListWidget] = {}
            for category, filters in FILTER_CATEGORIES.items():
                lw = QListWidget()
                lw.addItems(filters)
                lw.currentTextChanged.connect(self._on_filter_selected)
                self.tabs.addTab(lw, category)
                self.lists[category] = lw
            side_layout.addWidget(self.tabs)
            body.addWidget(sidebar)

            canvas_card = QFrame()
            canvas_card.setObjectName("card")
            canvas_layout = QVBoxLayout(canvas_card)
            self.canvas = ZoomableCanvas(self._update_status)
            canvas_layout.addWidget(self.canvas)
            body.addWidget(canvas_card, stretch=1)
            main_layout.addLayout(body, stretch=1)

            self.status = QStatusBar()
            self.setStatusBar(self.status)
            self.setCentralWidget(root)

            # Keyboard shortcuts
            QShortcut(QKeySequence("S"), self, activated=self._save_current)
            QShortcut(QKeySequence("R"), self, activated=self._reshuffle)
            QShortcut(QKeySequence(Qt.Key.Key_Right), self, activated=lambda: self._step_filter(1))
            QShortcut(QKeySequence(Qt.Key.Key_Left), self, activated=lambda: self._step_filter(-1))

            self._apply_filter("Original")

        def _on_filter_selected(self, name: str) -> None:
            if name:
                self._apply_filter(name)

        def _apply_filter(self, name: str) -> None:
            self.current_filter = name
            rgb = self.engine.apply(name)
            self.canvas.set_array(rgb)
            self.status.showMessage(f"Filter: {name}  |  {self.current_path.name}")

        def _step_filter(self, delta: int) -> None:
            widget = self.tabs.currentWidget()
            if isinstance(widget, QListWidget) and widget.count() > 0:
                next_row = (widget.currentRow() + delta) % widget.count()
                widget.setCurrentRow(next_row)

        def _reshuffle(self) -> None:
            self.engine.reshuffle_palette()
            self._apply_filter("Palette Shuffle")

        def _save_current(self) -> None:
            out_dir = ensure_output_dir()
            safe_name = self.current_filter.lower().replace(" ", "_").replace("(", "").replace(")", "")
            dest = out_dir / f"{self.current_path.stem}_{safe_name}.png"
            rgb = self.engine.apply(self.current_filter)
            Image.fromarray(rgb).save(dest)
            self.status.showMessage(f"Saved filter to {dest}")

        def _open_dialog(self) -> None:
            chosen, _ = QFileDialog.getOpenFileName(self, "Open Image", str(self.current_path.parent))
            if chosen:
                self._load_file(Path(chosen))

        def _load_file(self, path: Path) -> None:
            self.current_path = path
            self.engine = FilterEngine.from_path(str(path))
            self.file_label.setText(path.name)
            self._apply_filter(self.current_filter)

        def _update_status(self, x: int, y: int, zoom: float) -> None:
            h, w, _ = self.engine.rgba.shape
            if 0 <= x < w and 0 <= y < h:
                r, g, b, a = (int(v) for v in self.engine.rgba[y, x])
                self.status.showMessage(
                    f"Filter: {self.current_filter}  |  ({x}, {y})  |  "
                    f"RGBA({r}, {g}, {b}, {a})  |  #{r:02X}{g:02X}{b:02X}  |  Zoom: {zoom:.2f}x"
                )

        def dragEnterEvent(self, event) -> None:  # noqa: N802
            if event.mimeData().hasUrls():
                event.acceptProposedAction()

        def dropEvent(self, event) -> None:  # noqa: N802
            urls = event.mimeData().urls()
            if urls:
                self._load_file(Path(urls[0].toLocalFile()))

    app = QApplication.instance() or QApplication(sys.argv)
    app.setStyleSheet(build_qt_stylesheet())
    window = VisualLabWindow(Path(image_path).expanduser().resolve())
    window.show()
    app.exec()

