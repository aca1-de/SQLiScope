import tkinter as tk
from tkinter import ttk
import threading
import time
from core.scanner_engine import ScannerEngine
from core.conf.settings import Config
from ui.manual_scan_panel import ManualScanPanel
from ui.results_panel import ResultsPanel
from ui.settings_panel import SettingsPanel


class MainWindow:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("SQLiScope")
        self.root.geometry("1200x800")
        self.root.minsize(900, 600)
        self.settings = Config.get_instance()
        self.scanner_engine = ScannerEngine(worker_count=5)
        self._configure_style()
        self._create_menu()
        self._create_status_bar()
        self._create_notebook()
        self._setup_protocol()
        self._auto_start_engine()

    def _configure_style(self):
        style = ttk.Style()
        style.configure("TNotebook.Tab", padding=(20, 8), font=("", 10))

    def _auto_start_engine(self):
        self.scanner_engine.start()

    def _create_menu(self):
        menubar = tk.Menu(self.root)
        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label="退出", command=self._on_close)
        menubar.add_cascade(label="文件", menu=file_menu)
        help_menu = tk.Menu(menubar, tearoff=0)
        help_menu.add_command(label="关于", command=self._show_about)
        menubar.add_cascade(label="帮助", menu=help_menu)
        self.root.config(menu=menubar)

    def _create_status_bar(self):
        self.status_frame = ttk.Frame(self.root, relief=tk.SUNKEN, padding=(8, 3))
        self.status_frame.pack(fill=tk.X, side=tk.BOTTOM)
        self.status_engine_var = tk.StringVar(value="● 运行中")
        ttk.Label(self.status_frame, textvariable=self.status_engine_var, foreground="green", font=("", 9, "bold")).pack(side=tk.LEFT, padx=8)
        ttk.Label(self.status_frame, text="|", foreground="#ccc").pack(side=tk.LEFT)
        self.status_queue_var = tk.StringVar(value="队列: 0")
        ttk.Label(self.status_frame, textvariable=self.status_queue_var, foreground="#555").pack(side=tk.LEFT, padx=8)
        ttk.Label(self.status_frame, text="|", foreground="#ccc").pack(side=tk.LEFT)
        self.status_scanned_var = tk.StringVar(value="已扫描: 0")
        ttk.Label(self.status_frame, textvariable=self.status_scanned_var, foreground="#555").pack(side=tk.LEFT, padx=8)
        ttk.Label(self.status_frame, text="|", foreground="#ccc").pack(side=tk.LEFT)
        self.status_findings_var = tk.StringVar(value="发现: 0")
        ttk.Label(self.status_frame, textvariable=self.status_findings_var, foreground="red", font=("", 9, "bold")).pack(side=tk.LEFT, padx=8)
        self._start_status_monitor()

    def _start_status_monitor(self):
        def monitor():
            while True:
                try:
                    stats = self.scanner_engine.get_stats()
                    self.status_engine_var.set("● 运行中" if stats["running"] else "● 已停止")
                    self.status_queue_var.set(f"队列: {stats['queue_size']}")
                    self.status_scanned_var.set(f"已扫描: {stats['scanned_count']}")
                    from core.store import store
                    findings = store.get_all_findings()
                    self.status_findings_var.set(f"发现: {len(findings)}")
                except:
                    pass
                time.sleep(1.5)
        t = threading.Thread(target=monitor, daemon=True)
        t.start()

    def _create_notebook(self):
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        self.manual_panel = ManualScanPanel(self.notebook, self.scanner_engine)
        self.notebook.add(self.manual_panel.frame, text="扫描主控")
        self.results_panel = ResultsPanel(self.notebook)
        self.notebook.add(self.results_panel.frame, text="扫描结果")
        self.settings_panel = SettingsPanel(self.notebook)
        self.notebook.add(self.settings_panel.frame, text="系统设置")

    def _setup_protocol(self):
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _on_close(self):
        self.scanner_engine.stop()
        self.root.destroy()

    def _show_about(self):
        from tkinter import messagebox
        messagebox.showinfo("关于", "SQLiScope\nWeb漏洞扫描器\n支持 SQL注入检测（报错注入 + 布尔盲注）")

    def run(self):
        self.root.mainloop()