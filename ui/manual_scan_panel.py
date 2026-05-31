import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import threading
import time
from core.request_parser import build_from_raw_http


class ManualScanPanel:
    def __init__(self, parent, scanner_engine):
        self.scanner_engine = scanner_engine
        self.frame = ttk.Frame(parent)
        self._build_ui()

    def _build_ui(self):
        # === 顶部控制栏 ===
        ctrl_frame = ttk.Frame(self.frame)
        ctrl_frame.pack(fill=tk.X, padx=10, pady=(10, 5))

        self.control_btn = ttk.Button(ctrl_frame, text="⏹ 停止引擎", command=self._toggle_engine, width=14)
        self.control_btn.pack(side=tk.LEFT, padx=5)

        ttk.Separator(ctrl_frame, orient=tk.VERTICAL).pack(side=tk.LEFT, fill=tk.Y, padx=10)

        self.engine_indicator = ttk.Label(ctrl_frame, text="●", foreground="green", font=("", 12))
        self.engine_indicator.pack(side=tk.LEFT, padx=(0, 2))
        self.engine_status_label = ttk.Label(ctrl_frame, text="引擎运行中", foreground="green")
        self.engine_status_label.pack(side=tk.LEFT, padx=5)

        # === Grid 容器 70/30 ===
        container = ttk.Frame(self.frame)
        container.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        container.grid_rowconfigure(0, weight=7)
        container.grid_rowconfigure(1, weight=3)
        container.grid_columnconfigure(0, weight=1)

        # === 输入区 (70%) ===
        input_frame = ttk.LabelFrame(container, text="HTTP请求包", padding=5)
        input_frame.grid(row=0, column=0, sticky="nsew", pady=(0, 5))

        hint = ttk.Label(input_frame, text="粘贴原始HTTP请求包（支持 GET/POST/JSON），Ctrl+Enter 提交",
                         foreground="#888", font=("", 9))
        hint.pack(anchor=tk.W, padx=5, pady=(0, 3))

        self.raw_text = scrolledtext.ScrolledText(input_frame, height=8, font=("Consolas", 10), wrap=tk.NONE)
        self.raw_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=(0, 5))
        h_scroll = ttk.Scrollbar(input_frame, orient=tk.HORIZONTAL, command=self.raw_text.xview)
        h_scroll.pack(fill=tk.X, padx=5)
        self.raw_text.configure(xscrollcommand=h_scroll.set)
        self.raw_text.bind("<Control-Return>", lambda e: self._submit_scan())

        btn_frame = ttk.Frame(input_frame)
        btn_frame.pack(fill=tk.X, padx=5, pady=5)
        self.submit_btn = ttk.Button(btn_frame, text="提交扫描", command=self._submit_scan)
        self.submit_btn.pack(side=tk.LEFT, padx=(0, 5))
        ttk.Button(btn_frame, text="清空", command=self._clear_input).pack(side=tk.LEFT, padx=5)
        self.submit_status = ttk.Label(btn_frame, text="", foreground="green")
        self.submit_status.pack(side=tk.RIGHT, padx=5)

        # === 日志区 (30%) ===
        log_frame = ttk.LabelFrame(container, text="扫描日志", padding=5)
        log_frame.grid(row=1, column=0, sticky="nsew")

        log_top = ttk.Frame(log_frame)
        log_top.pack(fill=tk.X)
        self.log_count_var = tk.StringVar(value="共 0 条")
        ttk.Label(log_top, textvariable=self.log_count_var, foreground="#666").pack(side=tk.LEFT, padx=5)
        ttk.Button(log_top, text="清空", command=self._clear_log).pack(side=tk.RIGHT, padx=5)

        self.log_text = scrolledtext.ScrolledText(log_frame, height=4, state=tk.DISABLED, font=("Consolas", 9))
        self.log_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=(5, 5))
        self.scanner_engine.scan_log_callback = self._add_log
        self._log_count = 0

    def _toggle_engine(self):
        stats = self.scanner_engine.get_stats()
        if stats["running"]:
            self.scanner_engine.stop()
            self.control_btn.config(text="▶ 启动引擎")
            self.engine_indicator.config(foreground="red")
            self.engine_status_label.config(text="引擎已停止", foreground="red")
            self._add_log("扫描引擎已停止")
        else:
            self.scanner_engine.start()
            self.control_btn.config(text="⏹ 停止引擎")
            self.engine_indicator.config(foreground="green")
            self.engine_status_label.config(text="引擎运行中", foreground="green")
            self._add_log("扫描引擎已启动")

    def _submit_scan(self):
        raw = self.raw_text.get("1.0", tk.END).strip()
        if not raw:
            messagebox.showwarning("提示", "请先粘贴原始HTTP请求包")
            return
        engine_running = self.scanner_engine.get_stats()["running"]
        if not engine_running:
            self.scanner_engine.start()
            self.control_btn.config(text="⏹ 停止引擎")
            self.engine_indicator.config(foreground="green")
            self.engine_status_label.config(text="引擎运行中", foreground="green")
            self._add_log("扫描引擎已自动启动")
            time.sleep(0.3)
        req = build_from_raw_http(raw)
        if not req:
            messagebox.showerror("解析失败", "无法解析HTTP请求，请检查格式是否正确\n\n"
                                "示例:\nGET /path?key=val HTTP/1.1\nHost: example.com\n")
            return
        self.scanner_engine.submit_request(req)
        self.submit_status.config(text=f"已提交: {req['method']} {req['full_url']}")
        self._add_log(f"已提交扫描任务: {req['method']} {req['full_url']}")
        self.raw_text.delete("1.0", tk.END)

    def _add_log(self, msg):
        timestamp = time.strftime("%H:%M:%S")
        self.log_text.config(state=tk.NORMAL)
        self.log_text.insert(tk.END, f"[{timestamp}] {msg}\n")
        self.log_text.see(tk.END)
        self._log_count += 1
        self.log_count_var.set(f"共 {self._log_count} 条")
        self.log_text.config(state=tk.DISABLED)

    def _clear_log(self):
        self.log_text.config(state=tk.NORMAL)
        self.log_text.delete("1.0", tk.END)
        self._log_count = 0
        self.log_count_var.set("共 0 条")
        self.log_text.config(state=tk.DISABLED)

    def _clear_input(self):
        self.raw_text.delete("1.0", tk.END)
        self.submit_status.config(text="")
