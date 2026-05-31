import tkinter as tk
from tkinter import ttk, scrolledtext
import os
import threading
import time
from core.store import store


class ResultsPanel:
    def __init__(self, parent):
        self.frame = ttk.Frame(parent)
        self._build_ui()
        self._start_auto_refresh()

    def _build_ui(self):
        top_frame = ttk.Frame(self.frame)
        top_frame.pack(fill=tk.X, padx=10, pady=10)
        ttk.Button(top_frame, text="刷新结果", command=self._refresh).pack(side=tk.LEFT, padx=5)
        ttk.Button(top_frame, text="打开报告文件夹", command=self._open_reports_folder).pack(side=tk.LEFT, padx=5)
        self.count_label = ttk.Label(top_frame, text="共发现 0 个安全问题", foreground="#666", font=("", 9, "bold"))
        self.count_label.pack(side=tk.LEFT, padx=20)
        list_frame = ttk.LabelFrame(self.frame, text="扫描结果与报告", padding=10)
        list_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        list_frame.grid_columnconfigure(0, weight=7)
        list_frame.grid_columnconfigure(1, weight=3)
        list_frame.grid_rowconfigure(0, weight=1)

        # === 左侧：结果树 (70%) ===
        tree_container = ttk.Frame(list_frame)
        tree_container.grid(row=0, column=0, sticky="nsew")
        columns = ("时间", "类型", "域名", "详情")
        self.tree = ttk.Treeview(tree_container, columns=columns, show="headings", height=10)
        self.tree.heading("时间", text="发现时间")
        self.tree.heading("类型", text="漏洞类型")
        self.tree.heading("域名", text="目标域名")
        self.tree.heading("详情", text="详情")
        self.tree.column("时间", width=160)
        self.tree.column("类型", width=120)
        self.tree.column("域名", width=300)
        self.tree.column("详情", width=200)
        tree_scroll = ttk.Scrollbar(tree_container, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=tree_scroll.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        tree_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        h_tree_scroll = ttk.Scrollbar(tree_container, orient=tk.HORIZONTAL, command=self.tree.xview)
        self.tree.configure(xscrollcommand=h_tree_scroll.set)
        h_tree_scroll.pack(side=tk.BOTTOM, fill=tk.X)

        # === 右侧：报告列表 (30%) ===
        report_panel = ttk.Frame(list_frame)
        report_panel.grid(row=0, column=1, sticky="nsew", padx=(10, 0))
        report_panel.grid_rowconfigure(1, weight=1)
        report_panel.grid_columnconfigure(0, weight=1)
        ttk.Button(report_panel, text="打开报告", command=self._open_report).grid(row=0, column=0, sticky=tk.EW, pady=(0, 5))
        self.report_listbox = tk.Listbox(report_panel, height=8, font=("Consolas", 9))
        self.report_listbox.grid(row=1, column=0, sticky="nsew")
        report_scroll = ttk.Scrollbar(report_panel, orient=tk.VERTICAL, command=self.report_listbox.yview)
        report_scroll.grid(row=1, column=1, sticky="ns")
        self.report_listbox.configure(yscrollcommand=report_scroll.set)
        self.report_listbox.bind("<Double-Button-1>", lambda e: self._open_report())
        self._refresh()

    def _get_reports_dir(self):
        return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "reports")

    def _refresh(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        findings = store.get_all_findings()
        self.count_label.config(text=f"共发现 {len(findings)} 个安全问题" if findings else "暂无发现")
        if not findings:
            self.tree.insert("", tk.END, values=("", "暂无发现", "", "扫描结果将在这里显示"))
        for f in findings:
            detail = f.get("risk") or f.get("dbms") or f.get("payload") or ""
            self.tree.insert("", tk.END, values=(f["time"], f["type"], f["host"], detail))
        self._refresh_reports()

    def _start_auto_refresh(self):
        def auto_refresh():
            last_count = -1
            while True:
                try:
                    findings = store.get_all_findings()
                    current = len(findings)
                    if current != last_count:
                        last_count = current
                        self.frame.after(0, self._refresh)
                except:
                    pass
                time.sleep(3)
        t = threading.Thread(target=auto_refresh, daemon=True)
        t.start()

    def _refresh_reports(self):
        self.report_listbox.delete(0, tk.END)
        reports_dir = self._get_reports_dir()
        if not os.path.exists(reports_dir):
            self.report_listbox.insert(tk.END, "暂无报告")
            return
        for f in sorted(os.listdir(reports_dir), reverse=True):
            if f.endswith(".html"):
                self.report_listbox.insert(tk.END, f)
        if not self.report_listbox.size():
            self.report_listbox.insert(tk.END, "暂无报告")

    def _open_reports_folder(self):
        reports_dir = self._get_reports_dir()
        if os.path.exists(reports_dir):
            os.startfile(reports_dir)

    def _open_report(self):
        selected = self.report_listbox.curselection()
        if not selected:
            return
        filename = self.report_listbox.get(selected[0])
        fpath = os.path.join(self._get_reports_dir(), filename)
        if os.path.exists(fpath):
            os.startfile(fpath)