import threading
import queue
import copy
from core.utils.HttpWappalyzer import HttpWappalyzer
from core.conf.settings import Config
from core.plugins.sql_error import SQLError
from core.plugins.sql_bool import SQLBool
from core.utils.diffpage_score import Diffpage_score
from core.utils.CommonLog import CommonLog


class ScannerEngine:
    def __init__(self, worker_count=5):
        self.logger = CommonLog("ScannerEngine").getlog()
        self.queue = queue.Queue()
        self.worker_count = worker_count
        self.running = False
        self.workers = []
        self.http_wapper = HttpWappalyzer()
        self.model = Diffpage_score()
        self.scanned_count = 0
        self.queue_size_callback = None
        self.scan_log_callback = None

    def start(self):
        self.running = True
        self.logger.info(f"扫描引擎启动，工作线程数: {self.worker_count}")
        for i in range(self.worker_count):
            t = threading.Thread(target=self._worker_loop, args=(i,), daemon=True)
            t.start()
            self.workers.append(t)

    def stop(self):
        self.running = False
        self.logger.info("扫描引擎已停止")

    def submit_request(self, request_dict):
        self.queue.put(copy.deepcopy(request_dict))
        self._update_queue_size()

    def submit_batch(self, request_list):
        for req in request_list:
            self.queue.put(copy.deepcopy(req))
        self._update_queue_size()

    def _update_queue_size(self):
        if self.queue_size_callback:
            self.queue_size_callback(self.queue.qsize())

    def _worker_loop(self, worker_id):
        while self.running:
            try:
                data = self.queue.get(timeout=1)
                self._log(f"Worker-{worker_id} 开始处理: {data.get('full_url', '')}")
                self._scan_vul(data)
                self.scanned_count += 1
                self._update_queue_size()
            except queue.Empty:
                continue
            except Exception as e:
                self.logger.exception(f"Worker-{worker_id} 异常: {e}")

    def _scan_vul(self, data):
        host = data.get("host", "")
        black_hosts = Config.get_instance().get("app.BLACK_HOSTS", "").split("|")
        if host in black_hosts:
            self._log(f"黑名单host跳过: {host}")
            return
        try:
            sql = SQLError(self.http_wapper)
            sql.scan(copy.deepcopy(data))
        except Exception as e:
            self._log(f"SQL Error扫描错误: {e}")
        try:
            content_type = data.get("content_type", 1)
            sqlbool = SQLBool(self.http_wapper, self.model, content_type)
            sqlbool.scan(copy.deepcopy(data))
        except Exception as e:
            self._log(f"SQL Bool扫描错误: {e}")

    def _log(self, msg):
        self.logger.info(msg)
        if self.scan_log_callback:
            self.scan_log_callback(msg)

    def get_stats(self):
        return {
            "queue_size": self.queue.qsize(),
            "scanned_count": self.scanned_count,
            "worker_count": self.worker_count,
            "running": self.running,
        }