from datetime import datetime, date
from core.utils.CommonLog import CommonLog
import threading


class ResultStore:
    def __init__(self):
        self.logger = CommonLog("ResultStore").getlog()
        self._sql_bool = []
        self._sql_error = []
        self._lock_bool = threading.Lock()
        self._lock_error = threading.Lock()

    def save_sql_bool(self, host, first_req, first_resp, bool_true_req, bool_true_resp,
                      bool_false_req=None, bool_false_resp=None, payload="", risk=0):
        with self._lock_bool:
            self._sql_bool.append({
                "host": host, "first_req": first_req, "first_resp": first_resp,
                "bool_true_req": bool_true_req, "bool_true_resp": bool_true_resp,
                "bool_false_req": bool_false_req, "bool_false_resp": bool_false_resp,
                "payload": payload, "risk": risk, "create_time": datetime.now(),
            })
        self.logger.info(f"[SQL Bool] 记录发现: {host} risk={risk}")

    def save_sql_error(self, request_data, response, host, dbms):
        with self._lock_error:
            self._sql_error.append({
                "request_data": request_data, "response": response,
                "host": host, "dbms": dbms, "create_time": datetime.now(),
            })
        self.logger.info(f"[SQL Error] 记录发现: {host} dbms={dbms}")

    def get_today_sql_bool(self):
        with self._lock_bool:
            today = date.today()
            return [i for i in self._sql_bool if i["create_time"].date() == today]

    def get_today_sql_error(self):
        with self._lock_error:
            today = date.today()
            return [i for i in self._sql_error if i["create_time"].date() == today]

    def has_unreported(self):
        return bool(self._sql_bool or self._sql_error)

    def get_all_findings(self):
        results = []
        with self._lock_bool:
            for item in self._sql_bool:
                results.append({"type": "SQL Bool", "host": item["host"],
                                "risk": "确认" if item["risk"] == 1 else "疑似",
                                "time": item["create_time"].strftime("%Y-%m-%d %H:%M:%S")})
        with self._lock_error:
            for item in self._sql_error:
                results.append({"type": "SQL Error", "host": item["host"],
                                "dbms": item["dbms"],
                                "time": item["create_time"].strftime("%Y-%m-%d %H:%M:%S")})
        return results


store = ResultStore()