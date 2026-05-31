from core.utils.outputer import generate_html
from core.utils.timecalc import get_time
from core.store import store
from core.rules.rules_sqli import Get_sql_errors
from core.rules.enums import VulType
from core.utils.CommonLog import CommonLog
import copy

class SQLError(object):
    def __init__(self, wapper):
        self.wapper = wapper
        self.logger = CommonLog(__name__).getlog()
        self.vulType = VulType.SQLI_ERROR_BASE
        self.template_name = 'template_sql_error.html'
        self.sql_error = Get_sql_errors()
        self.error_sql_list = ['\'','"','%df\'']
        self.sql_index = []
        self.request_count = 0

    @get_time
    def scan(self,request_data):
        #first_request_data, first_req_raw = self.wapper.generate_request_for_first(request_data)
        #self.wapper.processRequest(first_request_data)
        self.logger.info('[*] SQL报错注入探测插件启动')
        flag = False
        for error_sql_str in self.error_sql_list:
            request_data_copy = copy.deepcopy(request_data)
            gen_list = self.wapper.generate_request_data_list(request_data_copy, error_sql_str, 1)
            for index, val in enumerate(gen_list):
                if index not in self.sql_index: # 判断是否是存在的index 下标，不是才探测。保证同一个参数如果有探测到sql之后，后面就不探测这个参数
                    resp = self.wapper.processRequest(val)
                    resp_raw = self.wapper.generateResponse(resp)
                    self.request_count += 1
                    for sql_regex, dbms_type in self.sql_error:
                        match = sql_regex.search(resp_raw)
                        if match:
                            flag = True
                            self.sql_index.append(index)  # 如果该请求包判断存在注入，就加入list，下次不探测这个index
                            self.logger.critical('[+] 发现SQL报错注入, {}'.format(match.group()))
                            store.save_sql_error(self.wapper.generateRequest(val), resp_raw, val['host'], dbms_type)
                            break

        if flag:
            self.fetch_sql()
        self.logger.info('[*] SQL注入探测完成, 共发送 {} 个请求'.format(self.request_count))


    def fetch_sql(self):
        raw_items = store.get_today_sql_error()
        items = [(item["create_time"], item["host"], item["dbms"], item["request_data"], item["response"]) for item in raw_items]
        self.logger.info('[+] #####正在生成SQL报错注入漏洞报告#####')
        generate_html(items, self.template_name, self.vulType)
        self.logger.info('[+] #####SQL报错注入漏洞报告生成完成#####')