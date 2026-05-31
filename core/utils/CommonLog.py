import logging
import time
import os


class CommonLog(object):
    def __init__(self, logger=None):
        self.logger = logging.getLogger(logger)
        self.logger.setLevel(logging.DEBUG)
        self.log_time = time.strftime("%Y_%m_%d")
        file_dir = os.path.join(os.path.dirname(__file__), '../../logs')
        if not os.path.exists(file_dir):
            os.mkdir(file_dir)
        self.log_name = os.path.join(os.path.dirname(__file__), '../../logs', self.log_time + '.log')

        if not self.logger.handlers:
            fh = logging.FileHandler(self.log_name, 'a', encoding='utf-8')
            fh.setLevel(logging.INFO)

            formatter = logging.Formatter('[%(asctime)s] %(filename)s->%(funcName)s line:%(lineno)d [%(levelname)s] %(message)s')
            fh.setFormatter(formatter)

            self.logger.addHandler(fh)
            fh.close()

    def getlog(self):
        return self.logger