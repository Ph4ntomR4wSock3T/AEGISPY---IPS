import logging
from logging.handlers import RotatingFileHandler
import os

logger = logging.getLogger("AEGISPY")

formatter = logging.Formatter(" %(asctime)s  [%(levelname)s]   %(name)s  :  %(message)s ")

affiche_terminal = logging.StreamHandler()

log_dir = "/var/log/aegispy"

os.makedirs(log_dir,exist_ok=True)

in_file = RotatingFileHandler(f"{log_dir}/log.txt",maxBytes=5*1024*1024,backupCount=3,encoding="utf-8")

affiche_terminal.setFormatter(formatter)

in_file.setFormatter(formatter)

logger.addHandler(affiche_terminal)

logger.addHandler(in_file)

logger.setLevel(logging.DEBUG)

in_file.setLevel(logging.DEBUG)

affiche_terminal.setLevel(logging.WARNING)
