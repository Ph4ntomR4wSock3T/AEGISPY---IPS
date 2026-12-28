import subprocess
from core.logger import logger

def ban_manager(ip_src):
	try:
		result = subprocess.run(["sudo","nft","add","element","inet","aegispy_firewall","blacklist_4","{",ip_src,"}"],capture_output=True,text=True)
		if result.returncode == 0:
			logger.critical(f"IP BANNIE {ip_src}")
			return True
		logger.error(f"ECHEC DE BANISSEMENT {ip_src} : {result.stderr.strip()}")
		return False
	except TimeoutExpired:
		logger.error("TIMEOUT ECHEC BANISSEMNT {ip_src}")
		return False
	except OSError:
		logger.error("ERREUR SYSTEM ECHEC BANISSEMENT {ip_src}")
		return False

# ban_manager("192.168.1.5") debug
