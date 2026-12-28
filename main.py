import threading
import signal
from core.sniffer import sniffer
from core.analyzer import analyzer
from core.shared import stop_event
from core.logger import logger

def arreter(signum,frame):
	logger.info("ARRET DEMANDER")
	stop_event.set()
def main():
	signal.signal(signal.SIGINT,arreter)
	signal.signal(signal.SIGTERM,arreter)
	logger.info("START AEGISPY")
	thread_sniffer = threading.Thread(target=sniffer,name="Sniffer")
	thread_analyzer = threading.Thread(target=analyzer,name="Analyzer")
	try:
		thread_sniffer.start()
		thread_analyzer.start()
		while thread_sniffer.is_alive() and thread_analyzer.is_alive() and not stop_event.is_set():
			thread_sniffer.join(timeout=1)
			thread_analyzer.join(timeout=1)
	except Exception:
		logger.exception("ERREUR DANS MAIN")
	finally:
		stop_event.set()
		if thread_sniffer.is_alive():
			thread_sniffer.join()
		if thread_analyzer.is_alive():
			thread_analyzer.join()

		logger.info("AEGISPY STOP")
if __name__ == "__main__":
	main()

