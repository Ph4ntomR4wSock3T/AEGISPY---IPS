from queue import Queue
import threading

stop_event = threading.Event()

MAX_PACKET = 10000

list_packet = Queue(maxsize=MAX_PACKET)
