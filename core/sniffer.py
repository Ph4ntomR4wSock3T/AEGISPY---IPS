from core.logger import logger
from core.shared import stop_event, list_packet
from scapy.all import sniff,conf
from queue import Full

INTERFACE = conf.iface

def packet_call(packet):
    if stop_event.is_set():
        return
    try:
        list_packet.put_nowait(packet)
    except Full:
        logger.warning("Queue pleine, paquet ignore")


def sniffer():
    logger.info("STARTING SNIFFER ...")

    try:
        while not stop_event.is_set():
            sniff(iface=INTERFACE, prn=packet_call, store=False, timeout=1)

    except Exception:
        logger.exception("SNIFFER ERROR")

    finally:
        logger.info("ARRET SNIFFING")
