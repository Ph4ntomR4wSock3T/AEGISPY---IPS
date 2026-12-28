from core.detection import tcp_scan, tcp_syn_flood, udp_scan, icmp_flood
from core.ban_manager import ban_manager
from core.logger import logger
from core.shared import stop_event, list_packet
from scapy.all import IP, TCP, UDP, ICMP, conf, get_if_addr ,DNS
from queue import Empty
import time


ip_bannie = {}
bannie_duration = 600

def gerer_banissement(ip_src):
    now = time.monotonic()
    expiration = ip_bannie.get(ip_src)
    if expiration is not None:
        if now < expiration:
            return
        del ip_bannie[ip_src]
    if ban_manager(ip_src):
        ip_bannie[ip_src] = now + bannie_duration


def analyzer():
    logger.info("[+] STARTING ANALYZER")
    mon_ip = get_if_addr(conf.iface)
    logger.info(f"[+] LOCAL IP : {mon_ip}")
    while not stop_event.is_set():
        try:
            packet = list_packet.get(timeout=1)
        except Empty:
            continue
        try:
            if IP not in packet:
                continue
            #if packet[IP].dst != mon_ip: pour que udp_scans fonctionne normalement on doit reperer les packet entrant et sortant
                #continue
            ip_src = packet[IP].src
            ip_dst = packet[IP].dst
            if ip_src == mon_ip:
                direction = "out"
            elif ip_dst == mon_ip:
                direction = "in"
            else:
                continue
            protocol = packet[IP].proto
            taille = packet[IP].len
            id_packet = packet[IP].id
            #logger.info(f"SRC : {ip_src} DST : {ip_dst} PROTOCOL : {protocol} LEN : {taille}  ID : {id_packet} ")

            if TCP in packet and direction == "in":
                port_dst = packet[TCP].dport
                port_src = packet[TCP].sport
                sequence = packet[TCP].seq
                flags = packet[TCP].flags

                logger.info(f"TCP {ip_src}:{port_src}  ->  {ip_dst}:{port_dst}  FLAGS = {flags}  IP_ID = {id_packet}  N_SEQUENCE = {sequence}   LEN={taille}")
                scan = tcp_scan(ip_src, port_dst, flags)
                flood = tcp_syn_flood(ip_src, port_dst, flags)
                if scan or flood:
                    gerer_banissement(ip_src)

            elif UDP in packet:
                port_src = packet[UDP].sport
                port_dst = packet[UDP].dport
              
                if DNS in packet:
                    logger.info(f"DNS {ip_src}:{port_src}  ->  {ip_dst}:{port_dst}  ID = {packet[DNS].id} QR : {packet[DNS].qr} QUESTION = {packet[DNS].qd.qname if packet[DNS].qd else 'Aucune'}")    		
                else:
                    logger.info(f"UDP   {ip_src}:{port_src}  ->  {ip_dst}:{port_dst}   IP_ID = {id_packet}   LEN = {taille}   DIRECTION : {direction}")
                    #(debogage) direction a supprime 
                resultat = udp_scan(ip_src, ip_dst, port_src, port_dst, direction)
                if direction == "in" and resultat:
                    #pass
                    gerer_banissement(ip_src)

            elif ICMP in packet and direction == "in":
                icmp_type = packet[ICMP].type
                icmp_code = packet[ICMP].code
                icmp_id = packet[ICMP].id if hasattr(packet[ICMP], "id") else "-"
                logger.info(f"ICMP {ip_src}  ->  {ip_dst}  TYPE = {icmp_type}   CODE = {icmp_code}   ID = {icmp_id}   IP_ID {id_packet}   LEN = {taille} ")
                if icmp_flood(ip_src, icmp_type):
                    gerer_banissement(ip_src)
        except Exception:
            logger.exception("[-] erreur au moment de l'analyse du packrt")
        finally:
            list_packet.task_done()

    logger.info("[+] fin d'analyser")
