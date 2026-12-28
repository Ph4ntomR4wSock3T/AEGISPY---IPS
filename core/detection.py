import time
tcp_scans = {}
WINDOW = 10
MAX_PORTS = 20
def tcp_scan(ip_src,port_dst,flags):
	if not (flags & 0x02) or (flags & 0x10):
		return False
	now = time.monotonic()
	if ip_src not in tcp_scans :
		tcp_scans[ip_src] = {}
	tcp_scans[ip_src] = {port:timestamp for port,timestamp in tcp_scans[ip_src].items() if now-timestamp <=WINDOW}
	if port_dst not in tcp_scans[ip_src] :
		tcp_scans[ip_src][port_dst] = now
	if len(tcp_scans[ip_src]) >= MAX_PORTS :
		return True
	return False




udp_scans = {}
udp_flows = {}
udp_flows_timeout=15
def udp_scan(ip_src,ip_dst,port_src,port_dst,direction):
	now = time.monotonic()
	expire = [flow for flow,timestamp in udp_flows.items() if now-timestamp > udp_flows_timeout]
	for flow in expire :
		del udp_flows[flow]

	if ip_src not in udp_scans :
		udp_scans[ip_src] = {}
	udp_scans[ip_src] = {port:timestamp for port,timestamp in udp_scans[ip_src].items() if now-timestamp <=WINDOW}
	if direction == "out":
		flow = (ip_src,ip_dst,port_src,port_dst)
		udp_flows[flow] = now
		return False
	if direction == "in":
		flow = (ip_dst,ip_src,port_dst,port_src)
		if flow in udp_flows:
			#del udp_flows[flow]
			return False
	if port_dst not in udp_scans[ip_src]:
		udp_scans[ip_src][port_dst] = now
	if len(udp_scans[ip_src]) >= MAX_PORTS :
		return True
	return False





MAX_ICMP=100
def icmp_flood(ip_src,icmp_type):
	if icmp_type != 8 :
		return False
	now = time.monotonic()
	if ip_src not in icmp_floods:
		icmp_floods[ip_src] = []
	icmp_floods[ip_src] = [timestamp for timestamp in icmp_floods[ip_src] if now-timestamp <= WINDOW]
	icmp_floods[ip_src].append(now)
	if len(icmp_floods[ip_src]) >= MAX_ICMP:
		return True
	return False

MAX_TCP_FLOOD = 30
tcp_syn_floods = {}
def tcp_syn_flood(ip_src,port_dst,flags):
	if not (flags & 0x02) or (flags & 0x10):
		return False
	now = time.monotonic()
	if ip_src not in tcp_syn_floods:
		tcp_syn_floods[ip_src] = {}
	for port in list(tcp_syn_floods[ip_src]):
		if now - tcp_syn_floods[ip_src][port]["timestamp"] > WINDOW:
			del tcp_syn_floods[ip_src][port]
	if port_dst not in tcp_syn_floods[ip_src]:
		tcp_syn_floods[ip_src][port_dst] = {
			"timestamp" : now,
			"count" : 1
		}
	else :
		tcp_syn_floods[ip_src][port_dst]["count"] += 1
	if tcp_syn_floods[ip_src][port_dst]["count"] >= MAX_TCP_FLOOD :
		return True
	return False
