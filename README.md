# AEGISPY  : NETWORK INTRUSION PENETRATION SYSTEM

**AEGISPY** est un système de prévention des intrusions réseau (IPS) développé en Python. Il surveille le trafic réseau en temps réel, analyse les paquets et détecte les comportements suspects afin de protéger le système contre certaines activités malveillantes.
<br><br>

!['image'](IMAGES/lancement.png)
<br><br>

## Fonctionnalités

- Capture et analyse du trafic réseau avec Scapy.
- Détection de scans TCP et UDP.
- Détection de floods TCP SYN et ICMP.
- Bannissement automatique des adresses IP suspectes.
- Intégration avec nftables pour le filtrage réseau.
- Gestion du service avec systemd.
- Journalisation des événements et des alertes.

## Architecture

- **Sniffer :** capture les paquets réseau.
- **Analyzer :** analyse les paquets capturés.
- **Detection :** identifie les comportements suspects.
- **Ban Manager :** gère les demandes de bannissement.
- **Logger :** centralise les journaux du système.

## Technologies

- Python
- Scapy
- Linux
- nftables
- systemd
- Bash

## Objectif

Fournir une solution légère et modulaire de surveillance et de prévention des intrusions réseau, tout en approfondissant les mécanismes de sécurité réseau et de gestion des privilèges sous Linux.

## DEPENDANCES

Seulement Scapy **python3 -m pip install scapy**

---

**Statut :** En développement.
<br><br>

# LANCEMENT :

```bash
sudo mkdir -p /opt/AEGISPY
sudo cp -r <chemin_src>/* /opt/AEGISPY
cd /opt/AEGISPY
sudo chmod +x install.sh
sudo ./install.sh
sudo systemctl start aegispy
```

---

# PRESENTATION :

## LOGGER

```python
formatter = logging.Formatter(" %(asctime)s  [%(levelname)s]   %(name)s  :  %(message)s ")
```

**Fonctionnement :**
* **Cette methode Formatter** nous permet de definir la fonc dont l'affichage sera faite
* **asctime :** date - heure
* **levelname :**
  * DEBUG (10)
  * INFO (20)
  * WARNING (30)
  * ERROR (40)
  * CRITICAL (50)
  * comme ca pour limiter l'affichage sur le terminal on peut affecte un level comme WARNING au console avec setLevel et les logs DEBUG vu qu'il peuvent enregistrer tout .
* **name :** le nom recupere avec getLogger
* **message :** le message a afficher ca peut etre les packets captures,des messages d'erreurs .

<br><br>

---

## SNIFFER

```python
if stop_event.is_set():
    return
try:
    list_packet.put_nowait(packet)
except Full:
    logger.warning("Queue pleine, paquet ignore")
```

**Fonctionnement :**
* **stop_event.is_set() :** verifie si l'evenement d'arret a ete declenche (le declenchement se produira au demande d'interrompte le programme signal.SIGINT ou signal.SIGTERM -> voir main.py
* **put_nowait :** permet de charger direct le packet dans la Queue
* **except Full :** on leve une exception pour verifier la Queue est pleine et anoncer un packet ignore

<br><br>
!['image'](IMAGES/capture.png)<br><br>

---

## DETECTION

```python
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
```

**Fonctionnement :**
* **Verification SYN et temps monotone :** la pour reperer les scans tcp on verifie si le flag est de type 'SYN'. on recupere la valeur du temps montone
* **Comprehension des dictionnaires :** si l'ip source n'a jamais ete enregistre dans le dictionnaire on l'ajoute , et on utilise la Comprehension des dictionnaires pour mettre a jour le dictionnaire (comment ca marche imaginons 192.168.1.5 = {22 : 156,80 : 190} dans le dictionnaire tcp_scans on parcours le port et le timestamp en recuperant les valeurs ex port :22 ,timestamp :156 on fait une verification si le temps monotone recupere soustrait au timestamp est inferieur a notre fenetre autorise 10 secondes ces valeurs sont toujours garde dans le dictionnaire sinon elle seront efface comme ca on evite d'avoir de gros dictionnaire ) .
* **Seuil MAX_PORTS :** si le nombre de port est superieur a 20 pour un seul IP on suppose un SCAN de port et cette IP est directement envoyer a ban_manager par analyzer.

<br><br>

!['image'](IMAGES/capture2.png)<br>
        **BANISSEMENT**
<br><br>

---

## ANALYZER

```python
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
```

**Fonctionnement :**
* On recupere les infos necessaire sur le packet les IP src,dst sur le protocole IP ,la on verife tcp_scan et tcp_syn_flood qui retourne un boolean si l'ip est considere comme malveillant ensuite on appelle gerer_banissement

<br><br>

---

## GERER_BANISSEMENT

```python
def gerer_banissement(ip_src):
    now = time.monotonic()
    expiration = ip_bannie.get(ip_src)
    if expiration is not None:
        if now < expiration:
            return
        del ip_bannie[ip_src]
    if ban_manager(ip_src):
        ip_bannie[ip_src] = now + bannie_duration
```

**Fonctionnement :**
* on verifie d'abord si l'expiration est toujours inferieur au temps monotone si non on fait rien si oui on supprime l'ip de la liste , si l'ip continue un comportement suspect ban_manager sera appelle meme apres son expiration.

<br><br>

---

## BAN_MANAGER

```python
try:
    result = subprocess.run(["sudo","nft","add","element","inet","aegispy_firewall","blacklist_4","{",ip_src,"}"],capture_output=True,text=True)
    if result.returncode == 0:
        logger.critical(f"IP BANNIE {ip_src}")
        return True
    logger.error(f"ECHEC DE BANISSEMENT {ip_src} : {result.stderr.strip()}")
    return False
```

**Fonctionnement :**
* ici on utilise subprocess avec sudo pour permettre a l'utilisateur aegispy d'executer ce commande on ajoute avec add element inet la table et ensuite le set on verifie si la commande a resussi pour ensuite afficher l'info.

<br><br>

---

## AEGISPY_SERVICE

```ini
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW CAP_SETUID CAP_SETGID CAP_NET_ADMIN CAP_AUDIT_WRITE
```

| Capacite | Fonction |
| :--- | :--- |
| CAP_NET_RAW | Capture paquet reseau |
| CAP_SETUID | Modifier identite utilisateur |
| CAP_SETGID | Modifier identite groupe |
| CAP_NET_ADMIN | Administrer configuration reseau |
| CAP_AUDIT_WRITE | Ecrire journaux audit |

<br><br>

#### la on s'assure que l'utilisateur a que les permissions necessaire

---

## AEGISPY SUDOERS

```bash
cat aegispyrnd
aegispy ALL=(root) NOPASSWD : /usr/sbin/nft add element inet aegispy_firewall blacklist_4 *,/usr/sbin/nft list table inet aegispy_firewall
```

**Fonctionnement :**
* Cette regle permet l'utilisateur d'ajouter des IP a sa blacklist sans lui accorder un acces general a root.

---

## AEGISPY FIREWALL

```nft
destroy table inet aegispy_firewall

table inet aegispy_firewall{
        set blacklist_4{
                type ipv4_addr;
                flags timeout;
                timeout 10m;
                size 65536;
        }
        set blacklist_6{
                type ipv6_addr;
                flags timeout;
                timeout 10m;
                size 65536;
        }
        chain aegispy_chain_input{
                # on utilise priority 10 pour nos chain pour se placer apres la plupart des chain classiques d'ufw
                type filter hook input priority 10;
                policy accept;
                iifname "lo" accept;
                ip saddr @blacklist_4 drop;
                ip6 saddr @blacklist_6 drop;
                ct state invalid drop;
                ct state established,related accept;
                tcp dport 22 ct state new meter limite_ssh{ip saddr timeout 1m limit rate over 3/minute} counter log prefix "AEGISPY IPV4 SSH LIMIT :" drop;
                tcp dport 22 ct state new meter lmite_sshv6{ip6 saddr timeout 1m limit rate over 3/minute} counter log prefix "AEGISPY IPV6 SSH LIMIT :" drop;
        }
        chain aegispy_chain_forward{
                type filter hook forward priority 10;
                ip saddr @blacklist_4 drop;
                ip6 saddr @blacklist_6 drop;
        }
}
```

**Fonctionnement :**
* **Table et Sets :** on detruit la table s'il existe sans retourner d'erreur,ensuite on declare un set pour contenir les ipv4 un autre les ipv6 blackliste avec un timeout et un taille defini, (table inet) - > pour englober ipv4 comme ipv6.
* **Chain input :** on creer un chain : type filter(indique qu'il sert a accepter ou bloquer des packets) hook input (uniquement le traffic entrant).
* **priority 10 :** on veut se placer apres les firewall du system comme ceux de ufw ou docker qui ont generallement des priorite allant de (-300 a 0) plus la valeur est petite tot cette chain sera verifie avant les autres (-300 , 300).
* **policy accept :** tout ce qui n'est bloque par les regles suivants sont acceptes.
* **iifname lo accept :** on autorise tout le traffic interne .
* **ip saddr @blacklist_4 drop :** bloque silencieusement tout packet dont l'ip source se trouve dans le blacklist.
* **ct state invalid drop :** rejette le spacket corrompus
* **ct state established,related accept :** autorise les packets appartenant a une connexion etablie
* **tcp dport 22 ct ..... :** si un IP tente plus de 3 connexion par minute elle sera memorise ,l'venement est compte par counter a ajouter au log avec le prefix : AEGISPY IPV4 SSH LIMIT.
* **le chain forward :** les packets qui traverse notre machine pour destination un conteneur ou juste notre machine serve de routeur si l'ip est dans le blacklist le packet est bloque.

<br><br>

!['image'](IMAGES/capture1.png)
<br><br>

---

## INSTALLATION :

**Fonctionnement :**
* Verifier si le script est excuter par root .
* si l'utilisateur n'est pas creer il sera creer /usr/sbin/nologin : supprime le shell interactif .
* on installe les fichier sudoers et nftables dans leur rerpertoire avec les permissions necessaire .
* nft -c -f : permet de verifier si les syntaxes sont bon et nft -f charger le fichier .

---

#### COMMANDES POUR GERER NFTABLES :

* **TOUT LE PARE FEU  :** `nft list ruleset`
* **POUR UN TABLE     :** `nft list table inet <nom_table>`
* **POUR UN SET       :** `nft list set inet <nom_table> <nom_set>`
* **AJOUTER UN IP     :** `nft add element inet <nom_table> <nom_set> { <valeur> }`
* **SUPPRIMER         :** `nft delete element inet <nom_table> <nom_set> { <valeur> }`
* **AJOUTER UNE REGLE :** `nft add rule inet <nom_table> <nom_chaine> tcp dport 80 accept`
* **INSERER UNE REGLE :** `nft insert rule inet <nom_table> <nom_chaine> ip saddr 1.2.3.4 drop`
* **SUPPRIMER UN TABLE:** `nft delete table inet <nom_table>`
