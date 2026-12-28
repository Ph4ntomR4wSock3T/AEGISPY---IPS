aegispy/
├── config/
│   └── nftables/
│       ├── aegispy.nft       # le fichier de configuration du parefeu
|   |--- sudoers/
|       |-- aegispyrnd        # les commandes privilegies que notre utilisatuers peut executer en tant que root
|── core/
|   |-- init__.py
│   ├── sniffer.py            # Capture réseau avec Scapy (Producteur)
│   ├── analyzer.py           # Logique de détection et fenêtres glissantes (Consommateur)
│   |-- logger.py             # Formatage et écriture des alertes dans /var/log/aegispy.log
|   |-- shared.py             # permet de creer la file pour qu'on puisse les reutiliser dans sniffer,analyzer
|   |-- detection.py          # qui permet de verifier si on a un scan(tcp,udp),flooding(icmp,tcp_syn) 
|   |-- ban_manager.py        # permet d'ajouter l'ip passer au blacklist de notre firewall
├── systemd/
│   └── aegispy.service       # Fichier pour lancer l'IPS en arrière-plan sous Linux
├── main.py                   # Point d'entrée qui lance les threads et charge la config
|-- install.sh                # Script d'installation du system AEGISPY
├── requirements.txt          # Dépendances (scapy, pyyaml, etc.)
└── README.md                 # Documentation du projet
