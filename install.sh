#!/bin/bash
set -e


printf '\e[1;34m'
cat <<'EOF'
                 __   ____  ___  __  ____  ____  _  _
                /__\ (  __)/ __)(  )/ ___)(  _ \( \/ )
               /    \ ) _)( (_ \ )( \___ \ ) __/ )  /
               \_/\_/(____)\___/(__)(____/(__)  (__/

		NETWORK INTRUSION PREVENTION SYSTEM (v1)

						      P4ntomR4wSock3T
EOF
printf '\e[0m'




green="\033[1;32m"
end="\033[0m"
yellow="\033[1;33m"

if [[ "$EUID" -ne 0 ]];then
	echo -e "${yellow} [*] Veullez executer ce script en tant que root ${end}"
	exit 1
fi
user="aegispy"
chemin_sudoers="config/sudoers/aegispyrnd"
chemin_sudoers_dest="/etc/sudoers.d/aegispyrnd"

chemin_nftables="config/nftables/aegispy.nft"
chemin_nftables_dest="/etc/nftables.d/aegispy.nft"

include_comm='include "/etc/nftables.d/*.nft"'

if ! id "$user" &>/dev/null;then
	useradd --system --no-create-home --shell /usr/sbin/nologin "$user"
	echo -e "${green} [+] Utilisateur creer ${end}"
else
	echo "utilisateur deja creer"
fi

install -o root -g root -m 0440 "$chemin_sudoers" "$chemin_sudoers_dest"
visudo -cf "$chemin_sudoers_dest"

install -d -o root -g root -m 0755 "/etc/nftables.d"
install -o root -g root -m 0644 "$chemin_nftables" "$chemin_nftables_dest"

if ! grep -Fqx "$include_comm" "/etc/nftables.conf" ;then
	echo "$include_comm" >> /etc/nftables.conf
else
	echo "Include deja ajoute"
fi

nft -c -f /etc/nftables.conf

echo -e "${green} [+] CONFIG SUDOERS NFTABLES TERMINER ${end}"

install -o root -g root -m 0644 systemd/aegispy.service /etc/systemd/system/aegispy.service

install -d -o aegispy -g aegispy -m 0755 /var/log/aegispy

systemctl daemon-reload

systemctl enable aegispy

#systemctl start aegispy
