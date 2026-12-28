COPIER LE SERVICE DANS systemd

sudo cp /home/AEGISPY/systemd/aegispy.service /etc/systemd/system

RECHARGER SYSTEMD

sudo systemctl daemon-reload


ACTIVER LE DEMARRAGE

sudo systemctl enable aegispy

DEMARRER LE SERVICE

sudo systemctl start aegispy


4. Commandes de gestion
________________________________________________________________________________________________
Commande			|			Fonction				|
				|								|
systemctl start aegispy		|			Démarrer				|
				|								|
systemctl stop aegispy		|			Arrêter					|
				|								|
systemctl restart aegispy	|			Redémarrer				|
				|								|
systemctl status aegispy	|			État du service				|
				|								|
systemctl enable aegispy	|			Démarrage automatique			|
				|								|
systemctl disable aegispy       |			Desactiver le demarrage automatique	|
				|								|
________________________________|_______________________________________________________________|
