SHARED : permet le partage de queue entre sniffer et analyzer comme ca on pourra eviter de creer un queue sur chaque fichier ce qui serait subtile.

SNIFFER : lance le sniff et ajoute les nouveaux packet capturer sur la queue sans deformer le format du packet

ANALYZER : permet d'analyser les packet dans le queue

LOGGER : gere l'affichage sur le terminal et l'enregistrement dans les logs .
	IL Y'A 5 LEVEL :
		- DEBUG : 10
		- INFO : 20
		- WARNING : 30
		- ERROR : 40
		- CRITICAL : 50
	le console affichera seulement les message du genre WARNING,ERROR,CRITICAL << console.setLevel(logging.WARNING) il accede au level superieur >>
	le fichier enregistrera tout de DEBUG a CRITICAL
	l'option maxBytes = 5mo et backupCount =3 permet si le fichier atteint 5 mo on creer un archiver logs.1.txt et on recommence avec un autre jusqu'a les 3 atteints .


