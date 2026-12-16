<p align="center"><img src="assets/logo.png" alt="Tavern"></p>

# Tavern

Messagerie **asynchrone**, **chiffrée de bout en bout** et **sans serveur**, écrite en Rust.

## Principe

Pas de serveur : chaque personne a son **service onion** Tor, dont l'adresse se calcule à partir
de sa clé publique. Les messages, déjà chiffrés de bout en bout dans des enveloppes de taille
fixe, vont directement d'un ordinateur à l'autre à travers Tor. Un message pour un contact hors
ligne attend, chiffré, sur l'ordinateur de l'expéditeur, et part dès que les deux sont en ligne.
Aucune enveloppe ne désigne son destinataire ni son expéditeur.

## Ce qui est implémenté (v0.17)

| Brique | Choix |
|---|---|
| Premier contact | **Poignée de main hybride X25519 + ML-KEM-768** (inspirée de PQXDH) sur une prekey signée, sans serveur |
| Conversation | **Double Ratchet** à en-têtes chiffrés, **post-quantique à chaque pas** (clé ML-KEM-768 neuve et chiffré ML-KEM mêlés à la clé racine avec X25519) : une clé par message, effacée après usage |
| Chiffrement | XChaCha20-Poly1305 |
| Taille des messages | En-tête de taille constante et blocs **de taille fixe** (4 Kio) : tous les textes courts, premier message compris, font 7584 octets |
| Intégrité | Chaque bloc est authentifié et lié à l'en-tête ; réordonnancement et troncature détectés |
| Authenticité | Implicite et **post-quantique** : Diffie-Hellman avec les clés d'identité X25519, et premier pas du ratchet encapsulé vers la clé ML-KEM-768 à long terme de chacun ; **aucune signature**, messages niables. Les messages d'une nouvelle session portent un « ? » jusqu'à l'aller-retour qui la confirme, échangé tout seul |
| Messages perdus ou dans le désordre | Clés mises de côté (1000 par chaîne, 2000 au total), rejeu refusé |
| Prekeys | Renouvelées tous les 30 jours, effacées 90 jours après leur remplacement |
| Données au repos | Identité : Argon2id (64 Mio) + XChaCha20-Poly1305 ; sessions chiffrées avec une clé dérivée de l'identité |
| Historique | Gardé chiffré sur le disque, en tranches de taille fixe (64 Kio) ; sans limite par défaut, durée réglable (1 an à 1 jour, ou rien), oubli d'une conversation |
| Vérification des contacts | Empreinte de 20 octets à comparer hors bande, qui couvre les trois clés à long terme (X25519, Ed25519, ML-KEM-768) ; stable quand la prekey tourne |
| Robustesse | Textes reçus nettoyés (séquences d'échappement terminal, contrôles bidi « Trojan Source », invisibles, séparateurs de ligne, « Zalgo » borné), noms de fichiers reçus assainis (noms réservés Windows, 200 octets au plus) et jamais écrasés, fichiers lus sans suivre les liens, tailles lues bornées |
| Interface | Fenêtre graphique (`tavern-gui`, double-clic), CLI et salon terminal façon IRC (`tavern-cli salon`), au-dessus d'un module `client` commun ; écritures atomiques forcées sur disque (`fsync`) |
| Groupes | Liste des membres signée par le propriétaire et reçue de lui seul, par une session confirmée ; identifiant du groupe lié à sa clé (un membre ne peut pas en faire une copie sous le même identifiant), une enveloppe par membre (pas de clé de groupe), gros fichiers chiffrés une seule fois |
| Dossiers | Envoyés en archive tar (Rust pur) chiffrée comme un fichier ; extraction vérifiée : ni `..`, ni chemin absolu, ni lien, ni doublon, tailles bornées |
| Fuzzing | 13 cibles `cargo-fuzz` (enveloppe, en-tête du ratchet, blocs, flux en clair, clé publique, liste de groupe, fichier reçu, historique, dossier reçu, trame réseau, canal entre pairs, manifeste de morceaux, pont WebTunnel) + tests de mutation sur stable |
| Réseau | Tor intégré (arti) : service onion par identité, livraison directe de pair à pair, file d'envoi chiffrée pour les contacts hors ligne ; **découverte restreinte** : le service ne se laisse trouver que par tes contacts et les membres de tes groupes, avec une clé propre à chaque couple, calculée des deux côtés ; un contact supprimé perd l'accès aussitôt |
| Canal entre pairs | Protocole **TVT2** : chaque connexion commence par une poignée de main **hybride post-quantique** (ML-KEM-768 et X25519, à long terme et éphémères) qui authentifie les deux côtés sans signature ; trames et accusés passent ensuite chiffrés (XChaCha20-Poly1305, une clé par sens). Un `✓` ne peut venir que du vrai destinataire ; l'identité de l'expéditeur n'est lisible que du destinataire, et chaque expéditeur n'a que sa part de la file d'arrivée |
| Livraison | Accusés de livraison (`…`, `✓`), gros fichiers en morceaux de 1 Mio avec reprise, objets bornés à environ 1 Mio sur le réseau, ménage des files |
| Trafic de couverture | Envois à intervalles aléatoires (loi de Poisson), faux messages de la taille d'un message court quand rien n'attend ; niveau réglable, chiffré |
| Ponts | WebTunnel en Rust pur, dans le processus : là où Tor est bloqué, la connexion ressemble à la visite d'un site HTTPS |
| Publication | Compilations reproductibles (vérifiées par la CI), attestations de provenance Sigstore, dépendances auditées (`cargo-deny`), Rust pur sauf SQLite embarqué |

tavern n'est pas encore prêt à servir : tant qu'il n'est pas abouti, aucune compatibilité
n'est gardée d'une version à l'autre, et tous les correspondants doivent avoir la même.

Le projet s'appelait **taverne** jusqu'à la v0.9. Les identifiants de format gardent ce nom
(clés publiques `taverne2:`, contextes cryptographiques `taverne-v2/...`) : les changer
changerait les identités et les adresses onion.

## Ce que ça protège, et ce que ça ne protège pas encore

Adversaire par adversaire : ce qu'il obtient, ce qu'il n'obtient pas. Les hypothèses (appareil
sain, phrase de passe forte, empreintes comparées de vive voix) sont dans le
[modèle de menace](MODELE-DE-MENACE.md).

### Un observateur de ton réseau (Wi-Fi, fournisseur d'accès, employeur)

- **N'obtient pas** : le contenu, le nom des fichiers, l'expéditeur ni le destinataire (aucun
  champ en clair, pas même pour relier deux messages d'une même conversation) ; ni ton adresse
  IP ni celle de tes contacts (Tor, aucun serveur) ; ni quand ni combien tu écris (trafic de
  couverture et délais aléatoires).
- **Obtient** : que tu utilises Tor, et le volume total de ton trafic. La couverture ne protège
  que tant que tavern est ouvert.
- **Limite, taille des fichiers** : chaque envoi est rempli par paliers (Padmé, 12 % de plus au
  plus). Un fichier de 1 Mio au plus ne laisse voir que l'ordre de grandeur de sa taille ;
  au-delà, il part en morceaux de 1 Mio identiques, et seul leur nombre se voit (au Mio près).
  Le remplissage ne cache pas qu'un fichier part, seulement sa taille exacte.
- **Limite, enveloppes** : la clé X25519 de leur en-tête n'est pas indistinguable de
  l'aléatoire (pas d'Elligator). Sans conséquence aujourd'hui : les enveloppes ne circulent que
  dans Tor et ne sont stockées que chiffrées une seconde fois ; seul le destinataire les voit.
  Cela compterait si une enveloppe quittait un jour Tor.

### Un censeur qui bloque Tor

- **N'obtient pas** : de bloquer tavern par les ponts WebTunnel, où la connexion ressemble à la
  visite d'un site HTTPS.
- **Limite** : la poignée de main TLS est celle de rustls, pas celle d'un navigateur (le client
  Go officiel non plus n'imite pas de navigateur) : un censeur qui classe les empreintes TLS
  (JA3/JA4) peut la distinguer. Le nom du site passe en clair dans la requête DNS et le SNI,
  comme pour toute visite.

### Un adversaire qui voit tout le réseau

- **Obtient peut-être** : qui parle à qui, en recoupant les connexions aux deux bouts (pas de
  mixnet). Le trafic de couverture brouille ce signal sans l'effacer.
- **Envoi de groupe** : avec la couverture, un seul destinataire est servi par tic ; les
  enveloppes des membres partent une à une, mêlées aux faux messages, et non en rafale.
  Couverture arrêtée, tout part d'un coup et la taille du groupe se devine.

### Un inconnu qui a ta clé publique

- **N'obtient pas** : la façon de te joindre (**découverte restreinte**). Ton service onion ne
  publie ses points d'introduction que chiffrés pour tes contacts et les membres de tes groupes :
  un inconnu qui a ta clé publique, donc ton adresse onion, ne peut ni te joindre, ni déposer
  d'objets chez toi, ni remplir ta file d'arrivée. Il faut s'être ajoutés **l'un l'autre** : un
  message à quelqu'un qui ne t'a pas encore ajouté attend, chiffré, dans la file d'envoi, et part
  dès qu'il l'a fait.
- **Obtient** : que ton descripteur est publié (à quelques heures près), donc que tavern a tourné
  récemment. Donne ta clé `taverne2:` à tes contacts seulement.
- **À savoir** : un message d'une personne qui n'est pas dans tes contacts est invisible (compté
  parmi les enveloppes « pour d'autres »).

### Un contact, ou un membre d'un groupe

- **N'obtient pas** : la preuve, pour un tiers, que tu as écrit un message (**niabilité** :
  aucune signature) ; le remplacement, chez un autre membre, d'une pièce jointe envoyée par un
  troisième (pièces et morceaux nommés d'après leur empreinte : la file d'arrivée refuse une pièce
  dont le nom ne correspond pas) ; le blocage de ta file d'arrivée (chaque expéditeur n'y a que
  sa part, 1 000 objets : au-delà, il attend que ta relève la vide, les autres livrent encore).
- **Retrait immédiat** : supprimer un contact lui ferme ta porte aussitôt. Ton service onion est
  relancé avec de nouveaux points d'introduction, que seuls tes autres correspondants apprennent :
  le descripteur qu'il a gardé ne mène plus nulle part. Même chose pour un membre qui ne partage
  plus aucun groupe avec toi. Tu restes injoignable le temps de la nouvelle publication (quelques
  dizaines de secondes) ; ce qui t'est envoyé pendant ce temps attend chez l'expéditeur.
- **Limite** : 160 correspondants au plus (contacts et membres de tes groupes) : au-delà, le
  descripteur dépasserait la taille admise par Tor. Ajouter un contact de plus est refusé ; un
  groupe d'un autre qui ferait dépasser ce nombre peut rendre ton service injoignable.

### Qui vole tes clés, ou l'état d'une session

- **N'obtient pas** : les messages déjà relevés (**forward secrecy** : leurs clés sont
  effacées), ni la suite de la conversation dès l'aller-retour suivant (**guérison** après
  compromission, post-quantique elle aussi).
- **Limite** : ce que garde l'historique est chiffré avec une clé dérivée de ton identité :
  qui a ta phrase de passe et le dossier de données le lit (durée réglable, jusqu'à `arret`).
- **Limite** : le tout premier message n'obtient la forward secrecy qu'à l'effacement de la
  prekey utilisée (90 jours après son remplacement), comme dans Signal sans prekey à usage
  unique.

### Un attaquant quantique futur (« stocker maintenant, déchiffrer plus tard »)

- **N'obtient pas** : le contenu enregistré aujourd'hui : la clé racine de chaque session dépend
  de ML-KEM, à l'ouverture puis à chaque pas du cliquet. Même avec l'état volé d'une session,
  il la perd au pas suivant (guérison post-quantique).
- **N'obtient pas** non plus, le jour où il existe, de se faire passer pour un contact : chaque
  identité a une clé ML-KEM-768 à long terme, couverte par l'empreinte, et le premier pas du
  cliquet, dans chaque sens, est encapsulé vers elle. En cassant X25519, il peut ouvrir une
  session au nom d'un contact, mais pas la **confirmer** : la réponse lui est illisible, et rien
  de ce qu'il écrit ensuite n'est accepté. Une telle session ne chasse pas les vraies, et on n'y
  écrit que faute d'autre ([détails](#authentification-post-quantique)).
- **Limite** : les messages d'une session pas encore confirmée ne sont authentifiés que par
  X25519 : ils portent un **« ? »** jusqu'à l'aller-retour suivant, échangé tout seul à la
  relève. Une session jamais confirmée garde ses « ? ».
- **N'obtient pas**, en se faisant passer pour le service onion d'un contact, tes enveloppes
  ni un faux `✓` : chaque connexion passe dans le [canal TVT2](#canal-entre-pairs-tvt2), dont
  la poignée de main encapsule vers la clé ML-KEM-768 à long terme du destinataire. Le message
  reste dans ta file d'envoi.
- **Limite** : Tor lui-même reste classique. Un attaquant quantique pourrait passer la
  découverte restreinte, ou, s'il enregistre le trafic aujourd'hui, retrouver plus tard à quel
  service onion tu te connectais. Le contenu, et l'identité qui se présente dans le canal,
  restent hors d'atteinte.

### Le voleur de ton appareil éteint (ou de ta clé USB)

- **N'obtient pas** : le contenu du dossier de données, entièrement chiffré (contacts et leurs
  noms, sessions, groupes, fichiers reçus et leurs noms, historique, enveloppes déjà relevées,
  messages en attente et arrivés), sauf ta clé publique `identite.pub`, faite pour être donnée.
  Une seule phrase de passe ouvre tout : elle déverrouille `identite.key` (Argon2), dont
  découlent les clés de chaque fichier.
- **Obtient** : le nombre de contacts et de groupes, la taille approchée des fichiers reçus, le
  nombre de conversations gardées dans l'historique et leur volume (par paliers de 64 Kio).

### Fausses manœuvres

- **Protégé** : plusieurs programmes peuvent ouvrir le même dossier de données (la fenêtre et
  `tavern-cli envoyer`, par exemple) : un verrou (fichier `verrou`) fait attendre l'un pendant que
  l'autre fait avancer une session ou renouvelle la prekey. Aucune clé de message ne sert deux
  fois.
- **Limite** : restaurer une vieille copie du dossier de données ramène d'anciennes clés de
  message.

## Utilisation

Sous Windows, ouvre PowerShell dans le dossier décompressé et tape `.\tavern-cli.exe` au lieu de
`tavern-cli` : PowerShell ne lance pas un programme du dossier courant sans `.\`. La fenêtre et la
CLI partagent le même dossier `tavern-data` : l'identité que la fenêtre crée à son premier
lancement sert aussi à la CLI (`tavern-cli init` n'est alors pas nécessaire).

```sh
tavern-cli init                              # crée ton identité (phrase de passe de 12 caractères min.)
tavern-cli moi                               # ton empreinte et ta clé publique
tavern-cli contact ajouter bob bob.pub       # ajoute (ou met à jour) un contact (fichier ou texte "taverne2:...") ; contacts chiffrés : phrase de passe demandée
tavern-cli contact liste
tavern-cli contact supprimer bob             # supprime un contact, votre historique et les messages qui l'attendaient encore
tavern-cli en-ligne                          # reste en ligne par Tor : livre et affiche ce qui arrive (Ctrl+C)
tavern-cli couverture fort                   # trafic de couverture : arret, leger (défaut) ou fort
tavern-cli ponts ajouter webtunnel [2001:db8::1]:443 EMPREINTE url=https://... ver=0.0.1   # si Tor est bloqué
tavern-cli envoyer --a bob --texte "salut"   # par Tor ; part dès que bob est en ligne
tavern-cli envoyer --a bob --fichier photo.jpg
tavern-cli envoyer --a bob --fichier vacances/   # un dossier entier
tavern-cli relever                           # lit ce qui est arrivé pendant que tavern était en ligne
tavern-cli historique lire bob               # fin de la conversation avec bob (#groupe pour un groupe), --nombre 200
tavern-cli historique garder 30j             # durée de l'historique : illimite (défaut), 1an, 30j, 7j, 1j ou arret
tavern-cli historique oublier '#cave'        # détruit l'historique d'une conversation
tavern-cli reseau                            # teste Tor : connexion, publication de ton service onion, joignabilité
```

Sans serveur : les messages vont **directement d'un ordinateur à l'autre** par Tor, de service
onion à service onion. Pour recevoir, tavern doit être ouvert : la fenêtre, le salon ou
`tavern-cli en-ligne`. Un message pour un contact hors ligne attend, chiffré, dans `tavern-data/sortants/`,
et part tout seul dès que vous êtes en ligne en même temps (nouvel essai toutes les 30 s à
10 min). Il ne passe par personne d'autre. `tavern-cli envoyer` reste en ligne jusqu'à 4 minutes
pour livrer, sans publier ton service (envoyer n'annonce pas ta présence).

Tor est **intégré** (arti, en Rust) : rien à installer. Son état et son cache d'annuaire
(environ 10 Mo) sont dans `tavern-data/tor/`, effacés avec le reste par l'effacement d'urgence ;
aucune clé n'y est écrite.

Chaque identité a son **service onion**, dont l'adresse est dérivée de la clé publique
(`tavern-cli moi` l'affiche) : un contact la calcule à partir de ta clé `taverne2:`, il n'y a rien
de plus à échanger. Sa clé privée est recalculée à chaque lancement à partir de ton identité et
ne quitte jamais la mémoire. `tavern-cli reseau` publie le service puis s'y connecte à travers Tor,
comme le ferait un contact.

Les files d'envoi et d'arrivée (`sortants/`, `arrivees/`) sont chiffrées comme le reste : sur le
disque, rien ne dit à qui part un message ni ce qui est arrivé. Entre pairs, chaque connexion
passe dans le [canal TVT2](#canal-entre-pairs-tvt2), authentifié dans les deux sens et chiffré ;
il ne transporte que des objets déjà chiffrés de bout en bout, et le destinataire borne tout
(noms, tailles, nombre d'objets et de connexions, part de chaque expéditeur).

**Trafic de couverture.** Ouvert (fenêtre, salon, `en-ligne`), tavern envoie à intervalles
aléatoires (2 minutes en moyenne) : les vrais messages en attente pour un destinataire s'il y en
a, sinon un **faux message** vers un de tes contacts tiré au hasard, de la taille exacte d'un
message court, que le destinataire jette sans rien écrire. Vu de l'extérieur, ton trafic garde le
même rythme que tu écrives ou non, et l'heure d'envoi ne trahit plus l'heure où tu as écrit. Un
message de groupe part vers un membre à chaque envoi, pas tous d'un coup. Le prix : un message
part avec un délai aléatoire (2 minutes en moyenne ; dans un groupe de 5, le dernier membre le
reçoit environ 10 minutes après), et environ 6 Mo par jour de trafic.
`tavern-cli envoyer` livre tout de suite, sans couverture : pour profiter de la protection,
écris depuis la fenêtre ou le salon. Le niveau se règle avec `/couverture` (salon, fenêtre), le
bouton `réglages` de la fenêtre ou `tavern-cli couverture` : `arret` (rien), `leger` (par défaut) ou `fort` (20 secondes en moyenne,
environ 35 Mo par jour).

**Ponts (si Tor est bloqué chez toi).** Un pont est une entrée de Tor non publiée. Avec un pont
**WebTunnel**, tavern ne contacte que le site web qui le cache : la connexion ressemble à la
visite de ce site en HTTPS (certificat vérifié, puis un « WebSocket »), et Tor passe à
l'intérieur. Demande des ponts WebTunnel sur [bridges.torproject.org](https://bridges.torproject.org/options)
(ou par courriel à bridges@torproject.org), puis colle chaque ligne :

```sh
tavern-cli ponts ajouter webtunnel [2001:db8:...]:443 EMPREINTE url=https://site/chemin ver=0.0.1
tavern-cli ponts              # la liste
tavern-cli ponts retirer 1    # par numéro
tavern-cli ponts aucun        # retour à la connexion directe
```

Dans le salon et la fenêtre : `/ponts`, mêmes arguments (ou le bouton `réglages` de la
fenêtre) ; la connexion à Tor est refaite aussitôt. Les ponts sont enregistrés chiffrés (`reglages.tvg`). Avec des ponts, Tor n'entre
**que** par eux : s'ils sont tous injoignables, tavern reste hors ligne plutôt que de se
connecter directement. Le client WebTunnel est écrit en Rust (`src/webtunnel.rs`) et tourne
dans tavern : aucun programme à installer. Seules les lignes `https://` sont acceptées.

Un fichier de plus de 1 Mio part en **morceaux** de 1 Mio (256 Mio au plus), chacun chiffré avec
sa propre clé ; seul un manifeste (clé, taille, empreinte de chaque morceau) passe par la session.
Si l'envoi est coupé, il reprend là où il en était : les morceaux déjà livrés ne repartent pas.
Aucun objet échangé ne dépasse environ 1 Mio, ce qui borne la mémoire du destinataire.

### Groupes

```sh
tavern-cli groupe creer atelier --membres bob,carole --surnom alice
tavern-cli envoyer --groupe atelier --texte "salut tout le monde"
tavern-cli groupe ajouter atelier dan   # propriétaire seulement
tavern-cli groupe retirer atelier bob   # par surnom, propriétaire seulement
tavern-cli groupe liste                 # membres et empreintes
tavern-cli groupe quitter atelier
```

Un groupe n'a **pas de clé partagée** : chaque message part en une enveloppe par membre, par
la session Double Ratchet qui relie l'expéditeur à ce membre. Forward secrecy, guérison et
niabilité restent donc celles des conversations à deux, et retirer un membre ne demande aucun
changement de clé : on cesse simplement de lui écrire.

Ce qui fait autorité est la **liste des membres**, un état complet (pas une modification)
signé par le propriétaire, avec une époque qui ne fait que croître :

- seul le propriétaire peut ajouter ou retirer quelqu'un ; une liste plus ancienne que celle
  qu'on connaît est ignorée (impossible de réintroduire un membre retiré) ;
- une invitation n'est acceptée que si le propriétaire est un de tes contacts ;
- une liste n'est acceptée que du propriétaire lui-même, par une session **confirmée** (voir
  [l'authentification post-quantique](#authentification-post-quantique)). Au tout premier
  contact, elle est d'abord écartée sans bruit ; le propriétaire la renvoie de lui-même dès
  l'aller-retour, à sa relève suivante puis à la tienne ;
- la liste contient les clés publiques des membres : deux membres qui ne se connaissent pas
  peuvent se lire, le propriétaire se portant garant d'eux. Vérifie les empreintes avec
  `groupe liste` si besoin ;
- les surnoms sont uniques dans un groupe (personne ne peut se faire passer pour un autre) ;
- un message reçu avant la liste qui ajoute son expéditeur est mis en attente, puis lu dès
  que la liste arrive ; un message d'un non-membre est refusé ;
- un nouveau membre ne voit pas les messages envoyés avant son arrivée ;
- un fichier envoyé à plusieurs membres est chiffré **une seule fois** avec une clé aléatoire et
  déposé à part ; chaque membre ne reçoit par sa session que la référence (nom, clé et empreinte
  SHA-256 du fichier, qui empêche un membre de le remplacer). Si la pièce jointe n'est pas encore
  arrivée, le message est mis en attente. Elle est retirée avec son message une fois lu
  (chaque membre a reçu sa propre copie, par Tor).

### Salon (interface terminal)

```sh
tavern-cli salon
```

La phrase de passe est demandée, puis le salon s'ouvre et se met en ligne par Tor : une colonne façon IRC, avec la cible
courante en haut (`#cave` pour un groupe, `@alice` pour un contact), le fil des messages et la
ligne de saisie en bas (`[#cave] > `). Tous les messages reçus arrivent dans le même fil,
préfixés par leur provenance (`#cave <bob> salut`, `@alice <alice> coucou`). Les messages
arrivés sont lus toutes les 5 secondes, dans un fil à part : le salon reste réactif pendant une
longue relève (gros fichier à assembler).

Un message envoyé porte une **marque de livraison** : `…` tant qu'il attend son destinataire,
`✓` une fois arrivé chez lui (`✓ 2/3` dans un groupe : livré à 2 membres sur 3). C'est
l'accusé du transport, quand l'ordinateur du destinataire a accepté l'enveloppe : rien de plus
ne circule sur le réseau, et rien ne dit si le message a été lu. Ces marques ne vivent qu'en
mémoire : un message relu de l'historique n'en a plus.

Un message reçu peut porter un **« ? »** juste après l'heure (`09:41 ? @alice <alice> salut`) :
il vient d'une nouvelle session, pas encore confirmée, que seule une clé classique authentifie
(voir [l'authentification post-quantique](#authentification-post-quantique)). Le « ? » disparaît
après l'aller-retour suivant, que tavern échange tout seul à la relève de chacun ; il reste
dans l'historique tant que la session n'est pas confirmée.

| Saisie | Effet |
|---|---|
| `texte` | envoie le texte à la cible courante (`//texte` pour un texte qui commence par `/`) |
| `/j <groupe>` | choisit un groupe (nom ou début d'identifiant) comme cible |
| `/m <contact> [texte]` | choisit un contact comme cible, et lui envoie le texte s'il est donné |
| `/r [texte]` | comme `/m`, vers le dernier contact qui t'a écrit en privé |
| `/qui` | membres du groupe courant, ou empreinte du contact courant |
| `/ajouter <contact> [surnom]` | (propriétaire) fait entrer un contact dans le groupe courant, sous son nom ou le surnom donné |
| `/retirer <membre>` | (propriétaire) retire un membre du groupe courant, désigné par son surnom |
| `/partir` | quitte le groupe courant : ses messages seront ignorés |
| `/supprimer <contact>` | supprime un contact : sa session et les messages qui l'attendent sont détruits, et il perd aussitôt l'accès à ton service onion |
| `/fichier <chemin>` | envoie un fichier à la cible courante |
| `/fichiers` | liste numérotée des fichiers reçus (gardés chiffrés) |
| `/enregistrer <n°> <chemin>` | copie **en clair** du fichier reçu n° vers un dossier existant ou un nouveau fichier |
| `/relever` | lit tout de suite les messages arrivés |
| `/oublier` | détruit l'historique de la conversation courante (gardé sur ce disque) |
| `/historique [durée]` | affiche ou change sa durée : `illimite` (défaut), `1an`, `30j`, `7j`, `1j` ou `arret` |
| `/couverture [niveau]` | affiche ou change le trafic de couverture : `arret`, `leger` (défaut) ou `fort` |
| `/ponts [ajouter <ligne> \| retirer <n> \| aucun]` | ponts WebTunnel, si Tor est bloqué (la connexion à Tor est refaite aussitôt) |
| `/aide`, `/quitter` | aide, sortie (aussi Échap ou Ctrl+C) |
| Tab | complète une commande, un contact (après `/m`, `/ajouter`, `/supprimer`), un groupe (après `/j`), un membre (après `/retirer`) ou une durée (après `/historique`) |
| Ctrl+J | saut de ligne dans le message (aussi Maj+Entrée sous Windows) |
| PageHaut / PageBas | fait défiler le fil ; PageHaut tout en haut relit de l'historique les 500 lignes d'avant |

`/retirer`, `/partir`, `/supprimer`, `/oublier` et un `/historique` plus court demandent confirmation : tape `oui` puis Entrée ; toute
autre ligne annule. Une action impossible (retirer quelqu'un d'un groupe dont tu n'es pas
propriétaire, par exemple) est refusée avant la question.

Un **collage** garde ses lignes et n'exécute rien : il arrive dans la saisie, qui grandit
jusqu'à 5 lignes, et part d'un seul message quand tu valides. Une saisie de plusieurs lignes
n'est jamais une commande (refusée si elle commence par `/`) : un texte piégé collé, comme
« `/effacer` ⏎ `EFFACER` ⏎ », ne peut rien déclencher. Linux et macOS reçoivent le collage
d'un bloc (mode « collage encadré » du terminal) ; sous Windows, un Entrée suivi de touches
déjà arrivées compte comme un saut de ligne.

L'**historique** est gardé chiffré dans le dossier de données (voir plus bas). À l'ouverture,
le salon relit les 2000 dernières lignes, toutes conversations mêlées dans l'ordre des dates ;
PageHaut, une fois en haut du fil, remonte plus loin. Les heures affichées sont à l'**heure locale** (fuseau du
système, ou de la variable `TZ` ; UTC s'il est introuvable). Une erreur d'envoi ou de lecture s'affiche en
jaune dans le fil, sans fermer le salon. À droite de l'en-tête, la même pastille que dans la
fenêtre montre l'état du réseau (fond jaune en cas de problème, réduite à `●` si la place manque).
Quitter le salon coupe la connexion à Tor : tes contacts ne peuvent plus te joindre.

### Fenêtre (interface graphique)

`tavern-gui` (`tavern-gui.exe` sous Windows) se lance d'un **double-clic**, sans
console. Elle utilise le même dossier de données que la CLI : posés côte à côte, les deux
programmes partagent identité, contacts et groupes. Le texte est en **Minecraft Standard**,
les titres en Minecraft Standard Bold (polices du domaine public, intégrées au programme) ;
le logo garde sa chasse fixe.

1. Au premier lancement, elle crée ton identité (phrase de passe) ; ensuite, elle la déverrouille.
2. Elle se connecte à Tor et publie ton service onion (quelques secondes) ; son adresse
   s'affiche dans l'en-tête.
3. À gauche : tes groupes (`#cave`) et contacts (`@alice`), avec le nombre de messages non lus ;
   à droite : la conversation choisie. Les messages arrivés sont lus toutes les 5 secondes,
   dans un fil à part (la fenêtre ne se fige pas pendant une longue relève) ;
   tes messages portent la même marque de livraison que dans le salon (`…`, `✓`, `✓ 2/3`,
   expliquée au survol), et un message reçu le même « ? » tant que sa session n'est pas
   confirmée.
4. Sous le titre, une pastille indique l'état du réseau : `● connexion à Tor…` en gris,
   `● en ligne · 2 en attente` en vert (2 messages attendent que leur destinataire soit en ligne),
   `● hors ligne depuis 07:40` en jaune (l'erreur s'affiche au survol).

| Bouton | Effet |
|---|---|
| `+ contact` | ajoute un contact en collant sa clé `taverne2:...` ; affiche l'empreinte à vérifier |
| `+ groupe` | crée un groupe dont tu es propriétaire, en cochant les contacts à inviter |
| `ma clé` | ta clé publique (bouton « Copier ») et ton empreinte, à donner à tes contacts |
| `fichiers reçus` | liste des fichiers reçus (gardés chiffrés), avec « Enregistrer sous… » pour chacun |
| `relever` | lit tout de suite les messages arrivés |
| `réglages` | trafic de couverture (arrêt, léger, fort), durée de l'historique, ponts WebTunnel (coller une ligne, en retirer un), effacement d'urgence |
| `aide` | liste des commandes de la ligne de saisie (comme `/aide`), dans une fenêtre à part qui peut rester ouverte |
| `fichier…` | envoie un fichier ; on peut aussi **glisser** un fichier sur la fenêtre |
| `membres` | (en-tête d'un groupe) membres et empreintes ; le propriétaire en fait entrer un parmi tes contacts ou en retire un, les autres peuvent quitter le groupe ; « Oublier l'historique… » |
| `contact` | (en-tête d'un contact) son empreinte, « Supprimer ce contact… » et « Oublier l'historique… » |
| `plus ancien…` | (en haut d'une conversation) relit de l'historique les 500 messages d'avant |

Retirer un membre, quitter un groupe, supprimer un contact, oublier un historique ou raccourcir
sa durée ouvre d'abord une confirmation qui
dit ce qui sera perdu. La conversation d'un contact supprimé disparaît de la liste ; un groupe
quitté reste, barré.

La ligne de saisie (`>`) accepte aussi **les mêmes commandes que le salon** (`/j`, `/m`, `/r`,
`/qui`, `/ajouter`, `/retirer`, `/partir`, `/supprimer`, `/oublier`, `/historique`, `/couverture`,
`/ponts`, `/fichier`...), avec complétion par **Tab** (commandes, contacts, groupes, membres,
durées). `/j` et `/m` ouvrent la
conversation comme un clic dans la liste ; `/qui` ouvre le dialogue `membres` ou `contact`, et
les actions destructrices passent par la même confirmation que les boutons.
**Entrée** envoie, **Maj+Entrée** ajoute un saut de ligne ; un collage garde ses lignes (la
zone grandit jusqu'à 5 lignes, puis défile) et, comme dans le salon, une saisie de plusieurs
lignes n'est jamais une commande. Une commande incomprise reste dans la saisie, à corriger.

Chaque conversation s'ouvre sur ses 2000 derniers messages, relus de l'historique ; l'heure est
l'heure locale, comme dans le salon.

### Historique

Ce que tu envoies et reçois est gardé **chiffré** dans `historique/`, une conversation par
dossier (nom secret), en tranches de 64 Kio complétées de zéros : seule la dernière est
réécrite. La CLI, le salon et la fenêtre l'écrivent tous, et le relisent en remontant.

| Où | Durée | Oublier une conversation |
|---|---|---|
| Fenêtre | `réglages`, section « Historique » | « Oublier l'historique… » dans `contact` ou `membres`, ou `/oublier` |
| Salon | `/historique [durée]` | `/oublier` |
| CLI | `tavern-cli historique garder <durée>` | `tavern-cli historique oublier <conversation>` |

- **Sans limite** par défaut ; `1an`, `30j`, `7j` ou `1j` : ce qui est plus ancien est détruit
  (à chaque changement, puis au plus une fois par heure pendant la relève) ; `arret` : rien
  n'est gardé, et ce qui l'était est détruit. Raccourcir la durée demande confirmation.
- **Supprimer un contact** détruit aussi votre historique ; quitter un groupe ne le détruit pas.
- Un message privé d'un membre de groupe qui n'est pas dans tes contacts n'est pas gardé.
- Une tranche altérée est sautée (et signalée), sans perdre les autres.
- Une ligne reçue par une session pas encore confirmée garde son « ? » ; `confirmees.tvc`
  (chiffré, taille fixe) retient les sessions confirmées depuis. Abîmé ou perdu, il rend leur
  « ? » à des lignes, jamais l'inverse.
- Une tranche vidée par la durée est écrasée d'octets aléatoires avant d'être supprimée ; sur un
  SSD, des blocs peuvent survivre : c'est le chiffrement qui protège.

### Fichiers reçus

Un fichier reçu n'est **jamais écrit en clair** : il est rangé chiffré dans `recus/`, sous un nom
aléatoire (son nom d'origine, son expéditeur et sa date sont chiffrés avec lui). Pour s'en servir,
on en sort une copie **en clair** vers un endroit choisi :

| Où | Comment |
|---|---|
| Fenêtre | bouton `fichiers reçus`, puis « Enregistrer sous… » |
| Salon | `/fichiers`, puis `/enregistrer <n°> <chemin>` |
| CLI | `tavern-cli recus liste`, puis `tavern-cli recus enregistrer <n°> <chemin>` |

Le chemin est un dossier existant (le nom d'origine y est repris, `1_nom` s'il est déjà pris) ou
le chemin d'un fichier qui n'existe pas encore : rien n'est jamais écrasé. Le déchiffrement se
fait bloc par bloc ; un fichier altéré est refusé et aucune copie partielle ne reste. **Cette
copie n'est plus protégée par tavern**, et l'effacement d'urgence n'y touche pas.

**Dossiers.** `/fichier`, `--fichier` ou un glisser-déposer acceptent aussi un dossier : il part
en archive tar (écrite en Rust pur, dates et propriétaires mis à zéro, liens symboliques ignorés),
chiffrée et découpée comme n'importe quel fichier ; son nom finit par `/` dans le flux chiffré.
À la réception, l'archive est vérifiée en entier avant d'être rangée (et de nouveau avant d'être
enregistrée) : seuls des fichiers et des dossiers sont acceptés, aucun chemin absolu, aucun `..`,
aucun `\` ni `:`, chaque nom assaini comme un nom de fichier reçu, pas deux entrées au même
chemin (à la casse près), 10 000 entrées et 32 niveaux au plus. « Enregistrer sous » recrée le
dossier sous un nom neuf, sans rien écraser, et l'efface s'il échoue en route : le destinataire
n'a jamais d'archive à ouvrir lui-même.

### Effacement d'urgence

Détruit d'un coup l'identité, les contacts, les sessions, les groupes et les fichiers reçus,
**sans demander la phrase de passe** :

| Où | Comment |
|---|---|
| Fenêtre | **Échap trois fois** (en 2 secondes, sur n'importe quel écran), `/effacer`, ou `réglages` puis « Effacement d'urgence… » |
| Salon | `/effacer` |
| CLI | `tavern-cli effacer` |

Il faut ensuite taper `EFFACER` pour confirmer ; toute autre réponse annule. `identite.key` est
détruit en premier (sans lui, tout le reste est illisible), puis chaque fichier est réécrit avec
de l'aléa avant d'être supprimé. La fenêtre et le salon se ferment aussitôt.

La connexion à Tor est coupée d'abord ; les messages en attente (`sortants/`) et arrivés
(`arrivees/`) sont détruits avec le reste.

**Limite** : sur un SSD (et avec certains systèmes de fichiers ou des sauvegardes), réécrire un
fichier ne garantit pas que les anciens blocs disparaissent physiquement. La protection
principale reste le chiffrement par ta phrase de passe ; l'effacement rend la récupération
beaucoup plus difficile.

### Mode portable

Par défaut, tout est stocké dans `tavern-data/` **à côté de l'exécutable** : rien n'est écrit dans le
système. Pour un autre emplacement : `--data <dossier>` ou la variable `TAVERN_DATA`.

```
tavern-data/
  identite.key   clés privées chiffrées
  identite.pub   clé publique à donner
  contacts/      contacts (nom et clé publique), chiffrés : <nom secret>.tvc
  groupes/       listes des membres de tes groupes, chiffrées
  sessions/      état des conversations (Double Ratchet), chiffré
  recus/         fichiers reçus, chiffrés (contenu et nom) : <aléatoire>.tvr
  historique/    historique des conversations, chiffré : <nom secret>/<n>.tvh, tranches de 64 Kio,
                 et confirmees.tvc (sessions confirmées depuis)
  vus.tvv        enveloppes déjà relevées, chiffré
  reglages.tvg   réglages (niveau de couverture), chiffré
  tor/           état et cache d'annuaire de Tor (publics, aucune clé)
  sortants/      messages en attente de leur destinataire, chiffrés (destinataire compris)
  arrivees/      messages arrivés, pas encore lus, chiffrés
```

## Plateformes

Chaque archive est **portable** et contient les deux programmes : `tavern-cli` (CLI et salon
terminal) et `tavern-gui` (interface graphique). Rien à installer : décompresse, lance.

| Système | CLI `tavern-cli` | Fenêtre `tavern-gui` |
|---|---|---|
| Windows x86_64 | CRT statique, aucun installateur | idem, sans console |
| Linux x86_64 / aarch64 | **statique musl** : tourne sur Arch, Debian/Ubuntu, RHEL/Fedora | glibc 2.28 ou plus (RHEL/Rocky/Alma 8 et 9, Debian 10+, Ubuntu 20.04+, Fedora, Arch) ; X11 (ou XWayland) et OpenGL, présents sur tout bureau |
| macOS | **universel** (Apple Silicon + Intel) | universel |

**Full Rust** : aucune dépendance ne compile ni ne lie de code C ; seules les liaisons vers le
système (noyau, API Windows, frameworks Apple) sont admises. **Une exception** : SQLite,
qu'exige Tor (arti) pour son cache d'annuaire. Il est compilé dans le binaire, jamais pris au
système, et le script refuse tout autre code C, même tiré par la même voie. TLS passe par
rustls avec la crypto de RustCrypto (pas de `ring` ni d'`aws-lc`). La CI le vérifie pour chaque
cible (`outils/verifier-rust-pur.sh`).

La fenêtre ne peut pas être statique sous Linux : elle charge X11 et OpenGL au lancement, ce
qu'un binaire musl statique ne sait pas faire. Elle ne demande pourtant aucun code C à la
compilation (X11 seul, pas de Wayland natif : sa crate compile un fichier C).

Les archives sont produites par GitHub Actions (`.github/workflows/build.yml`) à chaque push ;
pousser un tag (`v0.2.0`, par exemple) crée une release avec les archives et leurs empreintes SHA-256.

Sur macOS, un binaire téléchargé non signé est bloqué par Gatekeeper :
`xattr -d com.apple.quarantine ./tavern-cli ./tavern-gui`

### Compiler soi-même

```sh
cargo test --release --features fenetre
cargo build --release                       # CLI seule
cargo build --release --features fenetre    # CLI + fenêtre
# Linux statique (CLI) :
rustup target add x86_64-unknown-linux-musl && cargo build --release --target x86_64-unknown-linux-musl
cargo deny check                            # audit des dépendances (cargo install cargo-deny)
```

La version de Rust est figée par `rust-toolchain.toml` (rustup l'installe d'elle-même) : la
même pour tous, condition d'une compilation reproductible. `cargo deny check` (`deny.toml`)
refuse une dépendance qui a une faille connue (base RustSec), une licence incompatible avec la
GPL ou une source autre que crates.io ; chaque exception y est motivée. La CI le vérifie avant
toute compilation publiée, avec des actions GitHub figées par leur empreinte de commit.

### Compilations reproductibles

Un binaire publié se recompile à l'identique, octet pour octet : même commit, même version de
Rust (`rust-toolchain.toml`), même cible, et même système de compilation que la CI (son éditeur
de liens compte : images GitHub `ubuntu-latest`, `windows-latest` et `macos-latest` au moment de
la publication, conteneur AlmaLinux 8 pour la fenêtre Linux).

```sh
git checkout v0.17.0                                       # la version à vérifier
outils/compiler-publication.sh x86_64-unknown-linux-musl   # CLI Linux
outils/compiler-publication.sh x86_64-unknown-linux-gnu --features fenetre --bin tavern-gui
sha256sum target/x86_64-unknown-linux-musl/release/tavern-cli  # à comparer au binaire de l'archive
```

Les chemins de la machine (dossier de cargo, dossier du dépôt) sont retirés du binaire
(`--remap-path-prefix`), l'édition de liens Windows est déterministe (`/Brepro`), et les archives
ont des droits, des propriétaires, des dates (celle du commit) et un ordre de fichiers fixes. La
CI le vérifie à chaque compilation : chaque binaire est recompilé dans un autre dossier, avec un
autre `CARGO_HOME`, et doit être identique (`outils/verifier-reproductible.sh`). Le binaire macOS
publié est universel : il réunit les deux architectures (`lipo`), chacune vérifiable à part.

### Vérifier une publication

Chaque archive publiée porte une **attestation de provenance** (Sigstore, journal public de
transparence) : elle prouve que l'archive sort de tel commit du dépôt, compilée par la CI, sans
clé à garder ni à distribuer.

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing                      # l'archive est intacte
gh attestation verify tavern-linux-x86_64.tar.gz --repo Mlp536d/Tavern   # et sort de la CI
```

L'attestation ne protège pas d'un dépôt compromis (le code piégé serait attesté comme le
reste) : recompiler soi-même un commit relu et comparer les empreintes (ci-dessus) le fait.

## Fuzzing

Une enveloppe aléatoire est rejetée dès le premier bloc par Poly1305 : un fuzzer naïf
ne verrait jamais le parseur interne. Chaque couche a donc sa propre cible, et les
couches internes reçoivent des données chiffrées avec une clé connue
(`envelope::fuzzing`, compilé seulement sous `cfg(fuzzing)` ou en test).

| Cible | Ce qui est attaqué |
|---|---|
| `enveloppe` | objet entier arrivé : taille, en-tête, essai des sessions puis poignée de main (ML-KEM, X25519) |
| `en_tete` | en-tête de ratchet en clair qu'un contact forgerait : clés X25519 et ML-KEM (coefficients hors module), chiffré ML-KEM, compteurs, présenté à une vraie session |
| `blocs` | découpage en blocs et champ « longueur utile » |
| `flux` | flux en clair : type, nom, longueurs u16/u64 |
| `cle_publique` | import d'une clé `taverne2:...` reçue d'un tiers |
| `liste_groupe` | liste des membres d'un groupe : surnoms, bundles embarqués, époque, signature |
| `fichier_recu` | fichier reçu chiffré relu depuis `recus/`, et sa méta |
| `historique` | tranche d'historique chiffrée relue depuis `historique/`, et son clair (entrées, session à confirmer, bourrage) ; fichier des sessions confirmées |
| `trame` | protocole entre pairs : trames (objets, bourrage) reçues d'un inconnu par le service onion |
| `canal` | canal entre pairs (TVT2) : ouverture lue par le service, réponse lue par le client, enregistrements ; ce qui est accepté est l'original |
| `manifeste` | manifeste d'un gros fichier envoyé en morceaux (taille, clé, noms et empreintes) |
| `dossier` | archive tar d'un dossier reçu : chemins piégés (`..`, absolus, `\`), types d'entrées, tailles |
| `webtunnel` | ligne de pont collée (souvent copiée d'ailleurs) et réponse HTTP du site qui cache le pont |

```sh
# Linux / macOS, toolchain nightly :
cargo install cargo-fuzz
cargo +nightly fuzz run flux -- -max_total_time=300
```

Sans nightly (Windows compris), `cargo test` lance des tests de mutation à graine fixe :
des dizaines de milliers d'entrées altérées, avec deux propriétés vérifiées : aucune
panique, et aucune altération acceptée comme un message valide. La CI fait tourner
chaque cible `cargo-fuzz` 3 minutes à chaque push.

**Premier bug trouvé** : une longueur de contenu `u64::MAX` dans le flux en clair
provoquait un débordement d'entier (`p + n`) et une panique en debug. Corrigé par
`checked_add` ; le test `regression_longueur_u64_max` empêche son retour.

## Format d'une enveloppe

```
en-tête (3472 octets, taille constante, sans aucun identifiant) :
  clé X25519 éphémère (32) | chiffré ML-KEM-768 (1088) | en-tête de ratchet chiffré (2352)
  (les 1120 premiers octets portent l'initiation de session jusqu'à la première
   réponse du contact, puis de l'aléa)
en-tête de ratchet, chiffré avec la clé d'en-tête de la chaîne :
  nonce (24) | [clé X25519 du ratchet (32) | clé ML-KEM-768 (1184) | chiffré ML-KEM-768 (1088)
              | n° chaîne précédente (4) | n° (4)] | tag (16)
  (clés et chiffré sont les mêmes dans toute une chaîne : ils changent à chaque pas du cliquet,
   où la clé racine avance par KDF_RK(rk, DH || secret ML-KEM))
N blocs chiffrés de 4112 octets (4096 + tag Poly1305 de 16), clé = clé de message du ratchet :
  [longueur utile u16][données][remplissage]
  longueurs utiles : 4094 (blocs pleins), puis au plus un bloc partiel, puis des blocs vides
  (remplissage par paliers : N arrondi par Padmé, plafonné à la taille d'un morceau de 1 Mio)
  nonce = numéro de bloc ; données associées = contexte || SHA-256(en-tête) || numéro || "dernier bloc ?"

flux en clair (réparti dans les blocs) :
  type | groupe ? | [id du groupe | époque] | longueur du nom | nom | longueur | contenu
```

Types de message : texte, fichier, liste de groupe, référence de pièce jointe, manifeste de
morceaux, et relance : un message de contrôle vide, jamais affiché, qui permet au contact de
confirmer une nouvelle session (voir [l'authentification post-quantique](#authentification-post-quantique)). Une pièce jointe
a la structure d'une enveloppe (en-tête d'aléa, blocs chiffrés avec sa propre clé) : elle ne se
distingue pas d'un message destiné à quelqu'un d'autre.

Le destinataire reconnaît une enveloppe en essayant d'abord les clés d'en-tête de ses
sessions (rapide), puis ses prekeys avec la clé d'identité de chacun de ses contacts.

## Authentification post-quantique

Chaque identité a trois clés à long terme, toutes couvertes par l'empreinte : X25519 (poignée
de main), Ed25519 (signature de la prekey et des listes de groupe, adresse onion) et
**ML-KEM-768**. La clé publique `taverne2:` fait environ 3 400 caractères.

La poignée de main mêle X25519 et ML-KEM, mais n'authentifie l'initiateur que par X25519 : qui
saurait le casser pourrait ouvrir une session au nom d'un contact. Le premier pas du Double
Ratchet, dans chaque sens, comble ce trou sans signature :

- l'initiateur annonce, dans les en-têtes de sa première chaîne, sa clé ML-KEM **à long terme**
  (pas une clé neuve), et encapsule vers celle du répondant : seul le vrai répondant lit la
  session ;
- le répondant vérifie que la clé annoncée est bien celle de son contact, et encapsule sa
  réponse vers elle : seul le vrai contact peut la lire, donc écrire la chaîne suivante ;
- quand le répondant reçoit cette chaîne suivante, la session est **confirmée** chez lui
  (`Ratchet::confirmee`). Chez l'initiateur, elle l'est dès l'ouverture.

Ce qui arrive avant, sur la première chaîne, n'est authentifié que par X25519 : ces messages
portent un « ? » dans le salon, la fenêtre, la CLI et l'historique, jusqu'à la confirmation.
Pour ne pas attendre que chacun écrive, l'aller-retour se fait **tout seul** : à la fin d'une
relève, sur chaque session qui attend notre message, tavern envoie une **relance** (message de
contrôle vide, de la taille d'un texte court, jamais affiché). Le propriétaire d'un groupe
renvoie plutôt ses listes de groupe, que le contact a écartées faute de confirmation. Deux
messages de contrôle au plus par nouvelle session.

Une session à confirmer ne prend la place de rien : chaque contact garde ses 3 sessions
confirmées les plus récentes, et 2 à confirmer en plus. On écrit sur une session confirmée,
et sur une session à confirmer seulement faute d'autre. Aucune taille d'enveloppe ne change,
et les messages restent niables : il n'y a toujours aucune signature.

## Canal entre pairs (TVT2)

Chaque connexion d'un pair (le client) au service onion d'un autre (le service) commence par
une poignée de main de taille fixe (`src/canal.rs`), sans signature :

- **ouverture** (2 352 octets, après `TVT2`) : le client envoie une clé X25519 éphémère, un
  chiffré ML-KEM-768 vers la clé **à long terme** du service, et une clé ML-KEM-768 éphémère ;
  puis sa propre clé Ed25519, chiffrée sous une clé tirée de ce chiffré et d'un Diffie-Hellman
  avec la clé X25519 du service. Seul le vrai service lit qui l'appelle ;
- **réponse** (2 208 octets) : le service envoie sa clé X25519 éphémère, un chiffré vers la
  clé ML-KEM **à long terme** du client, et un chiffré vers la clé éphémère ;
- les clés du canal (une par sens) mêlent les trois secrets ML-KEM et trois Diffie-Hellman
  (éphémère-statique, éphémère-éphémère, statique-statique), liés aux empreintes des deux côtés
  et à tout l'échange.

Seuls les deux vrais pairs ont ces clés : le client sait qu'il parle au vrai destinataire (un
`✓` ne peut venir que de lui), le service sait qui l'appelle, même face à qui saurait casser
X25519 ou se faire passer pour un service onion. Les clés éphémères donnent la **forward
secrecy** du canal. Un appelant qui n'est pas un correspondant reçoit une réponse de même
forme, tirée au hasard : rien ne lui dit s'il est un contact, et rien de ce qu'il envoie n'est
rangé.

Ensuite, chaque trame (objet, bourrage ou fin) passe dans un **enregistrement** : longueur (4
octets) et XChaCha20-Poly1305, avec un compteur par sens comme nonce (rejeu, réordonnancement
et renvoi en miroir refusés) ; chaque accusé aussi. Un faux message garde, dans chaque sens,
la taille exacte d'un message court. Le service range chaque objet au nom du client
authentifié : un même expéditeur n'a que 1 000 places dans la file d'arrivée.

## Feuille de route

1. ✅ Sécurité : fuzzing du parseur d'enveloppes (`cargo-fuzz`)
2. ✅ Chiffrement hybride post-quantique, blocs de taille fixe
3. ✅ Liaison entre contacts : prekeys + Double Ratchet (forward secrecy, messages manquants)
   - Double Ratchet à en-têtes chiffrés (`src/ratchet.rs`)
   - Poignée de main hybride X25519 + ML-KEM, prekey signée dans le bundle `taverne2:` (`src/handshake.rs`)
   - Sessions par contact, premiers messages simultanés, rejeu de l'initiation, stockage chiffré (`src/session.rs`, `src/storage.rs`)
   - Enveloppe v2 : messages niables, en-tête de taille constante (`src/envelope.rs`)
4. ✅ Groupes : discussions et fichiers partagés ; seul le propriétaire ajoute ou retire des membres
   - Liste des membres signée par le propriétaire, époques croissantes (`src/group.rs`)
   - Messages de groupe dans le flux chiffré, une enveloppe par membre
   - Stockage des groupes, CLI, relève avec mise en attente
   - Gros fichiers chiffrés une seule fois, seule la clé passe par les sessions
5. ✅ Interface terminal (TUI) : salons et messages privés, esthétique terminal sobre inspirée de bitchat
   - ✅ Module `client` partagé par la CLI et la TUI : la relève transmet des événements déjà nettoyés, avant d'avancer le ratchet (`src/client.rs`)
   - ✅ Fenêtre `tavern-gui` (egui) : liste des conversations et conversation, double-clic, même dossier de données (`src/fenetre/`)
   - ✅ Salon `tavern-cli salon` : une colonne façon IRC, commandes `/j` `/m` `/r` `/qui` `/fichier`, relève automatique (`src/salon/`)
   - ✅ Commandes communes et complétion (`src/commande.rs`), heure locale, pastille réseau (`src/statut.rs`)
   - ✅ Effacement d'urgence (`src/effacement.rs`) ; fichiers reçus et `vus` chiffrés, « Enregistrer sous » (`src/recus.rs`)
   - ✅ Contacts chiffrés : tout le dossier de données l'est (`src/storage.rs`)
   - ✅ Envoi de dossiers : archive tar en Rust pur, extraction vérifiée, cible de fuzzing (`src/dossier.rs`)
6. ✅ Pair à pair via Tor (arti, Rust pur) : chaque pair est un service onion, pas de DHT publique, transport derrière un trait `Transport`
   - ✅ Trait `Transport` : deux files locales (envoi, arrivée), jamais de réseau dans l'appel ; (`src/transport.rs`)
   - ✅ Tor intégré (arti) : SQLite embarqué comme seule exception au full Rust, TLS par RustCrypto, clés onion en mémoire seulement, `tavern-cli reseau` (`src/tor.rs`)
   - ✅ Service onion par identité : adresse dérivée de la clé Ed25519 par blinding (`taverne-v2/onion`), bundle inchangé, clé privée en mémoire seulement ; test de joignabilité de bout en bout
   - ✅ Envoi par Tor : protocole entre pairs (`src/protocole.rs`, cible de fuzzing `trame`), files chiffrées et moteur réseau (`src/reseau.rs`), `tavern-cli en-ligne` ; un message pour un contact hors ligne attend, chiffré, et part dès que les deux sont en ligne, sans relais
   - ✅ Salon et fenêtre en ligne par Tor (pastille : connexion, en ligne, messages en attente) ; boîte aux lettres retirée
7. ✅ Livraison : accusés, gros fichiers, ménage (les « boîtes à étiquettes tournantes » prévues
   ici visaient la boîte aux lettres, retirée à l'étape 6)
   - ✅ Accusés de livraison (`…`, `✓`, `✓ 2/3`) dans le salon et la fenêtre, tirés de la file d'envoi : rien de plus sur le réseau (`src/statut.rs`)
   - ✅ Supprimer un contact détruit ce qui l'attend encore dans la file d'envoi, sauf s'il est membre d'un de tes groupes ; au démarrage du réseau, ce qui attend quelqu'un qui n'est plus connu est détruit aussi
   - ✅ Mode portable sur clé USB FAT ou exFAT : la vérification des droits d'arti est levée quand le système de fichiers n'en a pas (rien de secret dans `tor/`)
   - ✅ Gros fichiers en morceaux de 1 Mio, chacun chiffré avec sa clé (HKDF, `taverne-v2/morceau`), reprise d'un envoi coupé ; aucun objet de plus d'environ 1 Mio sur le réseau (`src/morceaux.rs`, cible de fuzzing `manifeste`)
   - ✅ Pièces jointes et morceaux retirés avec leur message ; tout objet arrivé qu'aucune relève n'ouvre (pièce orpheline, message d'un inconnu, rejoué ou abîmé) est détruit au bout de 7 jours
8. ✅ Anonymat renforcé sur Tor : trafic de couverture et délais aléatoires avant envoi (mixnet écarté : passerelles, dépendances lourdes, fin du pair à pair)
   - ✅ Trame de bourrage dans le protocole entre pairs : de la taille exacte d'un message court, acquittée puis jetée sans rien écrire (`src/protocole.rs`, cible de fuzzing `trame`)
   - ✅ Horloge aléatoire (loi de Poisson, 2 min en moyenne) : à chaque tic, les vrais messages en attente pour un destinataire partent (celui qui attend depuis le plus longtemps : un envoi de groupe s'étale sur plusieurs tics), sinon un faux vers un contact au hasard ; les vrais messages remplacent les faux (`src/reseau.rs`)
   - ✅ Niveau réglable à chaud (`/couverture`, `tavern-cli couverture`) : arrêt, léger (2 min), fort (20 s) ; enregistré chiffré (`reglages.tvg`), « léger » par défaut
9. ✅ Camouflage réseau : ponts WebTunnel, remplissage par paliers
   - ✅ Ponts WebTunnel en Rust pur (`src/webtunnel.rs`, cible de fuzzing `webtunnel`) : serveur SOCKS local pour arti (transport « non géré »), TLS par RustCrypto avec les autorités de Mozilla (`webpki-roots`) ou l'empreinte `cert=`, même requête que le client Go ; `tavern-cli ponts`, `/ponts` ; Tor n'entre que par les ponts
   - ✅ Remplissage des fichiers par paliers (Padmé, surcoût de 12 % au plus, plafonné à un morceau de 1 Mio) (`envelope::blocs_remplis`)
   - Plus tard : obfs4, quand une implémentation Rust aura mûri (aujourd'hui un seul fork récent, non audité) ; Elligator, seulement si une enveloppe quitte un jour Tor
10. ✅ Découverte restreinte : le service onion ne se laisse joindre que par les contacts
    (clés d'autorisation des clients Tor), pour que ta présence ne soit plus visible
    de qui n'a que ta clé publique
    - ✅ Clé de découverte par couple et par sens, dérivée des clés X25519 d'identité
      (HKDF, `taverne-v2/decouverte`) : chacun la calcule de son côté, le bundle ne change pas
      (`Identity::secret_decouverte`) ; le moteur la remet à Tor, en mémoire, avant de joindre
      un contact ou un membre de groupe (`tor::joindre`). Sans effet sur un service encore ouvert
    - ✅ Service restreint (0.13, option `restricted-discovery` de `tor-hsservice`) : seuls les
      contacts et les membres de tes groupes (160 au plus) lisent ton descripteur ; liste rechargée
      à chaud à chaque relève (`tor::restreindre`), clé jetable si elle est vide ; ajout mutuel
      obligatoire, un message à qui ne t'a pas encore ajouté attend dans la file d'envoi ; test
      sur le vrai réseau (`--ignored restreint`) : refusé sans clé et avec une autre clé.
      Limite : la publication du descripteur reste visible (le retrait d'un contact, d'abord
      différé jusqu'au renouvellement des points d'introduction, est immédiat depuis l'étape 12)
11. ✅ Vers une version exploitable (v0.14) : aucune compatibilité entre versions d'ici là
    - ✅ Nettoyage de l'héritage (migrations et anciens formats retirés)
    - ✅ Revue de sécurité complète : `fsync` du dossier après renommage, identifiant de groupe
      lié à la clé du propriétaire, pièces nommées d'après leur empreinte, enveloppe refusée
      détruite après un avertissement, délais des connexions entrantes, contrôle du module
      des clés ML-KEM (FIPS 203), verrou du dossier de données entre programmes
    - ✅ Interfaces : un collage n'exécute rien et garde ses lignes (salon et fenêtre), relève
      dans un fil à part (`releve::Releveur`)
    - ✅ Chaîne de publication : licence GPL-3.0-or-later, audit des dépendances bloquant
      (`cargo-deny`, exceptions motivées dans `deny.toml`), Rust et actions GitHub figés,
      compilations reproductibles vérifiées par la CI, attestations de provenance (Sigstore)
    - ✅ Modèle de menace écrit ([MODELE-DE-MENACE.md](MODELE-DE-MENACE.md)) ; section « Ce que ça
      protège » présentée adversaire par adversaire
12. ✅ Avant la première version (v0.15) : retrait immédiat, fenêtre complète, historique
    chiffré, ratchet post-quantique
    - ✅ Retrait immédiat : un correspondant retiré (contact supprimé, plus aucun groupe en commun)
      fait relancer le service onion avec de nouveaux points d'introduction (surnom local neuf à
      chaque lancement, état des anciens oublié) ; un ajout reste autorisé à chaud. Test sur le vrai
      réseau (`--ignored revocation`) : le retiré est refusé après la relance, même avec l'ancien
      descripteur. Le service d'une session terminée (panne, nouveaux ponts) s'arrête avec elle
    - ✅ Fenêtre complète : dialogues `membres` (ajouter, retirer, quitter), `contact` (supprimer)
      et `réglages` (couverture, ponts, effacement d'urgence) ; commandes communes au salon et à
      la fenêtre `/ajouter`, `/retirer`, `/partir`, `/supprimer`, chaque action destructrice
      confirmée, vérifiée avant la question (`Client::verifier`) et exécutée au même endroit
      (`Client::detruire`) ; complétion des membres après `/retirer`
    - ✅ Historique chiffré (`src/historique.rs`) : tranches de 64 Kio de taille fixe par
      conversation, liées à leur dossier et à leur rang (AAD), dernière tranche seule réécrite ;
      écrit par le client (CLI, salon, fenêtre) ; durée réglable (sans limite par défaut, 1 an à
      1 jour, arrêt), raccourcie après confirmation ; `/oublier` et « Oublier l'historique… » ;
      contact supprimé avec son historique ; relu au démarrage (2000 lignes) puis en remontant
      (PageHaut, « plus ancien… ») ; cible de fuzzing `historique`
    - ✅ Ratchet post-quantique : à chaque pas du cliquet DH, une clé ML-KEM-768 neuve et un
      chiffré ML-KEM (vers la dernière clé reçue ; au premier pas, celle de la prekey) dans
      l'en-tête chiffré, `KDF_RK(rk, DH || secret ML-KEM)` ; guérison post-quantique. En-tête de
      3472 octets (texte court : 7584). Clé ML-KEM reçue vérifiée (coefficients < q) avant tout
      calcul ; clés privées ML-KEM effacées de la mémoire (option `zeroize` de `ml-kem`) ;
      cible de fuzzing `en_tete`
13. ✅ Authentification post-quantique (v0.16), sans signature : messages toujours niables,
    tailles d'enveloppe inchangées
    - ✅ Clé ML-KEM-768 à long terme dans l'identité et l'empreinte ; premier pas du ratchet
      encapsulé vers elle dans chaque sens, clé annoncée par l'initiateur vérifiée ; session
      confirmée au deuxième pas chez le répondant (`Ratchet::confirmee`)
    - ✅ Sessions confirmées d'abord (3 confirmées et 2 à confirmer par contact) ; relance
      automatique (message de contrôle vide, ou listes de groupe renvoyées par le propriétaire) ;
      listes de groupe acceptées du seul propriétaire, par une session confirmée
    - ✅ Marque « ? » des messages d'une session à confirmer, retirée à la confirmation : salon,
      fenêtre, CLI et historique (`confirmees.tvc`, couvert par la cible de fuzzing `historique`)
14. ✅ Pair réseau post-quantique (protocole TVT2, v0.17) : chaque connexion entre pairs
    authentifiée, dans les deux sens, par les clés à long terme de l'empreinte, puis chiffrée
    - ✅ Canal (`src/canal.rs`, cible de fuzzing `canal`) : poignée de main hybride sans
      signature (ML-KEM-768 vers la clé à long terme de chacun et vers une clé éphémère, X25519
      éphémères et à long terme) ; identité du client lisible du seul service ; client inconnu
      traité comme un faux client (rien ne dit à qui tente s'il est un contact) ;
      enregistrements XChaCha20-Poly1305, une clé et un compteur par sens
    - ✅ Moteur réseau en TVT2 (`src/reseau.rs`, `src/protocole.rs`) : chaque connexion (vrai
      message comme faux) ouvre le canal ; trames et accusés y passent chiffrés, un objet ne
      quitte la file d'envoi que sur l'accusé du vrai destinataire ; le service ne range rien
      avant d'avoir authentifié le client, ni rien d'un pair qui n'est pas un correspondant ;
      un faux message garde, dans chaque sens, la taille exacte d'un message court ; essai sur
      le vrai réseau (`--ignored tvt2`) : objet et faux message livrés par un service restreint
    - ✅ Part de la file d'arrivée par expéditeur : chaque objet est rangé au nom du pair
      authentifié (dans l'en-tête chiffré du fichier), 1 000 places par expéditeur en plus de
      la borne de 20 000 ; un correspondant qui remplit la file ne bloque que lui-même

## Licence

Copyright © 2026 les auteurs de tavern.

tavern est un logiciel libre, sous licence **GNU GPL version 3 ou ultérieure**
(`GPL-3.0-or-later`, texte complet dans [LICENSE](LICENSE)) : tu peux l'utiliser, l'étudier,
le modifier et le redistribuer. Qui redistribue tavern, modifié ou non, doit le faire sous la
même licence et fournir son code source : un binaire dérivé reste vérifiable. tavern est
fourni **sans aucune garantie**, dans les limites permises par la loi.

Polices intégrées à la fenêtre : Minecraft Standard et Minecraft Standard Bold, de Polda18,
dédiées au domaine public (CC0, voir [assets/polices/LISEZMOI.md](assets/polices/LISEZMOI.md)) ;
et celles d'egui (crate `epaint_default_fonts`), sous leurs licences libres (voir `deny.toml`).
