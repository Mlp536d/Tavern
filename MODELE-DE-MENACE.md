# Modèle de menace de tavern

Ce document dit **contre qui** tavern protège, **ce qu'il protège**, sur quelles **hypothèses**
il repose, et **ce qu'il ne protège pas**. Il décrit la version en cours ; le README détaille
les mécanismes. tavern n'a pas encore été audité par un tiers.

## Ce qu'on protège

| Bien | Exemple |
|---|---|
| Le contenu | textes, fichiers, dossiers, noms de fichiers, noms et membres des groupes |
| Les métadonnées | qui écrit à qui, quand, combien, de quelle taille ; qu'une conversation existe |
| L'identité réseau | ton adresse IP et celle de tes contacts |
| La présence | le fait que tu utilises tavern, ou qu'il tourne en ce moment |
| Les données au repos | le dossier de données sur ton disque (clé USB comprise) |
| L'intégrité | un message reçu est bien celui que ton contact a écrit, ni modifié, ni rejoué |

## Hypothèses

tavern ne protège que si elles tiennent :

1. **Ton appareil est sain pendant que tavern tourne** : pas de logiciel espion, pas d'accès
   d'un tiers à ta session ouverte. Un système compromis lit tout ce que tu lis.
2. **Ta phrase de passe est forte** (12 caractères au moins, imposés ; une phrase de plusieurs
   mots vaut mieux) : c'est elle qui protège le dossier de données (Argon2id, 64 Mio).
3. **Vous avez comparé vos empreintes hors bande** (de vive voix, idéalement) au premier
   contact. Sans cette comparaison, qui a fait passer la clé publique peut l'avoir remplacée.
   L'empreinte couvre les trois clés à long terme (X25519, Ed25519, ML-KEM-768).
4. **L'aléa du système** (le générateur du système d'exploitation) est sûr.
5. **Tor** fait ce qu'il promet : les circuits cachent les adresses IP des deux côtés.
6. **Les primitives** tiennent : X25519, ML-KEM-768, Ed25519, XChaCha20-Poly1305, SHA-256,
   HKDF, Argon2id, et leurs implémentations (RustCrypto, dalek, arti).

## Adversaires

Pour chacun : ce qu'il obtient, ce qu'il n'obtient pas.

### Un observateur de ton réseau (Wi-Fi, fournisseur d'accès, employeur)

- **N'obtient pas** : le contenu, tes correspondants, leurs adresses, l'heure ni la taille de
  tes messages. Tout passe par Tor ; le trafic de couverture (envois à intervalles aléatoires,
  faux messages de la taille d'un vrai) cache quand et combien tu écris.
- **Obtient** : que tu utilises Tor (ou, avec un pont WebTunnel, une connexion HTTPS vers un
  site), et la quantité totale de trafic. La couverture ne protège que tant que tavern est
  ouvert.

### Un censeur qui bloque Tor

- Les ponts **WebTunnel** font passer la connexion pour la visite d'un site HTTPS.
- **Limite** : la poignée de main TLS est celle de rustls, pas celle d'un navigateur ; un
  censeur qui classe les empreintes TLS (JA3/JA4) peut la distinguer. Le nom du site passe en
  clair (DNS, SNI), comme pour toute visite. obfs4 n'est pas encore disponible en Rust pur.

### Un adversaire qui voit tout le réseau (global, passif)

- **Obtient peut-être** : en recoupant les connexions aux deux bouts du réseau Tor dans le
  temps, qui parle à qui. Tor n'est pas conçu contre cet adversaire, et tavern n'utilise pas
  de mixnet. La couverture brouille le signal sans l'effacer.

### Un inconnu qui a ta clé publique

Ta clé publique donne ton adresse onion.

- **N'obtient pas** : la façon de te joindre (découverte restreinte : ton service ne publie ses
  points d'introduction que chiffrés pour tes contacts et les membres de tes groupes). Il ne
  peut ni t'écrire, ni déposer d'objets chez toi, ni remplir ta file d'arrivée.
- **Obtient** : que ton descripteur est publié, donc que tavern a tourné récemment (à quelques
  heures près). Ne donne ta clé `taverne2:` qu'à tes contacts.

### Un contact, ou un membre d'un groupe, malveillant

- **N'obtient pas** : la preuve, pour un tiers, que tu as écrit un message (niabilité, aucune
  signature) ; l'usurpation d'un autre membre ; le remplacement d'une pièce jointe envoyée par
  un tiers (pièces nommées d'après leur empreinte) ; la copie d'un groupe sous le même
  identifiant (identifiant lié à la clé du propriétaire) ; la diffusion d'une liste de groupe
  à la place du propriétaire (une liste n'est acceptée que de lui, par une session confirmée) ; l'exécution de quoi que ce soit chez
  toi (textes nettoyés des séquences d'échappement et des contrôles bidi, noms de fichiers
  assainis, archives vérifiées avant extraction, fichiers reçus jamais ouverts automatiquement,
  rien n'est exécuté d'un collage).
- **Obtient** : tout ce que tu lui écris, évidemment, et la possibilité de le divulguer (sans
  preuve cryptographique). Il sait aussi quand tu es en ligne : il peut joindre ton service, et
  le canal TVT2 lui dit qui le joint (tes faux messages de couverture lui arrivent à ton nom,
  comme les vrais). Il peut t'envoyer beaucoup, sans bloquer les autres : il n'a que
  sa part de la file d'arrivée (1 000 objets, rangés à son nom authentifié par le canal),
  objets d'environ 1 Mio au plus, fichiers de 256 Mio au plus, connexions coupées si trop
  lentes. Limite : un propriétaire de groupe qui y ajoute de faux membres multiplie ses parts,
  jusqu'à la borne de la file entière (20 000 objets, détruits après 7 jours sans relève).
- **Retrait** : supprimer un contact (ou ne plus partager aucun groupe avec un membre) relance
  ton service onion avec de nouveaux points d'introduction : son accès est coupé aussitôt, même
  avec le descripteur qu'il a gardé.

### Des relais Tor malveillants

- **N'obtiennent pas** : le contenu (chiffré de bout en bout, en plus du chiffrement de Tor),
  ni l'adresse IP des deux bouts (circuits de rendez-vous).
- Ils peuvent retarder, couper ou refuser des connexions : un message attend alors, chiffré,
  et repart plus tard ; les accusés de livraison disent ce qui est arrivé.

### Le voleur d'un appareil éteint (ou d'une clé USB)

- **N'obtient pas** : quoi que ce soit du dossier de données sans la phrase de passe (contacts
  et leurs noms, sessions, groupes, fichiers reçus et leurs noms, messages en attente,
  historique, tout est chiffré), sauf ta clé publique `identite.pub`, faite pour être donnée.
- **Obtient** : le nombre de contacts et de groupes, la taille approchée des fichiers reçus,
  le nombre de conversations gardées dans l'historique et leur volume (par paliers de 64 Kio),
  la date des fichiers (dont la dernière écriture dans chaque conversation). Avec ta phrase de
  passe, il obtient tout ce qui y est encore, **historique compris** : une durée courte
  (`/historique 7j`) ou `arret` limite ce qu'il y trouve.
- **Effacement d'urgence** (triple Échap, `/effacer`, `tavern-cli effacer`) : détruit d'abord la
  clé d'identité. Sur un SSD ou un système de fichiers journalisé, des blocs peuvent survivre :
  c'est le chiffrement qui protège vraiment.

### Le voleur d'un appareil allumé, ou qui obtient tes clés plus tard

- **Forward secrecy** : les messages déjà relevés restent illisibles (leurs clés sont
  effacées), **sauf ce que garde l'historique** : il est chiffré avec une clé dérivée de ton
  identité, donc lisible par qui obtient ta phrase de passe. Sa durée est réglable, jusqu'à ne
  rien garder (`arret`). Le tout premier message d'une conversation ne l'obtient qu'à l'effacement de la
  prekey utilisée (90 jours après son remplacement).
- **Guérison** : qui a volé l'état d'une session le perd dès l'aller-retour suivant, même s'il
  sait casser X25519 : chaque pas mêle aussi un secret ML-KEM neuf.
- **Limite** : restaurer une vieille copie du dossier ramène d'anciennes clés.

### Un attaquant quantique (« stocker maintenant, déchiffrer plus tard », ou actif demain)

- **N'obtient pas** le contenu enregistré aujourd'hui : la clé racine de chaque session dépend
  de ML-KEM-768, à l'ouverture (poignée de main) puis à chaque pas du cliquet (une clé ML-KEM
  neuve par pas). Avec l'état volé d'une session, il la perd au pas suivant.
- **N'obtient pas** de se faire passer pour un contact : chaque identité a une clé ML-KEM-768
  à long terme, couverte par l'empreinte, et le premier pas du cliquet, dans chaque sens, est
  encapsulé vers elle. En cassant X25519, il peut ouvrir une session au nom d'un contact, mais
  pas la **confirmer** : la réponse lui est illisible, et rien de ce qu'il écrit ensuite n'est
  accepté. Une session à confirmer ne chasse pas les vraies, et on n'y écrit que faute d'autre.
- **Limite** : les messages d'une session pas encore confirmée ne sont authentifiés que par
  X25519. Ils portent un « ? » jusqu'à l'aller-retour suivant, échangé tout seul (une relance
  vide de chaque côté, à la relève) ; une session jamais confirmée garde ses « ? ». Une liste
  de groupe n'est acceptée que par une session confirmée de son propriétaire.
- **N'obtient pas**, en se faisant passer pour le service onion d'un contact, tes enveloppes
  ni un accusé de livraison `✓` trompeur : chaque connexion entre pairs passe dans le canal
  TVT2, dont la poignée de main encapsule vers la clé ML-KEM-768 à long terme de chaque côté.
  Le message reste dans ta file d'envoi. De même, il ne dépose rien chez toi au nom d'un
  contact.
- **Limite** : Tor lui-même reste classique (X25519, Ed25519). Un attaquant quantique pourrait
  passer la découverte restreinte, ou, s'il enregistre le trafic aujourd'hui, retrouver plus
  tard à quel service onion tu te connectais. Le contenu, et l'identité qui se présente dans le
  canal, restent hors d'atteinte.

### La chaîne d'approvisionnement

- Dépendances : Rust pur (sauf SQLite, exigé par Tor, embarqué), crates.io seulement, audit
  bloquant des failles connues et des licences (`cargo-deny`), fuzzing des parseurs.
- Publications : version de Rust et actions de CI figées, compilations reproductibles vérifiées
  en CI, attestations de provenance (Sigstore) : on peut vérifier qu'un binaire sort de tel
  commit, et le recompiler soi-même à l'identique.
