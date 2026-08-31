"""Blog corpus for the WordPress honeypot: posts, pages, media and taxonomies.

Split out of `app.py` on 2026-08-05. The operator ran a real session against the
honeypot and reported that the site did not carry enough content to be worth
attacking: six posts, all published in the same three weeks of April 2026, not a
single `<img>` anywhere, and a sidebar whose category counts contradicted both
the REST API and the posts themselves.

Everything here is derived from one place on purpose. Category counts, tag
counts, month archives, comment counts, pagination and the REST payloads are all
computed from `POSTS` at import time, so a seventh post cannot silently leave the
sidebar claiming six. The previous version hard-coded those numbers in the
template and they had already drifted apart on three surfaces.

The text is French because the site is French. That is the second of the two
documented exceptions to the English-only rule (the first is the SOC triage
prompt); lure content has to read as native or it is not lure content.
"""
from __future__ import annotations

from typing import Any

# Authors. Two, which is what a hobby blog with a co-writer looks like. They are
# the enumeration surface for /wp-json/wp/v2/users and /author/{name}/.
AUTHORS: dict[str, dict] = {
    "thomas": {
        "display_name": "Thomas",
        "id": 1,
        "bio": "Amateur de jardinage, de vélo ancien et de photos en noir et blanc. "
               "J'habite dans une petite ville sur la Loire.",
        "avatar": "TH",
        "registered": "2025-07-02T09:14:00",
    },
    "marie": {
        "display_name": "Marie",
        "id": 2,
        "bio": "Passionnée de lecture et de cuisine. Amie de Thomas depuis le lycée.",
        "avatar": "MA",
        "registered": "2025-08-19T20:03:00",
    },
}

# Media library.
#
# `full` is 1024x683 rather than a camera-sized original on purpose: WordPress
# only generates the intermediate sizes that are *smaller* than the upload, so
# declaring a 1024 original and shipping 768/300/150 beside it is exactly the set
# a real install would hold. Declaring a 2560 original and not shipping it would
# leave a 404 in every srcset.
#
# `scene` is read only by scripts/gen_honeypot_media.py, which renders the JPEG
# bytes. The images are synthetic and are documented as such in the journal.
FULL_W, FULL_H = 1024, 683
VARIANTS: tuple[tuple[int, int], ...] = ((768, 512), (300, 200), (150, 150))

MEDIA: dict[int, dict] = {
    10: {"slug": "cagette-de-courgettes", "dir": "2025/08", "scene": "garden_harvest",
         "title": "Cagette de courgettes",
         "alt": "Une cagette en bois remplie de courgettes vertes posée sur une table de jardin",
         "caption": "La récolte d'un seul matin, et il en restait sur le pied.",
         "uploaded": "2025-08-14T07:38:12"},
    13: {"slug": "bassine-de-mirabelles", "dir": "2025/08", "scene": "kitchen_warm",
         "title": "Bassine de mirabelles",
         "alt": "Mirabelles jaunes dans une bassine en cuivre",
         "caption": "La bassine en cuivre, qui ne sort qu'une fois par an.",
         "uploaded": "2025-08-29T16:04:41"},
    18: {"slug": "breze-galeries", "dir": "2025/09", "scene": "stone_corridor",
         "title": "Galeries de Brézé",
         "alt": "Couloir taillé dans le tuffeau sous le château de Brézé",
         "caption": "Le pressoir est au bout de la galerie, on ne le voit pas d'ici.",
         "uploaded": "2025-09-23T18:22:07"},
    22: {"slug": "kodak-gold-perime", "dir": "2025/10", "scene": "faded_color",
         "title": "Kodak Gold périmé",
         "alt": "Photo couleur voilée de vert, prise avec un film périmé",
         "caption": "Le liseré clair en bas vient du chargement, pas du film.",
         "uploaded": "2025-10-07T21:11:53"},
    28: {"slug": "soupe-potimarron", "dir": "2025/11", "scene": "kitchen_warm",
         "title": "Soupe de potimarron",
         "alt": "Bol de soupe de potimarron orange sur une nappe claire",
         "caption": "Le bol est ébréché depuis un déménagement de 2014.",
         "uploaded": "2025-11-15T19:47:30"},
    35: {"slug": "potager-gelee", "dir": "2026/01", "scene": "frost",
         "title": "Le potager sous la gelée",
         "alt": "Rangs de poireaux couverts de givre au petit matin",
         "caption": "Les poireaux n'ont rien senti passer.",
         "uploaded": "2026-01-20T08:51:19"},
    39: {"slug": "volet-demonte", "dir": "2026/02", "scene": "workshop",
         "title": "Volet démonté",
         "alt": "Volet en bois posé sur deux tréteaux dans un garage",
         "caption": "L'écharpe fendue est la barre du dessus, à contre-jour.",
         "uploaded": "2026-02-10T15:29:44"},
    46: {"slug": "marche-de-saumur", "dir": "2026/03", "scene": "market",
         "title": "Le marché de Saumur",
         "alt": "Étals de légumes sous les halles de Saumur un samedi matin",
         "caption": "L'étal de gauche vend le même chèvre depuis quinze ans.",
         "uploaded": "2026-03-17T11:16:02"},
    50: {"slug": "rue-du-puits", "dir": "2026/04", "scene": "street_bw",
         "title": "Rue du Puits",
         "alt": "Ruelle pavée en noir et blanc, avec un chat assis sur un seuil",
         "caption": "Il n'a pas bougé pendant que je faisais le point.",
         "uploaded": "2026-04-02T10:58:36"},
    51: {"slug": "escalier-vieux-quartier", "dir": "2026/04", "scene": "street_bw",
         "title": "Escalier du vieux quartier",
         "alt": "Escalier de pierre en noir et blanc, ombres obliques du matin",
         "caption": "Sept heures et demie, la seule heure où cet escalier est vide.",
         "uploaded": "2026-04-02T11:02:14"},
    57: {"slug": "derailleur-shimano", "dir": "2026/04", "scene": "workshop",
         "title": "Dérailleur Shimano",
         "alt": "Dérailleur arrière Shimano d'occasion posé sur un établi",
         "caption": "Les deux petites vis de réglage sont en haut à droite.",
         "uploaded": "2026-04-12T17:44:58"},
    61: {"slug": "godets-de-semis", "dir": "2026/04", "scene": "garden_seedlings",
         "title": "Godets de semis",
         "alt": "Godets de semis de tomates alignés devant une fenêtre",
         "caption": "Les Green Zebra sont à gauche, les Roma au fond.",
         "uploaded": "2026-04-18T13:52:27"},
    65: {"slug": "levee-de-loire", "dir": "2026/04", "scene": "river",
         "title": "La levée de Loire",
         "alt": "Chemin de la levée de Loire un jour gris, berges inondées",
         "caption": "L'eau était montée jusqu'aux premiers saules.",
         "uploaded": "2026-04-22T14:09:51"},
    69: {"slug": "tarte-aux-pommes", "dir": "2026/04", "scene": "kitchen_warm",
         "title": "Tarte aux pommes",
         "alt": "Tarte aux pommes en rosace sortie du four",
         "caption": "La rosace n'est jamais régulière, ça n'a aucune importance.",
         "uploaded": "2026-04-24T11:26:05"},
    76: {"slug": "boucle-du-thouet", "dir": "2026/06", "scene": "river",
         "title": "La boucle du Thouet",
         "alt": "Petite route bordée de peupliers le long du Thouet",
         "caption": "Un peuplier sur deux a été abattu cet hiver, ça se voit encore.",
         "uploaded": "2026-06-09T18:38:20"},
    83: {"slug": "orage-14-juillet", "dir": "2026/07", "scene": "storm_sky",
         "title": "L'orage du 14 juillet",
         "alt": "Ciel d'orage violet au-dessus d'un jardin, en fin de journée",
         "caption": "Prise depuis la porte du garage, je n'ai pas voulu sortir.",
         "uploaded": "2026-07-18T20:14:33"},
    87: {"slug": "cuve-de-developpement", "dir": "2026/07", "scene": "darkroom",
         "title": "Cuve de développement",
         "alt": "Cuve de développement Paterson et thermomètre sur un plan de travail",
         "caption": "La cuve, le thermomètre, et un minuteur de cuisine.",
         "uploaded": "2026-07-28T22:41:16"},
}


def media_filename(attachment_id: int, width: int | None = None,
                   height: int | None = None) -> str:
    """`slug.jpg` for the original, `slug-300x200.jpg` for a generated size.

    That suffix convention is WordPress's own, and it is what makes an uploads
    directory listing recognisable to anyone who has seen one before.
    """
    item = MEDIA[attachment_id]
    if width is None or height is None:
        return f"{item['slug']}.jpg"
    return f"{item['slug']}-{width}x{height}.jpg"


def media_url(attachment_id: int, width: int | None = None,
              height: int | None = None) -> str:
    """Root-relative URL under /wp-content/uploads/YYYY/MM/.

    Root-relative rather than the absolute canonical URL a real install emits.
    The blog advertises a domain it does not own the DNS for, so absolute image
    URLs would resolve nowhere: every visitor would see broken images and, worse
    for us, not a single image request would ever reach the honeypot to be
    logged. The canonical domain still appears where it is only read and never
    fetched (feeds, sitemap, oEmbed, rel=canonical).
    """
    item = MEDIA[attachment_id]
    return f"/wp-content/uploads/{item['dir']}/{media_filename(attachment_id, width, height)}"


def image_block(attachment_id: int, size_class: str = "large") -> str:
    """A WordPress 6.4 core image block, with the attributes the editor writes.

    `loading`, `decoding`, the explicit width/height, `wp-image-{id}` and the
    srcset/sizes pair are all emitted by core; a figure missing them reads as
    hand-written HTML rather than as something a block editor produced.
    """
    item = MEDIA[attachment_id]
    srcset = ", ".join(
        [f"{media_url(attachment_id)} {FULL_W}w"]
        + [f"{media_url(attachment_id, w, h)} {w}w" for w, h in VARIANTS if w != h]
    )
    caption = item.get("caption", "")
    figcaption = (f'<figcaption class="wp-element-caption">{caption}</figcaption>'
                  if caption else "")
    return (
        f'<figure class="wp-block-image size-{size_class}">'
        f'<img loading="lazy" decoding="async" width="{FULL_W}" height="{FULL_H}" '
        f'src="{media_url(attachment_id)}" alt="{item["alt"]}" '
        f'class="wp-image-{attachment_id}" '
        f'srcset="{srcset}" '
        f'sizes="(max-width: {FULL_W}px) 100vw, {FULL_W}px" />'
        f'{figcaption}</figure>'
    )


# Posts, oldest first.
#
# Written oldest first because that is the order they were lived in and it keeps
# the callbacks between them straight; `POSTS` below is rebuilt newest first,
# which is the order every WordPress surface renders.
#
# `comment_count` is deliberately absent: it is derived from the comment list at
# the bottom of this file. Two posts used to announce more comments than they
# displayed, which is visible to anyone who counts.
_POSTS_SOURCE: list[dict[str, Any]] = [
    {
        "id": 9,
        "slug": "encore-des-courgettes",
        "title": "Encore des courgettes",
        "author": "thomas", "author_id": 1,
        "date": "14 août 2025",
        "date_gmt": "2025-08-14T07:42:19",
        "cat": "Jardin", "cat_slug": "jardin",
        "tags": ["courgettes", "potager", "recolte"],
        "media": [10],
        "excerpt": "Quatre pieds, c'était deux de trop. Je donne des courgettes à tout le quartier depuis quinze jours.",
        "content": (
            "<p>Quatre pieds, c'était deux de trop. Je le savais en les plantant, on me l'avait dit, "
            "et je les ai plantés quand même parce qu'il restait de la place au fond du carré. "
            "Depuis quinze jours je donne des courgettes à tout le monde : la voisine, le collègue "
            "de Marie, le type qui vient relever le compteur.</p>"
            + image_block(10) +
            "<p>Il y en a une que j'ai ratée sous une feuille et qui a fait quarante centimètres. "
            "Elle est immangeable, la peau est dure comme du bois et l'intérieur n'est que des "
            "pépins. Je l'ai laissée sur le tas de compost, elle y est toujours.</p>"
            "<p>Le congélateur est plein de ratatouille. L'an prochain, deux pieds, et je m'y tiens.</p>"
        ),
        "comments": [
            {"id": 101, "author": "Nathalie", "avatar": "NA", "date": "14 août 2025",
             "date_gmt": "2025-08-14T18:26:40",
             "text": "Râpée crue avec du citron et de l'huile d'olive, ça change de la ratatouille. "
                     "C'est le seul moyen que j'ai trouvé pour en écouler autant."},
            {"id": 102, "author": "Jean-Mi", "avatar": "JM", "date": "15 août 2025",
             "date_gmt": "2025-08-15T09:03:11",
             "text": "Deux pieds tu diras la même chose l'année d'après. On dit tous ça."},
        ],
    },
    {
        "id": 12,
        "slug": "confiture-de-mirabelles-ratee",
        "title": "Ma confiture de mirabelles n'a pas pris",
        "author": "thomas", "author_id": 1,
        "date": "29 août 2025",
        "date_gmt": "2025-08-29T16:11:08",
        "cat": "Cuisine", "cat_slug": "cuisine",
        "tags": ["confiture", "mirabelles", "rate"],
        "media": [13],
        "excerpt": "Trois kilos de mirabelles, six pots, et rien qui ait pris. Je mets ça sur le compte de la cuisson.",
        "content": (
            "<p>Trois kilos de mirabelles ramassées chez le père de Marie, six pots stérilisés la "
            "veille, et au matin rien n'avait pris. Ça coule quand on penche le pot. "
            "Techniquement c'est du sirop avec des morceaux dedans.</p>"
            + image_block(13) +
            "<p>Je pense que j'ai arrêté la cuisson trop tôt. J'ai fait le test de la goutte sur "
            "l'assiette froide, elle m'a paru figée, mais l'assiette sortait du congélateur et "
            "n'importe quoi fige sur une assiette qui sort du congélateur. La mirabelle est pauvre "
            "en pectine, il aurait fallu insister ou mettre une pomme.</p>"
            "<p>On mange ça sur du fromage blanc et personne ne se plaint. Je ne recuis pas, "
            "j'ai lu que ça tourne au caramel et je préfère un sirop honnête à un caramel raté.</p>"
        ),
        "comments": [
            {"id": 103, "author": "Claire", "avatar": "CL", "date": "30 août 2025",
             "date_gmt": "2025-08-30T08:44:52",
             "text": "Le jus d'un citron pour un kilo de fruits, ça sauve à peu près tout. "
                     "Ma mère en mettait dans tout, même dans la confiture de fraises."},
            {"id": 104, "author": "Marie", "avatar": "MA", "date": "30 août 2025",
             "date_gmt": "2025-08-30T12:19:37",
             "text": "Mon père a redemandé des nouvelles de ses mirabelles. Je ne lui ai rien dit."},
            {"id": 105, "author": "Bruno", "avatar": "BR", "date": "2 septembre 2025",
             "date_gmt": "2025-09-02T21:07:03",
             "text": "Tu peux la recuire avec un sachet d'agar-agar, deux grammes par litre. "
                     "Ça marche, c'est juste moins souple qu'une vraie prise à la pectine."},
        ],
    },
    {
        "id": 15,
        "slug": "changer-les-patins-de-frein",
        "title": "Changer les patins de frein",
        "author": "thomas", "author_id": 1,
        "date": "11 septembre 2025",
        "date_gmt": "2025-09-11T18:07:44",
        "cat": "Vélo", "cat_slug": "velo",
        "tags": ["velo", "reparation", "freins"],
        "media": [],
        "excerpt": "Sept euros la paire et vingt minutes de travail. J'avais commandé la mauvaise référence, évidemment.",
        "content": (
            "<p>Les patins arrière étaient usés jusqu'à la rainure, ce qui explique le bruit que "
            "je mettais depuis des mois sur le compte de la jante. Sept euros la paire dans le "
            "magasin de la zone commerciale, vingt minutes de travail une fois qu'on a la bonne "
            "clé de six.</p>"
            "<p>J'avais d'abord commandé des patins pour freins à disque, sans regarder. "
            "Mon vélo est un vieux vélo, il a des patins sur jante. Ça m'a coûté quinze jours "
            "d'attente et le prix du renvoi.</p>"
            "<p>Réglage : le patin doit toucher la jante et pas le pneu, avec la pointe très "
            "légèrement en avant pour éviter le couinement. J'ai mis trois essais à trouver, "
            "et ça couine quand même un peu par temps humide.</p>"
        ),
        "comments": [],
    },
    {
        "id": 17,
        "slug": "chateau-de-breze-septembre",
        "title": "Le château de Brézé un mardi de septembre",
        "author": "thomas", "author_id": 1,
        "date": "23 septembre 2025",
        "date_gmt": "2025-09-23T18:31:26",
        "cat": "Balades", "cat_slug": "balade",
        "tags": ["breze", "chateau", "tuffeau"],
        "media": [18],
        "excerpt": "On y est allés un mardi, il y avait onze visiteurs. Les galeries sous le château valent le détour.",
        "content": (
            "<p>On y est allés un mardi de fin septembre, à l'ouverture. Il y avait onze visiteurs "
            "en tout, j'ai compté sur le parking. Le prix d'entrée pique un peu, quatorze euros, "
            "mais ce qu'on va voir n'est pas le château.</p>"
            "<p>Ce qu'on va voir, c'est ce qu'il y a dessous. Des kilomètres de galeries taillées "
            "dans le tuffeau, avec des écuries, un pressoir, une boulangerie, le tout creusé à la "
            "main sur plusieurs siècles. Il fait onze degrés là-dedans toute l'année et on remonte "
            "avec les mains froides en plein mois de septembre.</p>"
            + image_block(18) +
            "<p>La partie haute est meublée et se visite vite. Les douves sèches font dix-huit "
            "mètres de profondeur, ce qui est le genre de chiffre qu'on retient sans savoir "
            "quoi en faire. Prévoyez des chaussures fermées, le sol des galeries est humide.</p>"
        ),
        "comments": [
            {"id": 106, "author": "Marie", "avatar": "MA", "date": "23 septembre 2025",
             "date_gmt": "2025-09-23T20:55:14",
             "text": "J'avais froid au bout de vingt minutes et tu voulais faire la boucle longue. "
                     "Pour ceux qui liraient ça : prenez une veste."},
            {"id": 107, "author": "Lucas_37", "avatar": "LU", "date": "25 septembre 2025",
             "date_gmt": "2025-09-25T13:38:29",
             "text": "Il y a le même genre de galeries à Doué, en moins spectaculaire mais gratuit. "
                     "Si tu aimes ça il y a de quoi faire dans le coin."},
        ],
    },
    {
        "id": 21,
        "slug": "film-perime-depuis-2011",
        "title": "Un film périmé depuis 2011",
        "author": "thomas", "author_id": 1,
        "date": "7 octobre 2025",
        "date_gmt": "2025-10-07T21:18:35",
        "cat": "Photos", "cat_slug": "photos",
        "tags": ["photo", "argentique", "film-perime"],
        "media": [22],
        "excerpt": "Une pellicule trouvée dans un tiroir, périmée depuis quatorze ans. Sur trente-six vues, quinze sont regardables.",
        "content": (
            "<p>J'ai trouvé une Kodak Gold 200 dans le tiroir du bas, périmée en 2011. "
            "La règle qu'on lit partout, c'est de surexposer d'un diaphragme par décennie de "
            "péremption. J'ai donc shooté à 100 ISO au lieu de 200, ce qui est déjà généreux, "
            "et j'ai quand même perdu la moitié du film.</p>"
            + image_block(22) +
            "<p>Le voile vert vient du film. Je le dis parce que la première réaction du labo a "
            "été de me demander si mon scanner était bien calibré. J'ai fait développer, "
            "les négatifs eux-mêmes sont voilés, ce n'est pas une histoire de numérisation.</p>"
            "<p>Sur trente-six vues, quinze sont regardables et trois me plaisent vraiment. "
            "Le rendu délavé va bien aux façades et pas du tout aux portraits, où tout le monde "
            "a l'air malade. Je garde les deux autres pellicules du tiroir pour des murs.</p>"
        ),
        "comments": [
            {"id": 108, "author": "Yann", "avatar": "YA", "date": "8 octobre 2025",
             "date_gmt": "2025-10-08T07:29:58",
             "text": "Le voile part en partie au scan si tu désactives la correction automatique "
                     "et que tu remontes le canal rouge à la main. Mais bon, autant l'assumer."},
        ],
    },
    {
        "id": 25,
        "slug": "planter-l-ail-avant-la-toussaint",
        "title": "Planter l'ail avant la Toussaint",
        "author": "thomas", "author_id": 1,
        "date": "28 octobre 2025",
        "date_gmt": "2025-10-28T17:03:52",
        "cat": "Jardin", "cat_slug": "jardin",
        "tags": ["ail", "potager", "automne"],
        "media": [],
        "excerpt": "Deux rangs d'ail violet, plantés le week-end avant la Toussaint comme tout le monde ici.",
        "content": (
            "<p>Ici tout le monde plante l'ail le week-end avant la Toussaint et personne ne sait "
            "vraiment pourquoi cette date plutôt qu'une autre. La vraie raison est qu'il lui faut "
            "du froid pour se diviser en gousses, et qu'après la mi-novembre la terre est trop "
            "lourde pour travailler proprement.</p>"
            "<p>Deux rangs d'ail violet de Cadours, acheté en jardinerie parce que celui du "
            "supermarché est traité pour ne pas germer. Gousses enfoncées à trois centimètres, "
            "pointe vers le haut, quinze centimètres entre chaque, trente entre les rangs. "
            "Terre allégée avec du sable, l'ail déteste avoir les pieds dans l'eau.</p>"
            "<p>Rien à faire jusqu'en mars à part enlever les mauvaises herbes. Récolte fin juin, "
            "quand les feuilles jaunissent aux deux tiers.</p>"
        ),
        "comments": [
            {"id": 109, "author": "Jean-Mi", "avatar": "JM", "date": "29 octobre 2025",
             "date_gmt": "2025-10-29T10:12:07",
             "text": "Ne plante jamais deux ans de suite au même endroit, tu ramasses la rouille. "
                     "Trois ans d'écart, quatre si tu peux."},
            {"id": 110, "author": "thomas", "avatar": "TH", "date": "29 octobre 2025",
             "date_gmt": "2025-10-29T19:41:33",
             "text": "C'est noté. Cette année c'est l'ancien carré des haricots, donc ça va."},
        ],
    },
    {
        "id": 27,
        "slug": "soupe-de-potimarron",
        "title": "Soupe de potimarron, sans crème",
        "author": "marie", "author_id": 2,
        "date": "15 novembre 2025",
        "date_gmt": "2025-11-15T19:52:41",
        "cat": "Cuisine", "cat_slug": "cuisine",
        "tags": ["soupe", "potimarron", "recette"],
        "media": [28],
        "excerpt": "On ne pèle pas le potimarron. C'est à peu près la seule chose qu'il faut savoir.",
        "content": (
            "<p>On ne pèle pas le potimarron, la peau devient fondante à la cuisson et c'est elle "
            "qui donne le goût de châtaigne. C'est à peu près la seule chose qu'il faut savoir, "
            "le reste s'improvise.</p>"
            "<p>Un potimarron d'un kilo coupé en gros cubes, deux pommes de terre, un oignon, "
            "de l'eau à hauteur et pas plus. Sel, poivre, une pincée de muscade. Vingt-cinq "
            "minutes à couvert, puis on mixe. Si c'est trop épais on rallonge avec l'eau de "
            "cuisson qu'on a gardée, jamais avec de l'eau froide.</p>"
            + image_block(28) +
            "<p>Thomas met de la crème dans tout et il n'a rien remarqué ce soir-là. "
            "La pomme de terre suffit à donner le velouté. Un filet d'huile de noisette au "
            "moment de servir, si on en a.</p>"
        ),
        "comments": [
            {"id": 111, "author": "Claire", "avatar": "CL", "date": "16 novembre 2025",
             "date_gmt": "2025-11-16T09:58:22",
             "text": "Testée hier soir avec un potiron parce que je n'avais que ça. "
                     "Ce n'est pas pareil, il faut peler et le goût est plus fade."},
            {"id": 112, "author": "Céline", "avatar": "CE", "date": "18 novembre 2025",
             "date_gmt": "2025-11-18T22:16:49",
             "text": "Les graines grillées au four avec un peu de sel, ça fait l'apéritif "
                     "pendant que la soupe cuit."},
        ],
    },
    {
        "id": 31,
        "slug": "simenon-en-decembre",
        "title": "Simenon en décembre",
        "author": "marie", "author_id": 2,
        "date": "6 décembre 2025",
        "date_gmt": "2025-12-06T22:04:17",
        "cat": "Lecture", "cat_slug": "lecture",
        "tags": ["simenon", "litterature", "polar"],
        "media": [],
        "excerpt": "Quatre Maigret en trois semaines. Ce sont des livres courts qu'on lit dans le train sans effort.",
        "content": (
            "<p>Quatre Maigret en trois semaines, ce qui ne veut pas dire grand-chose : ce sont "
            "des livres de cent cinquante pages qu'on lit dans le train entre deux arrêts. "
            "J'ai commencé par <em>Le Chien jaune</em> parce qu'il traînait chez ma mère, "
            "et j'ai enchaîné.</p>"
            "<p>Ce qui me frappe, c'est le peu de place que prend l'enquête. Il pleut, les gens "
            "boivent, quelqu'un ment mal, et l'affaire se dénoue presque par lassitude. "
            "On n'y trouve jamais l'indice décisif que le lecteur aurait pu voir. Ce n'est pas "
            "un défaut, c'est le contrat, et il faut l'accepter pour aimer.</p>"
            "<p>Le seul qui m'ait vraiment tenue est <em>La Neige était sale</em>, qui n'est pas "
            "un Maigret. Beaucoup plus dur, beaucoup moins confortable. À lire avec quelque chose "
            "de léger prévu juste après.</p>"
        ),
        "comments": [
            {"id": 113, "author": "Pierre D.", "avatar": "PD", "date": "8 décembre 2025",
             "date_gmt": "2025-12-08T11:33:05",
             "text": "Il en a écrit quatre-vingt-quinze rien qu'avec Maigret. On peut y passer "
                     "l'hiver entier et il en restera."},
        ],
    },
    {
        "id": 34,
        "slug": "le-potager-sous-la-gelee",
        "title": "Le potager sous la gelée",
        "author": "thomas", "author_id": 1,
        "date": "20 janvier 2026",
        "date_gmt": "2026-01-20T09:07:29",
        "cat": "Jardin", "cat_slug": "jardin",
        "tags": ["gel", "potager", "hiver"],
        "media": [35],
        "excerpt": "Moins six relevés sur la table du jardin. Les poireaux s'en moquent, le reste beaucoup moins.",
        "content": (
            "<p>Moins quatre annoncés, moins six relevés sur la table du jardin au petit matin. "
            "Le thermomètre est en plein air et pas sous abri, donc il exagère un peu, mais "
            "l'herbe était blanche jusqu'à dix heures.</p>"
            + image_block(35) +
            "<p>Les poireaux s'en moquent complètement, c'est même meilleur après une gelée. "
            "Les mâches aussi. Ce qui a souffert, c'est le romarin en pot que j'avais laissé "
            "dehors contre le mur : les pointes ont bruni et je ne sais pas encore s'il "
            "repartira. Le laurier n'a rien.</p>"
            "<p>Rien d'autre à faire qu'attendre. J'ai commandé les graines pour la saison, "
            "trop tôt comme chaque année, et elles sont dans la boîte à chaussures sur le "
            "dessus du frigo.</p>"
        ),
        "comments": [
            {"id": 114, "author": "Nathalie", "avatar": "NA", "date": "21 janvier 2026",
             "date_gmt": "2026-01-21T08:47:12",
             "text": "Ne taille surtout pas le romarin maintenant même s'il est moche. "
                     "Tu attends que ça reparte en avril, sinon tu le finis."},
        ],
    },
    {
        "id": 38,
        "slug": "reparer-un-volet-battant",
        "title": "Réparer un volet battant",
        "author": "thomas", "author_id": 1,
        "date": "10 février 2026",
        "date_gmt": "2026-02-10T15:38:03",
        "modified_gmt": "2026-02-12T09:21:44",
        "cat": "Maison", "cat_slug": "maison",
        "tags": ["bricolage", "bois", "volet"],
        "media": [39],
        "excerpt": "Une écharpe fendue et deux gonds qui avaient joué. Une journée entière pour un volet.",
        "content": (
            "<p>Le volet de la chambre ne fermait plus, il frottait en bas à droite d'un bon "
            "centimètre. Je pensais à un gond descendu, c'était en fait l'écharpe, la barre "
            "en diagonale, qui s'était fendue le long du fil. Sans elle le volet devient un "
            "parallélogramme et s'affaisse.</p>"
            + image_block(39) +
            "<p>Démonté, posé sur deux tréteaux dans le garage. J'ai remplacé l'écharpe par une "
            "planche de sapin de la même section, coupée à l'onglet aux deux bouts, vissée dans "
            "les traverses avec des vis à bois de cinquante. Le plus long a été de dégager les "
            "vieilles vis, dont trois avaient la tête arrondie.</p>"
            "<p>Deux couches de peinture microporeuse pendant que c'était à plat, ce qui est "
            "beaucoup plus facile qu'en place. Remonté le surlendemain, une fois sec. "
            "Il ferme, et il ne frotte plus. Une journée entière pour un volet, mais un "
            "menuisier ne serait pas venu pour ça.</p>"
        ),
        "comments": [
            {"id": 115, "author": "Fred", "avatar": "FR", "date": "11 février 2026",
             "date_gmt": "2026-02-11T18:52:36",
             "text": "L'écharpe doit partir du bas côté gonds et monter vers le haut côté "
                     "ouverture, sinon elle travaille en traction et elle refend. C'est le "
                     "sens qui compte, pas la section."},
            {"id": 116, "author": "thomas", "avatar": "TH", "date": "12 février 2026",
             "date_gmt": "2026-02-12T09:19:58",
             "text": "Je l'ai remontée dans le mauvais sens. J'ai corrigé le billet, "
                     "et je redescendrai le volet ce week-end."},
        ],
    },
    {
        "id": 42,
        "slug": "tailler-les-pommiers",
        "title": "Tailler les pommiers, deuxième essai",
        "author": "thomas", "author_id": 1,
        "date": "24 février 2026",
        "date_gmt": "2026-02-24T16:44:58",
        "cat": "Jardin", "cat_slug": "jardin",
        "tags": ["pommiers", "taille", "verger"],
        "media": [],
        "excerpt": "L'an dernier j'avais taillé n'importe comment et je n'ai eu presque aucune pomme. Cette fois j'ai lu avant.",
        "content": (
            "<p>L'an dernier j'ai taillé les deux pommiers au jugé, en enlevant ce qui me "
            "gênait pour passer la tondeuse. J'ai eu onze pommes sur les deux arbres. "
            "Le rapport de cause à effet a mis un an à me traverser l'esprit.</p>"
            "<p>Cette fois j'ai lu avant. Le pommier fructifie sur du bois de deux ans et plus, "
            "sur des petites branches courtes et ridées qu'on appelle des lambourdes. "
            "Ce que j'avais coupé l'an dernier, ce sont exactement celles-là, parce qu'elles "
            "ont l'air mortes quand on n'y connaît rien.</p>"
            "<p>Donc : on enlève le bois mort, ce qui se croise, ce qui pousse vers l'intérieur, "
            "et les gourmands verticaux. On ne touche pas au reste. J'ai coupé quatre fois moins "
            "que l'an dernier et l'arbre a l'air à peine différent, ce qui est apparemment le "
            "signe qu'on a bien fait.</p>"
            "<p>Verdict en septembre.</p>"
        ),
        "comments": [
            {"id": 117, "author": "Jean-Mi", "avatar": "JM", "date": "25 février 2026",
             "date_gmt": "2026-02-25T07:36:41",
             "text": "Onze pommes, tu as de la chance. La première année j'en ai eu deux et "
                     "j'avais fait pareil que toi."},
            {"id": 118, "author": "Bruno", "avatar": "BR", "date": "26 février 2026",
             "date_gmt": "2026-02-26T20:28:14",
             "text": "Désinfecte le sécateur entre les deux arbres, à l'alcool à brûler. "
                     "Le chancre se transmet comme ça et ça ne se rattrape pas."},
        ],
    },
    {
        "id": 45,
        "slug": "marche-de-saumur-le-samedi",
        "title": "Le marché de Saumur le samedi matin",
        "author": "marie", "author_id": 2,
        "date": "17 mars 2026",
        "date_gmt": "2026-03-17T11:22:36",
        "cat": "Balades", "cat_slug": "balade",
        "tags": ["saumur", "marche", "samedi"],
        "media": [46],
        "excerpt": "Il faut y être avant dix heures. Après, les bons stands ont fini et il ne reste que les revendeurs.",
        "content": (
            "<p>Il faut y être avant dix heures. Après, les trois ou quatre maraîchers qui "
            "vendent ce qu'ils produisent ont fini, et il reste les revendeurs, qui ont les "
            "mêmes tomates que le supermarché, plus cher, avec un accent.</p>"
            + image_block(46) +
            "<p>Le stand du fond, sous les halles, c'est celui d'un producteur de Chacé qui ne "
            "vend que ce qui est de saison, ce qui veut dire des poireaux et des pommes pendant "
            "cinq mois de l'année. C'est chez lui que je vais. Le fromager à côté fait un "
            "chèvre demi-sec qui vaut le déplacement à lui seul.</p>"
            "<p>Se garer est le vrai sujet. Le parking du théâtre est plein à neuf heures et "
            "quart. On finit toujours par se garer plus loin qu'on ne voulait et par revenir "
            "chargés à travers la ville.</p>"
        ),
        "comments": [
            {"id": 119, "author": "Lucas_37", "avatar": "LU", "date": "18 mars 2026",
             "date_gmt": "2026-03-18T09:14:52",
             "text": "Le parking de la gare est gratuit le samedi et c'est huit minutes à pied. "
                     "Personne n'y pense."},
            {"id": 120, "author": "Claire", "avatar": "CL", "date": "19 mars 2026",
             "date_gmt": "2026-03-19T17:41:09",
             "text": "Le chèvre demi-sec, c'est bien celui du stand avec l'auvent bleu ? "
                     "J'y suis allée samedi et je n'ai pas osé demander."},
        ],
    },
    {
        "id": 49,
        "slug": "photos-de-ruelles",
        "title": "Photos de ruelles en noir et blanc",
        "author": "thomas", "author_id": 1,
        "date": "2 avril 2026",
        "date_gmt": "2026-04-02T11:20:47",
        "cat": "Photos", "cat_slug": "photos",
        "tags": ["photo", "noir-et-blanc", "ruelles"],
        "media": [50, 51],
        "excerpt": "Nouvelle série prise dans le vieux quartier avec un vieux Praktica et du film HP5.",
        "content": (
            "<p>Nouvelle série de photos prise dans le vieux quartier avec mon vieux Praktica MTL3 "
            "et du film Ilford HP5. J'aime bien photographier les ruelles le matin, quand il n'y a "
            "personne et que la lumière est oblique. Les ombres sont longues et tout paraît plus calme.</p>"
            + image_block(51) +
            "<p>Le Praktica a un viseur un peu sombre, c'est difficile de faire le point. J'ai raté "
            "au moins trois photos sur dix, floues ou mal cadrées. Mais c'est comme ça avec "
            "l'argentique, on ne sait jamais ce qu'on a avant de développer. Le suspense fait "
            "partie du jeu.</p>"
            + image_block(50) +
            "<p>Ma préférée de la série, c'est la photo de la rue du Puits avec le chat assis sur "
            "le seuil. Il m'a regardé sans bouger, comme s'il posait exprès. Le rendu en noir et "
            "blanc donne un côté vieille France que j'aime bien. Je vais en tirer quelques copies "
            "pour les offrir à la famille.</p>"
        ),
        "comments": [
            {"id": 121, "author": "Marie", "avatar": "MA", "date": "2 avril 2026",
             "date_gmt": "2026-04-02T19:36:21",
             "text": "J'adore la photo du chat ! Tu devrais l'agrandir et la mettre au salon."},
            {"id": 122, "author": "Yann", "avatar": "YA", "date": "3 avril 2026",
             "date_gmt": "2026-04-03T08:52:44",
             "text": "Tu développes toi-même ou tu envoies dans un labo ? J'aimerais bien "
                     "me remettre à l'argentique."},
            {"id": 123, "author": "thomas", "avatar": "TH", "date": "3 avril 2026",
             "date_gmt": "2026-04-03T12:27:58",
             "text": "J'envoie chez PhotoCiné à Nantes, ils sont sérieux et pas trop chers. "
                     "Le développement maison c'est chaud, je n'ai pas la place."},
        ],
    },
    {
        "id": 54,
        "slug": "lecture-ete-proust",
        "title": "Lecture d'été : Proust",
        "author": "marie", "author_id": 2,
        "date": "8 avril 2026",
        "date_gmt": "2026-04-08T16:45:33",
        "cat": "Lecture", "cat_slug": "lecture",
        "tags": ["proust", "litterature", "ete"],
        "media": [],
        "excerpt": "J'ai enfin commencé Du côté de chez Swann. Voici mes premières impressions après deux cents pages.",
        "content": (
            "<p>J'ai enfin commencé <em>Du côté de chez Swann</em>. J'avais ce livre sur ma table "
            "de nuit depuis au moins trois ans. Chaque fois que je le regardais, je me disais "
            "« pas maintenant, c'est trop long, c'est trop compliqué ». Et puis il y a deux "
            "semaines je me suis lancée.</p>"
            "<p>Surprise : ce n'est pas du tout ce que je pensais. Oui les phrases sont longues, "
            "oui il y a beaucoup de descriptions, mais c'est aussi drôle par endroits. La tante "
            "Léonie est un personnage hilarant, avec ses prétendues maladies et son obsession "
            "pour l'heure de son infusion. Je me suis retrouvée à rire tout haut dans le train.</p>"
            "<p>La madeleine n'est pas encore arrivée, je sais que c'est le passage le plus "
            "célèbre. J'ai hâte d'y être. En attendant je prends mon temps, une vingtaine de "
            "pages par soir. À ce rythme je finirai peut-être dans deux ans. Peu importe, "
            "le voyage vaut le coup.</p>"
        ),
        "comments": [
            {"id": 124, "author": "thomas", "avatar": "TH", "date": "9 avril 2026",
             "date_gmt": "2026-04-09T07:48:15",
             "text": "Je t'avais dit que ce n'était pas si terrible ! Attends d'arriver à "
                     "Un amour de Swann, c'est le meilleur passage."},
            {"id": 125, "author": "Céline", "avatar": "CE", "date": "10 avril 2026",
             "date_gmt": "2026-04-10T21:03:29",
             "text": "Proust c'est trop long à mon goût mais chacun ses goûts. "
                     "Belle critique en tout cas."},
        ],
    },
    {
        "id": 56,
        "slug": "reparer-vieux-velo",
        "title": "Réparer mon vieux vélo de ville",
        "author": "thomas", "author_id": 1,
        "date": "12 avril 2026",
        "date_gmt": "2026-04-12T09:15:26",
        "cat": "Vélo", "cat_slug": "velo",
        "tags": ["velo", "reparation", "bricolage"],
        "media": [57],
        "excerpt": "Mon vieux Peugeot de 1987 avait une chaîne qui sautait à chaque tour de pédalier. Voici comment j'ai fait.",
        "content": (
            "<p>Mon vieux Peugeot de 1987 avait une chaîne qui sautait à chaque tour de pédalier. "
            "J'ai failli l'emmener chez le réparateur mais entre nous, ça fait quinze euros juste "
            "pour qu'il me regarde. Alors j'ai sorti mes clés et j'ai cherché sur internet.</p>"
            "<p>Le problème c'était le dérailleur arrière, un vieux Simplex en plastique. "
            "L'écarteur de chaîne était usé, la chaîne avait du jeu. J'ai trouvé un dérailleur "
            "Shimano d'occasion sur Leboncoin pour huit euros. Le gars habitait à vingt "
            "kilomètres, je suis allé le chercher samedi matin.</p>"
            + image_block(57) +
            "<p>L'installation a pris deux heures. J'ai galéré avec les butées, il faut bien "
            "régler les vis H et L sinon la chaîne tombe. Au final ça marche. Pas parfaitement, "
            "la troisième vitesse grince un peu, mais ça roule. Et puis j'ai appris quelque chose. "
            "C'est ça qui compte.</p>"
        ),
        "comments": [
            {"id": 126, "author": "Fred", "avatar": "FR", "date": "12 avril 2026",
             "date_gmt": "2026-04-12T18:31:07",
             "text": "Bien joué ! Moi aussi je bricole sur mes vieux vélos. "
                     "C'est quoi le modèle exact du Shimano ?"},
            {"id": 127, "author": "thomas", "avatar": "TH", "date": "12 avril 2026",
             "date_gmt": "2026-04-12T20:14:52",
             "text": "C'est un Tourney TX35, rien de fancy mais il fait le job."},
            {"id": 128, "author": "Marc", "avatar": "MC", "date": "13 avril 2026",
             "date_gmt": "2026-04-13T09:47:38",
             "text": "Fais gaffe à la roue libre, sur les vieux Peugeot c'est du filetage "
                     "italien (pas standard)."},
        ],
    },
    {
        "id": 60,
        "slug": "tomates-jardin-2026",
        "title": "Mes tomates poussent enfin",
        "author": "thomas", "author_id": 1,
        "date": "18 avril 2026",
        "date_gmt": "2026-04-18T14:03:18",
        "cat": "Jardin", "cat_slug": "jardin",
        "tags": ["tomates", "jardin", "potager"],
        "media": [61],
        "excerpt": "Après deux semaines d'inquiétude, les premières pousses sont apparues dans les godets.",
        "content": (
            "<p>Après deux semaines d'inquiétude, les premières pousses sont apparues dans les "
            "godets. J'avais commencé à penser que mes graines étaient trop vieilles, ou que je "
            "les avais trop arrosées, ou pas assez. C'est toujours comme ça avec les semis, "
            "on ne sait jamais si ça va marcher avant que ça marche.</p>"
            + image_block(61) +
            "<p>Cette année j'ai choisi des Saint-Pierre (les classiques, très bon goût), des "
            "Green Zebra (pour le plaisir, elles sont jaunes et vertes), et des Roma pour la "
            "sauce. Je les ai semées début avril dans le garage, près de la fenêtre sud. "
            "La terre est un mélange de terreau et de sable, pour bien drainer.</p>"
            "<p>Maintenant il faut attendre qu'elles fassent deux vraies feuilles avant de les "
            "repiquer. Normalement c'est dans deux ou trois semaines. Je les mettrai en pleine "
            "terre mi-mai, après les Saints de Glace. L'année dernière je m'étais précipité et "
            "les plants avaient souffert. Cette fois j'attends.</p>"
        ),
        "comments": [
            {"id": 129, "author": "Jean-Mi", "avatar": "JM", "date": "18 avril 2026",
             "date_gmt": "2026-04-18T19:22:41",
             "text": "Moi aussi j'ai mis mes tomates cette semaine ! J'ai pris des Cœur de Bœuf, "
                     "les meilleures pour les sandwichs."},
            {"id": 130, "author": "Nathalie", "avatar": "NA", "date": "19 avril 2026",
             "date_gmt": "2026-04-19T08:56:13",
             "text": "Conseil : quand tu repiques, enterre la tige jusqu'aux premières feuilles. "
                     "Ça fait plus de racines."},
            {"id": 131, "author": "thomas", "avatar": "TH", "date": "19 avril 2026",
             "date_gmt": "2026-04-19T12:34:27",
             "text": "Ah merci Nathalie, je ne savais pas ! Je vais faire ça cette année."},
            {"id": 132, "author": "Bruno", "avatar": "BR", "date": "20 avril 2026",
             "date_gmt": "2026-04-20T21:08:55",
             "text": "Les Green Zebra c'est bon mais ça prend du temps à mûrir. Patience."},
        ],
    },
    {
        "id": 64,
        "slug": "bords-de-loire-dimanche",
        "title": "Bords de Loire un dimanche de mars",
        "author": "thomas", "author_id": 1,
        "date": "22 avril 2026",
        "date_gmt": "2026-04-22T10:34:52",
        "cat": "Balades", "cat_slug": "balade",
        "tags": ["loire", "dimanche", "nature"],
        "media": [65],
        "excerpt": "Promenade le long de la levée entre Saumur et Montsoreau. Le ciel était gris mais le vent était bon.",
        "content": (
            "<p>Promenade le long de la levée entre Saumur et Montsoreau ce dimanche. Le ciel "
            "était gris, un de ces gris qui promet de la pluie mais ne tient jamais parole. "
            "J'avais mis mon vieux blouson et pris mon appareil, histoire de tester ce film noir "
            "et blanc que j'ai reçu la semaine dernière.</p>"
            + image_block(65) +
            "<p>La Loire était haute, les berges inondées par endroits. On croise des cyclistes, "
            "des coureurs, des familles avec des chiens. Tout le monde dit bonjour, c'est comme "
            "ça ici. Il y avait un héron immobile sur un piquet, je l'ai photographié mais je ne "
            "sais pas encore si la photo est réussie. Les hérons c'est difficile, ils sont trop "
            "gris sur du gris.</p>"
            "<p>On s'est arrêtés à Montsoreau pour un café. Le serveur nous a dit que le château "
            "était fermé pour travaux, dommage. Retour par le même chemin, les jambes un peu "
            "lourdes. Dix-huit kilomètres au total. Pas mal pour un début de printemps.</p>"
        ),
        "comments": [
            {"id": 133, "author": "Marie", "avatar": "MA", "date": "22 avril 2026",
             "date_gmt": "2026-04-22T18:47:29",
             "text": "Belle balade ! La photo du pont est super. Tu devrais faire un album "
                     "complet de la Loire."},
            {"id": 134, "author": "Lucas_37", "avatar": "LU", "date": "23 avril 2026",
             "date_gmt": "2026-04-23T09:18:44",
             "text": "J'habite pas loin de là, si tu veux on peut se faire une balade ensemble "
                     "un de ces jours."},
        ],
    },
    {
        "id": 68,
        "slug": "tarte-aux-pommes-grand-mere",
        "title": "Tarte aux pommes de ma grand-mère",
        "author": "thomas", "author_id": 1,
        "date": "24 avril 2026",
        "date_gmt": "2026-04-24T08:04:37",
        "cat": "Cuisine", "cat_slug": "cuisine",
        "tags": ["recette", "pommes", "dessert"],
        "media": [69],
        "excerpt": "Une recette toute simple que ma grand-mère faisait tous les dimanches en automne.",
        "content": (
            "<p>Une recette toute simple que ma grand-mère faisait tous les dimanches en automne. "
            "Je ne sais pas pourquoi j'ai attendu si longtemps pour la partager ici. Peut-être "
            "parce qu'elle est si simple que j'ai toujours pensé que tout le monde la connaissait "
            "déjà.</p>"
            "<ul class=\"wp-block-list\">"
            "<li>une pâte brisée (faite maison si possible, celle du supermarché fait l'affaire)</li>"
            "<li>4 grosses pommes reinettes</li>"
            "<li>50 g de sucre</li>"
            "<li>un peu de cannelle</li>"
            "<li>une cuillère de confiture d'abricot</li>"
            "</ul>"
            "<p>Éplucher les pommes, couper en lamelles, disposer en rosace. Saupoudrer de sucre "
            "et de cannelle. Cuire 35 minutes à 180 degrés. Badigeonner de confiture à la sortie "
            "du four. C'est tout.</p>"
            + image_block(69) +
            "<p>Le secret c'est les pommes reinettes. Avec des golden c'est plus sec, avec des "
            "granny smith c'est trop acide. Les reinettes sont parfaites, un peu fondantes sans "
            "être compote. Et ne mettez pas trop de sucre, les pommes sont déjà assez sucrées.</p>"
        ),
        "comments": [
            {"id": 135, "author": "Claire", "avatar": "CL", "date": "24 avril 2026",
             "date_gmt": "2026-04-24T18:12:53",
             "text": "Trop bon ! J'ai essayé avec des poires aussi, ça marche bien. "
                     "Merci pour la recette Thomas."},
            {"id": 136, "author": "Pierre D.", "avatar": "PD", "date": "25 avril 2026",
             "date_gmt": "2026-04-25T10:39:16",
             "text": "Ma mère faisait pareil mais elle mettait de la pâte feuilletée à la place. "
                     "C'est différent mais bon aussi."},
            {"id": 137, "author": "Sophie", "avatar": "SO", "date": "25 avril 2026",
             "date_gmt": "2026-04-25T20:51:08",
             "text": "J'ai testé ce week-end, mes enfants ont adoré. Par contre j'ai laissé "
                     "40 minutes au lieu de 35."},
        ],
    },
    {
        "id": 72,
        "slug": "les-tomates-sont-en-terre",
        "title": "Les tomates sont en terre",
        "author": "thomas", "author_id": 1,
        "date": "12 mai 2026",
        "date_gmt": "2026-05-12T18:26:44",
        "cat": "Jardin", "cat_slug": "jardin",
        "tags": ["tomates", "potager", "repiquage"],
        "media": [],
        "excerpt": "Repiquées après les Saints de Glace, comme prévu. Trois plants n'ont pas passé le stade des godets.",
        "content": (
            "<p>Repiquées ce week-end, après les Saints de Glace, comme annoncé dans "
            "<a href=\"/tomates-jardin-2026/\">le billet d'avril</a>. Sur les dix-huit godets, "
            "quinze sont partis en pleine terre. Trois n'ont jamais dépassé les deux "
            "cotylédons et sont restés jaunes.</p>"
            "<p>J'ai suivi le conseil de Nathalie et je les ai enterrées jusqu'aux premières "
            "vraies feuilles. C'est contre-intuitif, on a l'impression de les noyer, mais la "
            "tige émet des racines sur toute la partie enterrée. Un tuteur par pied, planté "
            "avant le plant pour ne pas traverser les racines.</p>"
            "<p>Il a fait dix-neuf degrés toute la semaine et rien n'a bronché. Reste à ne pas "
            "arroser les feuilles, ce que j'oublie systématiquement une fois sur deux et qui "
            "est la porte d'entrée du mildiou.</p>"
        ),
        "comments": [
            {"id": 138, "author": "Nathalie", "avatar": "NA", "date": "13 mai 2026",
             "date_gmt": "2026-05-13T07:41:22",
             "text": "Content que ça ait servi. Pense à pincer les gourmands une fois par "
                     "semaine, sinon tu auras une forêt et pas de tomates."},
        ],
    },
    {
        "id": 75,
        "slug": "la-boucle-du-thouet-a-velo",
        "title": "La boucle du Thouet à vélo",
        "author": "thomas", "author_id": 1,
        "date": "9 juin 2026",
        "date_gmt": "2026-06-09T18:44:09",
        "cat": "Vélo", "cat_slug": "velo",
        "tags": ["velo", "thouet", "sortie"],
        "media": [76],
        "excerpt": "Quarante-trois kilomètres à plat le long du Thouet, avec une seule vraie côte à la fin.",
        "content": (
            "<p>Quarante-trois kilomètres, dont trente-cinq de plat le long du Thouet. "
            "Parti à huit heures pour éviter la chaleur, rentré à midi et quart avec deux "
            "arrêts, un pour boire et un pour regarder passer un chevreuil.</p>"
            + image_block(76) +
            "<p>La partie entre Montreuil-Bellay et Saint-Just est la meilleure : petite route "
            "bordée de peupliers, presque aucune voiture, la rivière à gauche pendant six "
            "kilomètres. Après on remonte par le plateau et c'est plus ingrat, du vent de face "
            "et des champs des deux côtés.</p>"
            "<p>La seule vraie côte est à la fin, à deux kilomètres de la maison, ce qui est "
            "une mauvaise idée d'itinéraire. Le dérailleur "
            "<a href=\"/reparer-vieux-velo/\">changé en avril</a> a tenu, y compris sur cette "
            "côte, et la troisième vitesse ne grince plus depuis que j'ai retouché la butée.</p>"
        ),
        "comments": [
            {"id": 139, "author": "Marc", "avatar": "MC", "date": "10 juin 2026",
             "date_gmt": "2026-06-10T12:07:35",
             "text": "Si tu prends à droite après le moulin tu évites le plateau et tu rentres "
                     "par la vallée. C'est quatre kilomètres de plus et cent mètres de dénivelé "
                     "en moins."},
            {"id": 140, "author": "Fred", "avatar": "FR", "date": "11 juin 2026",
             "date_gmt": "2026-06-11T19:53:48",
             "text": "Quarante-trois bornes sur un vélo de ville de 1987, chapeau."},
        ],
    },
    {
        "id": 79,
        "slug": "confiture-de-fraises-2026",
        "title": "Confiture de fraises, et cette fois elle a pris",
        "author": "thomas", "author_id": 1,
        "date": "23 juin 2026",
        "date_gmt": "2026-06-23T20:17:51",
        "cat": "Cuisine", "cat_slug": "cuisine",
        "tags": ["confiture", "fraises", "recette"],
        "media": [],
        "excerpt": "Deux kilos de gariguettes, du citron cette fois, et une cuisson deux fois plus longue que ce que je croyais.",
        "content": (
            "<p>Après "
            "<a href=\"/confiture-de-mirabelles-ratee/\">l'épisode des mirabelles</a>, "
            "j'ai suivi le conseil de Claire : le jus d'un citron par kilo de fruits. "
            "Deux kilos de gariguettes du marché, un kilo quatre de sucre, deux citrons.</p>"
            "<p>Le vrai changement n'est pas le citron, c'est la durée. J'ai laissé cuire "
            "vingt-cinq minutes à gros bouillons au lieu des douze que je faisais avant. "
            "Le test de la goutte, cette fois, sur une assiette à température ambiante et "
            "pas sortie du congélateur : elle se ride quand on pousse dessus avec le doigt.</p>"
            "<p>Sept pots, tous pris. La couleur est plus foncée qu'une confiture du commerce "
            "et le goût est moins sucré, ce qui est le but. Marie trouve qu'il y a trop de "
            "morceaux, moi je trouve que c'est bien.</p>"
        ),
        "comments": [
            {"id": 141, "author": "Claire", "avatar": "CL", "date": "24 juin 2026",
             "date_gmt": "2026-06-24T09:26:14",
             "text": "Voilà. Et la prochaine fois, mets les pots à l'envers pendant dix minutes "
                     "en sortant du feu, ça stérilise le couvercle."},
            {"id": 142, "author": "Céline", "avatar": "CE", "date": "26 juin 2026",
             "date_gmt": "2026-06-26T18:02:37",
             "text": "Gariguette c'est une fraise de saison très courte, tu as bien fait de ne "
                     "pas attendre. En juillet ce sera de la charlotte et c'est moins parfumé."},
        ],
    },
    {
        "id": 82,
        "slug": "l-orage-du-14-juillet",
        "title": "L'orage du 14 juillet",
        "author": "thomas", "author_id": 1,
        "date": "18 juillet 2026",
        "date_gmt": "2026-07-18T20:23:12",
        "cat": "Jardin", "cat_slug": "jardin",
        "tags": ["orage", "grele", "potager"],
        "media": [83],
        "excerpt": "Vingt minutes de grêle et la moitié du potager par terre. Les tomates ont pris le plus gros.",
        "content": (
            "<p>Vingt minutes, pas plus. Le ciel est devenu violet vers dix-neuf heures et il "
            "est tombé de la grêle de la taille d'un pois pendant un quart d'heure, avec du "
            "vent. Le temps de rentrer les coussins de jardin, c'était fini.</p>"
            + image_block(83) +
            "<p>Le potager a pris. Les feuilles de tomates sont déchiquetées, deux tuteurs "
            "sont cassés net, et les courgettes qui commençaient à donner ont les feuilles "
            "hachées. Les poireaux et les haricots n'ont rien, ils sont trop bas et trop "
            "souples pour se faire attraper.</p>"
            "<p>J'ai coupé ce qui était cassé et laissé le reste. Une tomate abîmée repart si "
            "la tige principale est intacte, ce qui est le cas sur onze pieds sur quinze. "
            "Pour les quatre autres je ne sais pas encore. La grêle, contrairement au gel, "
            "ne se prévoit pas et ne se protège pas, alors il n'y a rien à en tirer comme "
            "leçon.</p>"
        ),
        "comments": [
            {"id": 143, "author": "Jean-Mi", "avatar": "JM", "date": "19 juillet 2026",
             "date_gmt": "2026-07-19T08:34:56",
             "text": "Pareil ici, j'ai tout perdu sauf les courges. Un voisin qui a un filet "
                     "anti-grêle sur son carré s'en est sorti sans rien, ça m'a fait réfléchir."},
            {"id": 144, "author": "Nathalie", "avatar": "NA", "date": "20 juillet 2026",
             "date_gmt": "2026-07-20T17:19:41",
             "text": "Traite au purin d'ortie dilué dans la semaine, les plaies sont des portes "
                     "d'entrée. Ça ne répare rien mais ça limite la casse d'après."},
            {"id": 145, "author": "Marie", "avatar": "MA", "date": "21 juillet 2026",
             "date_gmt": "2026-07-21T21:44:08",
             "text": "La photo du ciel valait presque les dégâts."},
        ],
    },
    {
        "id": 86,
        "slug": "developper-soi-meme",
        "title": "Développer soi-même, finalement",
        "author": "thomas", "author_id": 1,
        "date": "28 juillet 2026",
        "date_gmt": "2026-07-28T22:47:26",
        "cat": "Photos", "cat_slug": "photos",
        "tags": ["photo", "argentique", "developpement"],
        "media": [87],
        "excerpt": "Yann m'avait posé la question en avril. Trois mois plus tard j'ai développé mon premier film dans la salle de bain.",
        "content": (
            "<p>Yann m'avait demandé, sous "
            "<a href=\"/photos-de-ruelles/\">le billet sur les ruelles</a>, si je développais "
            "moi-même. J'avais répondu que non, que je n'avais pas la place. Trois mois plus "
            "tard j'ai développé mon premier film dans la salle de bain, et il se trouve que "
            "la place n'était pas le sujet.</p>"
            "<p>Il faut une cuve, une spire, un thermomètre et trois bidons. Environ quatre-vingts "
            "euros d'occasion. Le noir absolu n'est nécessaire que pour charger la spire, et "
            "ça se fait dans un sac de chargement qui coûte vingt euros, ou sous une couette "
            "avec beaucoup de patience. Le reste se fait en pleine lumière une fois la cuve "
            "fermée.</p>"
            + image_block(87) +
            "<p>Révélateur Rodinal dilué au 1+25, six minutes à vingt degrés, retournements dix "
            "secondes par minute. Bain d'arrêt à l'eau, fixateur cinq minutes, rinçage vingt "
            "minutes. La seule vraie difficulté est la température : à vingt-trois degrés, en "
            "juillet, dans une salle de bain, il faut refroidir le bain ou raccourcir le temps, "
            "et j'ai raté ça sur le premier film.</p>"
            "<p>Résultat : négatifs trop denses, contrastés comme du charbon, mais des images. "
            "Le deuxième film est correct. Ça revient à environ deux euros par pellicule contre "
            "neuf au labo, et surtout on voit le résultat le soir même.</p>"
        ),
        "comments": [
            {"id": 146, "author": "Yann", "avatar": "YA", "date": "29 juillet 2026",
             "date_gmt": "2026-07-29T07:52:33",
             "text": "Je n'y crois pas. Bon, tu m'as convaincu, je commande la cuve ce soir. "
                     "Le Rodinal se garde des années une fois entamé, c'est pour ça qu'on le "
                     "conseille aux débutants."},
            {"id": 147, "author": "Marc", "avatar": "MC", "date": "30 juillet 2026",
             "date_gmt": "2026-07-30T13:26:47",
             "text": "Pour la température l'été, tu mets la cuve dans une bassine d'eau froide "
                     "pendant que tu prépares. Tu perds deux degrés, ça suffit."},
            {"id": 148, "author": "Marie", "avatar": "MA", "date": "31 juillet 2026",
             "date_gmt": "2026-07-31T19:08:52",
             "text": "La salle de bain sent le vinaigre depuis deux jours."},
        ],
    },
]

# Pages, which are a different post type and a different enumeration surface.
# A blog with posts and no pages is a blog nobody has finished setting up.
# The contact page carries a Contact Form 7 shortcode output because the theme
# already declares that plugin in its head; declaring a plugin whose form exists
# nowhere on the site is the kind of detail that only ever points one way.
PAGES: dict[str, dict] = {
    "a-propos": {
        "id": 2,
        "title": "À propos",
        "author": "thomas", "author_id": 1,
        "date": "2 juillet 2025",
        "date_gmt": "2025-07-02T10:22:48",
        "modified_gmt": "2026-03-02T14:51:09",
        "menu_order": 1,
        "content": (
            "<p>Ce blog existe parce que je notais déjà tout ça dans un carnet et que le carnet "
            "était illisible. Le jardin, les balades, ce que je rate en cuisine, les vélos que "
            "je répare mal. Rien de professionnel, rien de sponsorisé.</p>"
            "<p>Marie écrit ici aussi, surtout sur les livres et sur ce qu'elle cuisine mieux "
            "que moi. On habite tous les deux dans le Saumurois.</p>"
            "<p>Les photos sont les miennes, argentiques pour la plupart. Si vous voulez en "
            "utiliser une, demandez, la réponse sera oui.</p>"
        ),
    },
    "contact": {
        "id": 5,
        "title": "Contact",
        "author": "thomas", "author_id": 1,
        "date": "2 juillet 2025",
        "date_gmt": "2025-07-02T10:31:15",
        "modified_gmt": "2025-07-02T10:31:15",
        "menu_order": 2,
        "content": (
            "<p>Une question sur une recette, une correction à apporter, une envie de balade : "
            "le formulaire ci-dessous arrive directement dans ma boîte. Je réponds en général "
            "sous quelques jours.</p>"
            "<div class=\"wpcf7 no-js\" id=\"wpcf7-f42-p5-o1\" lang=\"fr-FR\" dir=\"ltr\">"
            "<form action=\"/contact/#wpcf7-f42-p5-o1\" method=\"post\" "
            "class=\"wpcf7-form init\" novalidate=\"novalidate\" data-status=\"init\">"
            "<input type=\"hidden\" name=\"_wpcf7\" value=\"42\" />"
            "<input type=\"hidden\" name=\"_wpcf7_version\" value=\"5.7.6\" />"
            "<input type=\"hidden\" name=\"_wpcf7_unit_tag\" value=\"wpcf7-f42-p5-o1\" />"
            "<p><label>Votre nom<br />"
            "<span class=\"wpcf7-form-control-wrap\" data-name=\"your-name\">"
            "<input size=\"40\" class=\"wpcf7-form-control wpcf7-text\" "
            "autocomplete=\"name\" name=\"your-name\" type=\"text\" value=\"\" /></span>"
            "</label></p>"
            "<p><label>Votre e-mail<br />"
            "<span class=\"wpcf7-form-control-wrap\" data-name=\"your-email\">"
            "<input size=\"40\" class=\"wpcf7-form-control wpcf7-email\" "
            "autocomplete=\"email\" name=\"your-email\" type=\"email\" value=\"\" /></span>"
            "</label></p>"
            "<p><label>Votre message<br />"
            "<span class=\"wpcf7-form-control-wrap\" data-name=\"your-message\">"
            "<textarea cols=\"40\" rows=\"8\" class=\"wpcf7-form-control wpcf7-textarea\" "
            "name=\"your-message\"></textarea></span></label></p>"
            "<p><input class=\"wpcf7-form-control wpcf7-submit has-spinner\" "
            "type=\"submit\" value=\"Envoyer\" /></p>"
            "<div class=\"wpcf7-response-output\" aria-hidden=\"true\"></div>"
            "</form></div>"
        ),
    },
    "mentions-legales": {
        "id": 6,
        "title": "Mentions légales",
        "author": "thomas", "author_id": 1,
        "date": "2 juillet 2025",
        "date_gmt": "2025-07-02T10:44:02",
        "modified_gmt": "2025-09-14T16:12:37",
        "menu_order": 3,
        "content": (
            "<p><strong>Éditeur du site.</strong> Site personnel non professionnel, publié à "
            "titre privé. Directeur de la publication : Thomas. Contact par le "
            "<a href=\"/contact/\">formulaire</a>.</p>"
            "<p><strong>Hébergement.</strong> Serveur mutualisé situé en France. "
            "Les coordonnées de l'hébergeur sont communiquées sur demande à toute autorité "
            "qui en ferait la requête.</p>"
            "<p><strong>Données personnelles.</strong> Les commentaires enregistrent le nom, "
            "l'adresse e-mail et l'adresse IP au moment de la publication. Ces données ne sont "
            "ni revendues ni transmises. Toute demande de suppression est traitée sous un mois, "
            "conformément au règlement européen sur la protection des données.</p>"
            "<p><strong>Cookies.</strong> Le site dépose un cookie de session si vous laissez "
            "un commentaire, et rien d'autre. Aucune mesure d'audience tierce.</p>"
            "<p><strong>Propriété intellectuelle.</strong> Les textes et les photographies sont "
            "la propriété de leurs auteurs. Reproduction autorisée pour un usage non commercial "
            "avec mention de la source.</p>"
        ),
    },
}

MONTHS_FR = ("janvier", "février", "mars", "avril", "mai", "juin",
             "juillet", "août", "septembre", "octobre", "novembre", "décembre")

# How many posts a page of the archive holds. WordPress ships 10 and almost
# nobody changes it, which is why /page/2/ and /page/3/ are worth having: they
# were a themed dead end before, and a crawler that follows "articles plus
# anciens" used to reach an empty page on its first hop.
POSTS_PER_PAGE = 10


def _normalise(post: dict[str, Any]) -> dict[str, Any]:
    post.setdefault("media", [])
    post.setdefault("comments", [])
    post.setdefault("modified_gmt", post["date_gmt"])
    # Derived, never authored. Two posts used to claim four and five comments
    # while rendering three and four.
    post["comment_count"] = len(post["comments"])
    return post


POSTS: dict[str, dict] = {
    p["slug"]: p
    for p in sorted((_normalise(x) for x in _POSTS_SOURCE),
                    key=lambda x: x["date_gmt"], reverse=True)
}

POSTS_BY_ID: dict[int, tuple[str, dict]] = {p["id"]: (s, p) for s, p in POSTS.items()}
PAGES_BY_ID: dict[int, tuple[str, dict]] = {p["id"]: (s, p) for s, p in PAGES.items()}

# Attachment -> parent post, so /wp-json/wp/v2/media can report `post` the way
# core does, and so an uploads probe can be tied back to an article.
MEDIA_PARENT: dict[int, int] = {
    att: post["id"] for post in POSTS.values() for att in post["media"]
}


def _terms() -> tuple[list[dict], list[dict]]:
    """Categories and tags, counted from the posts and nowhere else.

    They share one id space because WordPress stores them in one table, and a
    tag whose id collides with a category's is the sort of thing that shows up
    the moment anyone cross-reads two REST endpoints.
    """
    cats: dict[str, dict] = {}
    for post in sorted(POSTS.values(), key=lambda p: p["date_gmt"]):
        entry = cats.setdefault(post["cat_slug"], {"name": post["cat"], "count": 0})
        entry["count"] += 1
    categories = [
        {"id": i, "slug": slug, "name": v["name"], "count": v["count"],
         "taxonomy": "category"}
        for i, (slug, v) in enumerate(sorted(cats.items()), start=1)
    ]

    tag_counts: dict[str, int] = {}
    for post in sorted(POSTS.values(), key=lambda p: p["date_gmt"]):
        for tag in post["tags"]:
            tag_counts[tag] = tag_counts.get(tag, 0) + 1
    start = len(categories) + 1
    tags = [
        {"id": i, "slug": slug, "name": slug.replace("-", " "), "count": count,
         "taxonomy": "post_tag"}
        for i, (slug, count) in enumerate(sorted(tag_counts.items()), start=start)
    ]
    return categories, tags


CATEGORIES, TAGS = _terms()
CATEGORY_BY_SLUG = {c["slug"]: c for c in CATEGORIES}
TAG_BY_SLUG = {t["slug"]: t for t in TAGS}


def _archives() -> list[dict]:
    """Month archives, newest first, the way the core Archives widget lists them."""
    buckets: dict[tuple[int, int], int] = {}
    for post in POSTS.values():
        year, month = int(post["date_gmt"][:4]), int(post["date_gmt"][5:7])
        buckets[(year, month)] = buckets.get((year, month), 0) + 1
    return [
        {"year": y, "month": m, "count": n,
         "label": f"{MONTHS_FR[m - 1]} {y}", "url": f"/{y}/{m:02d}/"}
        for (y, m), n in sorted(buckets.items(), reverse=True)
    ]


ARCHIVES = _archives()


def all_comments() -> list[tuple[str, dict, dict]]:
    """(slug, post, comment) for every comment on the site, newest first.

    Feeds /comments/feed/ and /wp-json/wp/v2/comments, which are the two places
    a real WordPress exposes the comment stream and this honeypot did not.
    """
    rows = [
        (slug, post, comment)
        for slug, post in POSTS.items()
        for comment in post["comments"]
    ]
    rows.sort(key=lambda row: row[2]["date_gmt"], reverse=True)
    return rows


def posts_page(number: int) -> tuple[list[tuple[str, dict]], int]:
    """One page of the home archive, plus the total page count."""
    items = list(POSTS.items())
    total_pages = max(1, (len(items) + POSTS_PER_PAGE - 1) // POSTS_PER_PAGE)
    start = (number - 1) * POSTS_PER_PAGE
    return items[start:start + POSTS_PER_PAGE], total_pages
