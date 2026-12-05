# Audit intelligent de la durabilité (Streamlit)

## Installation (une seule fois)
    python -m venv .venv
    .venv\Scripts\activate        (Windows)   ou   source .venv/bin/activate   (Mac / Linux)
    pip install -r requirements.txt

## Lancement
    streamlit run app.py

## Utilisation
1. Onglet 1 : importez les PDF (ou collez un texte), puis « Extraire les chiffres ». Cochez « Vérifié » après relecture de la page source.
   Pour tester l'extraction, ouvrez « Tester l'extraction » et chargez `reference_cosumar.csv` : l'outil indique combien de valeurs relevées à la main il retrouve.
2. Onglet 2 : choisissez un indicateur, lisez les contrôles, faites un recalcul assisté si besoin.
3. Onglet 3 : traitez les alertes (confirmer, justifier, écarter). L'indicateur « Ciblage » se met à jour.
4. Onglet 4 : registre d'empreintes SHA-256 (fichier `registre_empreintes.json`, créé à côté de app.py).
   Exportez le dossier de travail en CSV depuis la barre latérale.

## Relecture IA (facultative)
Cochez l'option dans la barre latérale et indiquez une clé API Anthropic (ou la variable ANTHROPIC_API_KEY).
L'IA ne lit que les pages où les règles n'ont rien trouvé. Chaque lecture IA est marquée « IA » pour être relue en priorité.

## Limites
- Extraction par règles : elle repère un chiffre suivi de son unité près d'un mot-clé. Les chiffres de tableaux ou de graphiques (unité en en-tête) sont souvent manqués.
- PDF scannés : non gérés (OCR Tesseract à ajouter).
- L'outil ne certifie pas les chiffres : il prépare et cible, l'auditeur décide.
