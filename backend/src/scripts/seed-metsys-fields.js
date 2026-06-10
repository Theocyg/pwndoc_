/**
 * Script de seeding unique pour créer les custom fields Metsys.
 * À exécuter dans le conteneur backend :
 *   docker exec pwndoc-ng-backend node src/scripts/seed-metsys-fields.js
 */

'use strict';

const mongoose = require('mongoose');
const config = require('../config/config.json');

const env = process.env.NODE_ENV || 'prod';
const dbConf = config[env] && config[env].database;
const mongoUri = (dbConf && dbConf.server)
    ? `mongodb://${dbConf.server}:${dbConf.port}/${dbConf.name}`
    : 'mongodb://mongo-pwndoc-ng:27017/pwndoc';

mongoose.Schema.Types.String.set('trim', true);

// Attendre la connexion avant de charger les modèles (qui font syncIndexes)
mongoose.connect(mongoUri).then(() => {
    console.log('MongoDB connecté :', mongoUri);
    // Charger le modèle APRÈS connexion établie
    const CustomField = require('../models/custom-field');
    return run(CustomField);
}).catch(err => {
    console.error('Erreur connexion :', err.message);
    process.exit(1);
});

const LOCALES = ['fr', 'en'];

const WSTG_VALUES = [
    'WSTG-INFO',
    'WSTG-CONF',
    'WSTG-IDNT',
    'WSTG-ATHN',
    'WSTG-ATHZ',
    'WSTG-SESS',
    'WSTG-INPV',
    'WSTG-ERRH',
    'WSTG-CRYP',
    'WSTG-BUSLOGIC',
    'WSTG-CLIENT',
    'WSTG-API',
    'AD-ENUM',
    'AD-AUTHN',
    'AD-PRIVESC',
    'AD-LATERAL',
    'AD-CVE',
    'AD-CONF',
    'INFRA-NETW',
    'INFRA-CRYP',
];

function buildOptions(values) {
    const opts = [];
    for (const locale of LOCALES) {
        for (const v of values) {
            opts.push({ locale, value: v });
        }
    }
    return opts;
}

async function createIfAbsent(CustomField, fieldDef) {
    const existing = await CustomField.findOne({ label: fieldDef.label, display: fieldDef.display });
    if (existing) {
        console.log(`  → déjà présent : ${fieldDef.label}`);
        return;
    }
    await new CustomField(fieldDef).save();
    console.log(`  ✓ créé : ${fieldDef.label}`);
}

async function run(CustomField) {
    console.log('\n--- Seeding custom fields Metsys ---\n');

    await createIfAbsent(CustomField, {
        fieldType:   'select',
        label:       'Categorie WSTG',
        display:     'finding',
        displaySub:  '',
        position:    10,
        size:        6,
        offset:      0,
        required:    false,
        description: 'Catégorie OWASP WSTG ou périmètre AD/Infrastructure',
        text:        [],
        options:     buildOptions(WSTG_VALUES),
    });

    await createIfAbsent(CustomField, {
        fieldType:   'input',
        label:       'Vecteur CVSS',
        display:     'finding',
        displaySub:  '',
        position:    11,
        size:        8,
        offset:      0,
        required:    false,
        description: 'Vecteur CVSS v4.0 (ex: CVSS:4.0/AV:N/AC:L/...)',
        text:        [],
        options:     [],
    });

    await createIfAbsent(CustomField, {
        fieldType:   'input',
        label:       'Score CVSS',
        display:     'finding',
        displaySub:  '',
        position:    12,
        size:        4,
        offset:      0,
        required:    false,
        description: 'Score numérique CVSS v4.0 (ex: 9.3)',
        text:        [],
        options:     [],
    });

    console.log('\nSeeding terminé.\n');
    process.exit(0);
}
