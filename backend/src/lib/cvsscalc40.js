/**
 * Calculateur CVSS v4.0
 * Basé sur la spécification officielle FIRST : https://www.first.org/cvss/v4.0/specification-document
 * Algorithme : EQ levels + lookup table + distance normalization
 */

'use strict';

// ─── Table de lookup officielle FIRST CVSS 4.0 ───────────────────────────────
// Clé : EQ1 + EQ2 + EQ3eq6 + EQ4 + EQ5 (5 chiffres)
// Source : https://www.first.org/cvss/calculator/4-0 (js source)
const MV = {
    "00000":10.0,"00001":9.9,"00002":9.8,
    "00010":9.5,"00011":9.5,"00012":9.2,
    "00020":9.2,"00021":9.0,"00022":8.7,
    "00100":9.3,"00101":9.1,"00102":8.8,
    "00110":8.9,"00111":8.7,"00112":8.4,
    "00120":8.5,"00121":8.3,"00122":8.0,
    "00200":8.0,"00201":7.8,"00202":7.5,
    "00210":7.6,"00211":7.4,"00212":7.1,
    "00220":7.2,"00221":7.0,"00222":6.7,
    "00300":7.6,"00301":7.3,"00302":6.9,
    "00310":7.1,"00311":6.8,"00312":6.4,
    "00320":6.7,"00321":6.3,"00322":5.9,
    "01000":8.6,"01001":8.5,"01002":8.4,
    "01010":8.1,"01011":8.0,"01012":7.7,
    "01020":7.8,"01021":7.7,"01022":7.4,
    "01100":7.9,"01101":7.7,"01102":7.4,
    "01110":7.4,"01111":7.3,"01112":7.0,
    "01120":7.1,"01121":7.0,"01122":6.7,
    "01200":6.9,"01201":6.7,"01202":6.4,
    "01210":6.4,"01211":6.3,"01212":6.0,
    "01220":6.1,"01221":6.0,"01222":5.7,
    "01300":6.5,"01301":6.2,"01302":5.8,
    "01310":6.0,"01311":5.8,"01312":5.4,
    "01320":5.7,"01321":5.4,"01322":5.1,
    "10000":9.1,"10001":9.0,"10002":8.9,
    "10010":8.7,"10011":8.6,"10012":8.3,
    "10020":8.3,"10021":8.1,"10022":7.8,
    "10100":8.4,"10101":8.2,"10102":8.0,
    "10110":7.9,"10111":7.7,"10112":7.4,
    "10120":7.5,"10121":7.3,"10122":7.0,
    "10200":7.6,"10201":7.4,"10202":7.1,
    "10210":7.1,"10211":6.9,"10212":6.6,
    "10220":6.7,"10221":6.5,"10222":6.2,
    "10300":7.2,"10301":6.8,"10302":6.5,
    "10310":6.7,"10311":6.4,"10312":6.1,
    "10320":6.3,"10321":6.0,"10322":5.7,
    "11000":7.9,"11001":7.7,"11002":7.4,
    "11010":7.4,"11011":7.3,"11012":7.0,
    "11020":7.1,"11021":7.0,"11022":6.7,
    "11100":7.0,"11101":6.9,"11102":6.5,
    "11110":6.6,"11111":6.4,"11112":6.1,
    "11120":6.2,"11121":6.1,"11122":5.7,
    "11200":6.1,"11201":5.9,"11202":5.6,
    "11210":5.7,"11211":5.5,"11212":5.2,
    "11220":5.3,"11221":5.1,"11222":4.8,
    "11300":5.8,"11301":5.5,"11302":5.1,
    "11310":5.3,"11311":5.1,"11312":4.7,
    "11320":4.9,"11321":4.7,"11322":4.4,
    "20000":8.5,"20001":8.4,"20002":8.2,
    "20010":8.0,"20011":7.9,"20012":7.6,
    "20020":7.5,"20021":7.3,"20022":7.0,
    "20100":7.7,"20101":7.5,"20102":7.2,
    "20110":7.2,"20111":7.0,"20112":6.7,
    "20120":6.8,"20121":6.6,"20122":6.3,
    "20200":6.9,"20201":6.7,"20202":6.4,
    "20210":6.4,"20211":6.2,"20212":5.9,
    "20220":6.0,"20221":5.8,"20222":5.5,
    "20300":6.4,"20301":6.1,"20302":5.8,
    "20310":5.9,"20311":5.7,"20312":5.3,
    "20320":5.5,"20321":5.3,"20322":5.0,
    "21000":7.4,"21001":7.2,"21002":7.0,
    "21010":6.8,"21011":6.6,"21012":6.3,
    "21020":6.4,"21021":6.2,"21022":5.9,
    "21100":6.4,"21101":6.2,"21102":6.0,
    "21110":5.9,"21111":5.8,"21112":5.5,
    "21120":5.6,"21121":5.4,"21122":5.1,
    "21200":5.6,"21201":5.4,"21202":5.1,
    "21210":5.1,"21211":5.0,"21212":4.7,
    "21220":4.8,"21221":4.6,"21222":4.3,
    "21300":5.3,"21301":5.1,"21302":4.7,
    "21310":4.9,"21311":4.7,"21312":4.3,
    "21320":4.5,"21321":4.3,"21322":4.0,
    "22000":8.0,"22001":7.8,"22002":7.5,
    "22010":7.5,"22011":7.3,"22012":7.0,
    "22020":7.0,"22021":6.8,"22022":6.5,
    "22100":7.1,"22101":6.9,"22102":6.6,
    "22110":6.6,"22111":6.4,"22112":6.1,
    "22120":6.2,"22121":6.0,"22122":5.7,
    "22200":6.2,"22201":6.0,"22202":5.7,
    "22210":5.8,"22211":5.6,"22212":5.3,
    "22220":5.4,"22221":5.2,"22222":4.9,
    "22300":5.9,"22301":5.5,"22302":5.1,
    "22310":5.4,"22311":5.1,"22312":4.8,
    "22320":5.0,"22321":4.8,"22322":4.5,
    "23000":6.7,"23001":6.5,"23002":6.2,
    "23010":6.1,"23011":6.0,"23012":5.6,
    "23020":5.8,"23021":5.7,"23022":5.3,
    "23100":5.7,"23101":5.5,"23102":5.2,
    "23110":5.2,"23111":5.0,"23112":4.7,
    "23120":4.8,"23121":4.7,"23122":4.3,
    "23200":4.9,"23201":4.7,"23202":4.4,
    "23210":4.5,"23211":4.3,"23212":4.0,
    "23220":4.1,"23221":3.9,"23222":3.6,
    "23300":4.7,"23301":4.4,"23302":4.1,
    "23310":4.3,"23311":4.1,"23312":3.8,
    "23320":3.9,"23321":3.7,"23322":3.4,
};

// Profondeur de chaque niveau EQ (nb de vecteurs distincts dans ce niveau)
const EQ_DEPTH = {
    eq1:  [1, 4, 5],      // niveaux 0,1,2
    eq2:  [1, 2],
    eq3eq6: [1, 4, 5, 2],
    eq4:  [6, 5, 4],
    eq5:  [1, 1, 1],
};

// ─── Calcul des niveaux EQ ────────────────────────────────────────────────────

function getEQ1(m) {
    if (m.AV === 'N' && (m.PR === 'N' || m.UI === 'N')) return 0;
    if ((m.AV === 'N' || m.PR === 'N' || m.UI === 'N') && m.AV !== 'P') return 1;
    return 2;
}

function getEQ2(m) {
    return (m.AC === 'L' && m.AT === 'N') ? 0 : 1;
}

function getEQ3(m) {
    if (m.VC === 'H' && m.VI === 'H') return 0;
    if (m.VC === 'H' || m.VI === 'H' || m.VA === 'H') return 1;
    return 2;
}

function getEQ6(m) {
    const CR = m.CR || 'X', IR = m.IR || 'X', AR = m.AR || 'X';
    if ((CR === 'H' && m.VC === 'H') ||
        (IR === 'H' && m.VI === 'H') ||
        (AR === 'H' && m.VA === 'H')) return 0;
    return 1;
}

function getEQ3EQ6(m) {
    const eq3 = getEQ3(m), eq6 = getEQ6(m);
    if (eq3 === 0 && eq6 === 0) return 0;
    if ((eq3 === 0 && eq6 === 1) || (eq3 === 1 && eq6 === 0)) return 1;
    if ((eq3 === 1 && eq6 === 1) || (eq3 === 2 && eq6 === 0)) return 2;
    return 3;
}

function getEQ4(m) {
    const MSI = m.MSI || 'X', MSA = m.MSA || 'X';
    if (MSI === 'S' || MSA === 'S') return 0;
    if (m.SC === 'H' || m.SI === 'H' || m.SA === 'H') return 1;
    return 2;
}

function getEQ5(m) {
    const E = m.E || 'X';
    if (E === 'X' || E === 'A') return 0;
    if (E === 'P') return 1;
    return 2;
}

// ─── Score final ──────────────────────────────────────────────────────────────

function calculateScore(metrics) {
    const eq1 = getEQ1(metrics);
    const eq2 = getEQ2(metrics);
    const eq3eq6 = getEQ3EQ6(metrics);
    const eq4 = getEQ4(metrics);
    const eq5 = getEQ5(metrics);

    const key = `${eq1}${eq2}${eq3eq6}${eq4}${eq5}`;
    const mvCurrent = MV[key];
    if (mvCurrent === undefined) return 0.0;

    // Next-level MV scores (one EQ level worse in each dimension)
    const mvEQ1next    = MV[`${eq1+1}${eq2}${eq3eq6}${eq4}${eq5}`];
    const mvEQ2next    = MV[`${eq1}${eq2+1}${eq3eq6}${eq4}${eq5}`];
    const mvEQ3eq6next = MV[`${eq1}${eq2}${eq3eq6+1}${eq4}${eq5}`];
    const mvEQ4next    = MV[`${eq1}${eq2}${eq3eq6}${eq4+1}${eq5}`];
    const mvEQ5next    = MV[`${eq1}${eq2}${eq3eq6}${eq4}${eq5+1}`];

    // Per-dimension ordinal severity (0 = worst value within this EQ level)
    // Higher n_lower = more severe (closer to the top of the EQ level)
    // For EQ1 level 0: AV, PR, UI contribute; count steps from worst combination
    const ord = { AV:{N:0,A:1,L:2,P:3}, PR:{N:0,L:1,H:2}, UI:{N:0,P:1,A:2},
                  AC:{L:0,H:1}, AT:{N:0,P:1},
                  VC:{H:0,M:1,L:2,N:2}, VI:{H:0,M:1,L:2,N:2}, VA:{H:0,M:1,L:2,N:2},
                  SC:{H:0,M:1,L:2,N:2}, SI:{H:0,M:1,L:2,N:2}, SA:{H:0,M:1,L:2,N:2},
                  E:{A:0,P:1,U:2,X:0} };
    const av = k => { const v = ord[k]?.[metrics[k]]; return v === undefined ? 0 : v; };

    // n_existing_lower: steps the current vector is FROM the worst (bottom) of its EQ level
    // = depth - 1 - steps_from_top → but we approximate as sum of individual metric ordinals
    // capped by depth to stay in [0, depth-1]
    function nLower(dim) {
        if (dim === 'eq1') {
            const d = EQ_DEPTH.eq1[eq1] || 1;
            // worst possible for eq1 level = max PR+UI+AV steps; best = 0 each
            const steps = (2 - av('AV')) + (2 - av('PR')) + (2 - av('UI'));
            return Math.min(steps, d - 1);
        }
        if (dim === 'eq2') {
            const d = EQ_DEPTH.eq2[eq2] || 1;
            const steps = (1 - av('AC')) + (1 - av('AT'));
            return Math.min(steps, d - 1);
        }
        if (dim === 'eq3eq6') {
            const d = EQ_DEPTH.eq3eq6[eq3eq6] || 1;
            const steps = (2 - av('VC')) + (2 - av('VI')) + (2 - av('VA'));
            return Math.min(steps, d - 1);
        }
        if (dim === 'eq4') {
            const d = EQ_DEPTH.eq4[eq4] || 1;
            const steps = (2 - av('SC')) + (2 - av('SI')) + (2 - av('SA'));
            return Math.min(steps, d - 1);
        }
        if (dim === 'eq5') {
            const d = EQ_DEPTH.eq5[eq5] || 1;
            return Math.min(2 - av('E'), d - 1);
        }
        return 0;
    }

    let totalAdj = 0;
    let count = 0;

    function addAdj(mvNext, depth, dim) {
        if (mvNext === undefined) return;
        const available = mvCurrent - mvNext;
        if (available <= 0) return;
        const d = depth || 1;
        const n = nLower(dim);
        totalAdj += (n / d) * available;
        count++;
    }

    addAdj(mvEQ1next,    EQ_DEPTH.eq1[eq1],       'eq1');
    addAdj(mvEQ2next,    EQ_DEPTH.eq2[eq2],       'eq2');
    addAdj(mvEQ3eq6next, EQ_DEPTH.eq3eq6[eq3eq6], 'eq3eq6');
    addAdj(mvEQ4next,    EQ_DEPTH.eq4[eq4],       'eq4');
    addAdj(mvEQ5next,    EQ_DEPTH.eq5[eq5],       'eq5');

    const meanAdj = count > 0 ? totalAdj / count : 0;
    const score = Math.max(0.0, Math.min(10.0, mvCurrent - meanAdj));
    return Math.round(score * 10) / 10;
}

// ─── Parse vector ─────────────────────────────────────────────────────────────

const METRIC_KEYS = ['AV','AC','AT','PR','UI','VC','VI','VA','SC','SI','SA',
                     'S','AU','R','V','RE','U',
                     'MAV','MAC','MAT','MPR','MUI','MVC','MVI','MVA','MSC','MSI','MSA',
                     'E','CR','IR','AR'];

function parseVector(vectorString) {
    const result = {};
    if (!vectorString || !vectorString.startsWith('CVSS:4.0/')) return result;
    const parts = vectorString.replace('CVSS:4.0/', '').split('/');
    for (const part of parts) {
        const [k, v] = part.split(':');
        if (k && v) result[k] = v;
    }
    return result;
}

function buildVector(metrics) {
    const base = ['AV','AC','AT','PR','UI','VC','VI','VA','SC','SI','SA'];
    const parts = base
        .filter(k => metrics[k] && metrics[k] !== 'X')
        .map(k => `${k}:${metrics[k]}`);
    if (parts.length === 0) return '';
    return 'CVSS:4.0/' + parts.join('/');
}

// ─── Sévérité qualitative (échelle Metsys) ────────────────────────────────────

function getSeverity(score) {
    if (score === 0)      return 'Informatif';
    if (score <= 3.9)     return 'Faible';
    if (score <= 6.9)     return 'Moyenne';
    if (score <= 8.9)     return 'Haute';
    return 'Critique';
}

module.exports = { calculateScore, parseVector, buildVector, getSeverity, MV };
