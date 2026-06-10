<template>
  <div class="cvss-v4-calculator">
    <div class="row items-center q-mb-md">
      <div class="text-subtitle1 text-weight-bold q-mr-md">Calculateur CVSS v4.0</div>
      <q-badge
        :color="severityColor"
        :label="scoreDisplay"
        class="text-subtitle2 q-px-md q-py-xs"
        style="font-size:1rem"
      />
      <q-badge
        :color="severityColor"
        :label="severity"
        outline
        class="q-ml-sm text-subtitle2 q-px-md q-py-xs"
        style="font-size:0.85rem"
      />
      <q-space />
      <q-btn flat dense icon="refresh" @click="reset" label="Réinitialiser" size="sm" />
    </div>

    <!-- Vecteur -->
    <div class="row q-mb-md">
      <q-input
        class="col-12"
        :label="'Vecteur CVSS v4.0'"
        v-model="vectorString"
        outlined
        dense
        :readonly="readonly"
        hint="Ex: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
        @update:model-value="onVectorInput"
      />
    </div>

    <!-- Base Metrics -->
    <div class="text-caption text-weight-bold text-blue-grey-8 q-mb-xs q-mt-sm">
      MÉTRIQUES DE BASE — Vecteur d'attaque
    </div>
    <div class="row q-gutter-sm q-mb-sm">
      <metric-group v-for="m in attackMetrics" :key="m.key"
        :metric="m" :value="metrics[m.key]" :readonly="readonly"
        @change="onMetric(m.key, $event)" />
    </div>

    <div class="text-caption text-weight-bold text-blue-grey-8 q-mb-xs q-mt-sm">
      IMPACT — Système vulnérable
    </div>
    <div class="row q-gutter-sm q-mb-sm">
      <metric-group v-for="m in vulnImpactMetrics" :key="m.key"
        :metric="m" :value="metrics[m.key]" :readonly="readonly"
        @change="onMetric(m.key, $event)" />
    </div>

    <div class="text-caption text-weight-bold text-blue-grey-8 q-mb-xs q-mt-sm">
      IMPACT — Systèmes ultérieurs
    </div>
    <div class="row q-gutter-sm q-mb-sm">
      <metric-group v-for="m in subseqImpactMetrics" :key="m.key"
        :metric="m" :value="metrics[m.key]" :readonly="readonly"
        @change="onMetric(m.key, $event)" />
    </div>

    <!-- Supplemental (collapsed) -->
    <q-expansion-item
      dense
      icon="tune"
      label="Métriques supplémentaires (optionnel)"
      header-class="text-caption text-blue-grey-6"
      class="q-mt-sm"
    >
      <div class="row q-gutter-sm q-mt-sm">
        <metric-group v-for="m in supplementalMetrics" :key="m.key"
          :metric="m" :value="metrics[m.key]" :readonly="readonly"
          @change="onMetric(m.key, $event)" />
      </div>
    </q-expansion-item>
  </div>
</template>

<script>
// Calcul CVSS 4.0 — même table que backend/src/lib/cvsscalc40.js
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

const EQ_DEPTH = {
  eq1:[1,4,5], eq2:[1,2], eq3eq6:[1,4,5,2], eq4:[6,5,4], eq5:[1,1,1]
};

function getEQ1(m){
  if(m.AV==='N'&&(m.PR==='N'||m.UI==='N')) return 0;
  if((m.AV==='N'||m.PR==='N'||m.UI==='N')&&m.AV!=='P') return 1;
  return 2;
}
function getEQ2(m){ return (m.AC==='L'&&m.AT==='N')?0:1; }
function getEQ3(m){
  if(m.VC==='H'&&m.VI==='H') return 0;
  if(m.VC==='H'||m.VI==='H'||m.VA==='H') return 1;
  return 2;
}
function getEQ6(m){
  const CR=m.CR||'X',IR=m.IR||'X',AR=m.AR||'X';
  if((CR==='H'&&m.VC==='H')||(IR==='H'&&m.VI==='H')||(AR==='H'&&m.VA==='H')) return 0;
  return 1;
}
function getEQ3EQ6(m){
  const e3=getEQ3(m),e6=getEQ6(m);
  if(e3===0&&e6===0) return 0;
  if((e3===0&&e6===1)||(e3===1&&e6===0)) return 1;
  if((e3===1&&e6===1)||(e3===2&&e6===0)) return 2;
  return 3;
}
function getEQ4(m){
  if((m.MSI||'X')==='S'||(m.MSA||'X')==='S') return 0;
  if(m.SC==='H'||m.SI==='H'||m.SA==='H') return 1;
  return 2;
}
function getEQ5(m){ const E=m.E||'X'; if(E==='X'||E==='A') return 0; if(E==='P') return 1; return 2; }

function calcScore(metrics){
  const eq1=getEQ1(metrics),eq2=getEQ2(metrics),eq3eq6=getEQ3EQ6(metrics);
  const eq4=getEQ4(metrics),eq5=getEQ5(metrics);
  const key=`${eq1}${eq2}${eq3eq6}${eq4}${eq5}`;
  const mvC=MV[key]; if(mvC===undefined) return null;

  const mvEQ1n    = MV[`${eq1+1}${eq2}${eq3eq6}${eq4}${eq5}`];
  const mvEQ2n    = MV[`${eq1}${eq2+1}${eq3eq6}${eq4}${eq5}`];
  const mvEQ3eq6n = MV[`${eq1}${eq2}${eq3eq6+1}${eq4}${eq5}`];
  const mvEQ4n    = MV[`${eq1}${eq2}${eq3eq6}${eq4+1}${eq5}`];
  const mvEQ5n    = MV[`${eq1}${eq2}${eq3eq6}${eq4}${eq5+1}`];

  const ord={AV:{N:0,A:1,L:2,P:3},PR:{N:0,L:1,H:2},UI:{N:0,P:1,A:2},
             AC:{L:0,H:1},AT:{N:0,P:1},
             VC:{H:0,M:1,L:2,N:2},VI:{H:0,M:1,L:2,N:2},VA:{H:0,M:1,L:2,N:2},
             SC:{H:0,M:1,L:2,N:2},SI:{H:0,M:1,L:2,N:2},SA:{H:0,M:1,L:2,N:2},
             E:{A:0,P:1,U:2,X:0}};
  const av=k=>{const v=ord[k]?.[metrics[k]];return v===undefined?0:v;};

  function nL(dim){
    if(dim==='eq1'){const d=EQ_DEPTH.eq1[eq1]||1;return Math.min((2-av('AV'))+(2-av('PR'))+(2-av('UI')),d-1);}
    if(dim==='eq2'){const d=EQ_DEPTH.eq2[eq2]||1;return Math.min((1-av('AC'))+(1-av('AT')),d-1);}
    if(dim==='eq3eq6'){const d=EQ_DEPTH.eq3eq6[eq3eq6]||1;return Math.min((2-av('VC'))+(2-av('VI'))+(2-av('VA')),d-1);}
    if(dim==='eq4'){const d=EQ_DEPTH.eq4[eq4]||1;return Math.min((2-av('SC'))+(2-av('SI'))+(2-av('SA')),d-1);}
    if(dim==='eq5'){const d=EQ_DEPTH.eq5[eq5]||1;return Math.min(2-av('E'),d-1);}
    return 0;
  }

  let total=0,cnt=0;
  const add=(mvN,depth,dim)=>{
    if(mvN===undefined) return;
    const av2=mvC-mvN; if(av2<=0) return;
    total+=(nL(dim)/(depth||1))*av2; cnt++;
  };
  add(mvEQ1n,    EQ_DEPTH.eq1[eq1],       'eq1');
  add(mvEQ2n,    EQ_DEPTH.eq2[eq2],       'eq2');
  add(mvEQ3eq6n, EQ_DEPTH.eq3eq6[eq3eq6], 'eq3eq6');
  add(mvEQ4n,    EQ_DEPTH.eq4[eq4],       'eq4');
  add(mvEQ5n,    EQ_DEPTH.eq5[eq5],       'eq5');

  const sc=Math.max(0,Math.min(10,mvC-(cnt>0?total/cnt:0)));
  return Math.round(sc*10)/10;
}

function getSeverity(s){
  if(s===null||s===undefined) return '';
  if(s===0) return 'Informatif';
  if(s<=3.9) return 'Faible';
  if(s<=6.9) return 'Moyenne';
  if(s<=8.9) return 'Haute';
  return 'Critique';
}

const BASE_DEFAULTS = {
  AV:'N',AC:'L',AT:'N',PR:'N',UI:'N',VC:'N',VI:'N',VA:'N',SC:'N',SI:'N',SA:'N'
};

export default {
  name: 'CvssCalculatorV4',
  props: {
    modelValue: { type: String, default: '' },
    readonly: { type: Boolean, default: false },
    // IDs des custom fields à synchroniser (passés depuis le parent)
    customFields: { type: Array, default: () => [] },
  },
  emits: ['update:modelValue', 'score-change'],

  components: {
    MetricGroup: {
      props: ['metric','value','readonly'],
      emits: ['change'],
      template: `
        <div class="metric-group q-pa-xs">
          <div class="text-caption text-weight-medium q-mb-xs">{{metric.label}}</div>
          <div class="row q-gutter-xs">
            <q-btn
              v-for="opt in metric.options" :key="opt.value"
              :label="opt.label"
              :title="opt.desc"
              :color="value===opt.value ? 'primary' : 'grey-4'"
              :text-color="value===opt.value ? 'white' : 'grey-8'"
              size="sm"
              dense
              no-caps
              unelevated
              :disable="readonly"
              @click="$emit('change', opt.value)"
            />
          </div>
        </div>
      `,
    },
  },

  data() {
    return {
      metrics: { ...BASE_DEFAULTS },
      vectorString: '',
      score: null,
      _syncing: false,
    };
  },

  computed: {
    severity() { return getSeverity(this.score); },
    scoreDisplay() {
      return this.score !== null ? `${this.score}` : 'N/A';
    },
    severityColor() {
      switch (this.severity) {
        case 'Critique': return 'black';
        case 'Haute':    return 'red-8';
        case 'Moyenne':  return 'orange-8';
        case 'Faible':   return 'yellow-8';
        default:         return 'grey-6';
      }
    },
    attackMetrics() {
      return [
        { key:'AV', label:'Vecteur d\'attaque', options:[
          {value:'N',label:'Réseau',desc:'Exploitable à distance via internet'},
          {value:'A',label:'Adjacent',desc:'Réseau adjacent (LAN, Bluetooth...)'},
          {value:'L',label:'Local',desc:'Accès local requis'},
          {value:'P',label:'Physique',desc:'Accès physique requis'},
        ]},
        { key:'AC', label:'Complexité d\'attaque', options:[
          {value:'L',label:'Faible',desc:'Pas de conditions spéciales'},
          {value:'H',label:'Haute',desc:'Conditions spécifiques requises'},
        ]},
        { key:'AT', label:'Prérequis d\'attaque', options:[
          {value:'N',label:'Aucun',desc:'Pas de conditions spéciales côté cible'},
          {value:'P',label:'Présent',desc:'Conditions particulières requises'},
        ]},
        { key:'PR', label:'Privilèges requis', options:[
          {value:'N',label:'Aucun',desc:'Pas d\'authentification nécessaire'},
          {value:'L',label:'Faibles',desc:'Authentification basique'},
          {value:'H',label:'Élevés',desc:'Privilèges administrateur'},
        ]},
        { key:'UI', label:'Interaction utilisateur', options:[
          {value:'N',label:'Aucune',desc:'Aucune action de l\'utilisateur'},
          {value:'P',label:'Passive',desc:'Interaction passive (ex: navigation)'},
          {value:'A',label:'Active',desc:'Action explicite requise'},
        ]},
      ];
    },
    vulnImpactMetrics() {
      return [
        { key:'VC', label:'Confidentialité (VS)', options:[
          {value:'H',label:'Haute'},{value:'L',label:'Faible'},{value:'N',label:'Aucune'},
        ]},
        { key:'VI', label:'Intégrité (VS)', options:[
          {value:'H',label:'Haute'},{value:'L',label:'Faible'},{value:'N',label:'Aucune'},
        ]},
        { key:'VA', label:'Disponibilité (VS)', options:[
          {value:'H',label:'Haute'},{value:'L',label:'Faible'},{value:'N',label:'Aucune'},
        ]},
      ];
    },
    subseqImpactMetrics() {
      return [
        { key:'SC', label:'Confidentialité (SS)', options:[
          {value:'H',label:'Haute'},{value:'L',label:'Faible'},{value:'N',label:'Négl.'},
        ]},
        { key:'SI', label:'Intégrité (SS)', options:[
          {value:'S',label:'Sécurité'},{value:'H',label:'Haute'},{value:'L',label:'Faible'},{value:'N',label:'Négl.'},
        ]},
        { key:'SA', label:'Disponibilité (SS)', options:[
          {value:'S',label:'Sécurité'},{value:'H',label:'Haute'},{value:'L',label:'Faible'},{value:'N',label:'Négl.'},
        ]},
      ];
    },
    supplementalMetrics() {
      return [
        { key:'E', label:'Maturité exploit', options:[
          {value:'X',label:'Non déf.'},{value:'A',label:'Active'},{value:'P',label:'PoC'},{value:'U',label:'Non prouvé'},
        ]},
        { key:'CR', label:'Exig. confidentialité', options:[
          {value:'X',label:'Non déf.'},{value:'H',label:'Haute'},{value:'M',label:'Moy.'},{value:'L',label:'Faible'},
        ]},
        { key:'IR', label:'Exig. intégrité', options:[
          {value:'X',label:'Non déf.'},{value:'H',label:'Haute'},{value:'M',label:'Moy.'},{value:'L',label:'Faible'},
        ]},
        { key:'AR', label:'Exig. disponibilité', options:[
          {value:'X',label:'Non déf.'},{value:'H',label:'Haute'},{value:'M',label:'Moy.'},{value:'L',label:'Faible'},
        ]},
      ];
    },
  },

  watch: {
    modelValue: {
      immediate: true,
      handler(v) {
        if (this._syncing) return;
        this._syncing = true;
        this.parseAndApply(v);
        this.$nextTick(() => { this._syncing = false; });
      },
    },
  },

  methods: {
    onMetric(key, val) {
      this.metrics[key] = val;
      this.recalculate();
    },

    recalculate() {
      this.score = calcScore(this.metrics);
      const base = ['AV','AC','AT','PR','UI','VC','VI','VA','SC','SI','SA'];
      const parts = base.map(k => `${k}:${this.metrics[k]}`);
      // Métriques supplémentaires non-défaut
      const supp = ['E','CR','IR','AR'];
      for (const k of supp) {
        if (this.metrics[k] && this.metrics[k] !== 'X') parts.push(`${k}:${this.metrics[k]}`);
      }
      const v = 'CVSS:4.0/' + parts.join('/');
      this._syncing = true;
      this.vectorString = v;
      this.$emit('update:modelValue', v);
      this.$emit('score-change', { vector: v, score: this.score, severity: this.severity });
      this.$nextTick(() => { this._syncing = false; });
    },

    onVectorInput(val) {
      if (this._syncing) return;
      this._syncing = true;
      this.parseAndApply(val);
      this.score = calcScore(this.metrics);
      this.$emit('update:modelValue', val);
      this.$emit('score-change', { vector: val, score: this.score, severity: this.severity });
      this.$nextTick(() => { this._syncing = false; });
    },

    parseAndApply(v) {
      if (!v || !v.startsWith('CVSS:4.0/')) {
        this.vectorString = v || '';
        return;
      }
      this.vectorString = v;
      const m = { ...BASE_DEFAULTS };
      v.replace('CVSS:4.0/', '').split('/').forEach(part => {
        const [k, val] = part.split(':');
        if (k && val) m[k] = val;
      });
      this.metrics = m;
      this.score = calcScore(m);
    },

    reset() {
      this.metrics = { ...BASE_DEFAULTS };
      this.vectorString = '';
      this.score = null;
      this.$emit('update:modelValue', '');
      this.$emit('score-change', { vector: '', score: null, severity: '' });
    },
  },
};
</script>

<style scoped>
.cvss-v4-calculator {
  padding: 8px;
}
.metric-group {
  min-width: 160px;
}
</style>
