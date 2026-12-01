import assert from 'node:assert/strict';
import { mkdtempSync,rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Desk } from './desk.js';
import { Terminal } from '../terminal/simulator.js';
import { readInput } from './files.js';
import { checksum } from '../core/proof.js';
import { verifyCompletion } from '../assurance/transfer-proof.js';
import { verifySlice } from '../assurance/audit-slice.js';

const scenario=readInput(fileURLToPath(new URL('../fixtures/desk.json',import.meta.url)));
const root=mkdtempSync(join(tmpdir(),'reserve-demo-'));
const deskRoot=join(root,'desk');
let at=10;
let desk;
const terminals=new Map();
const clock=()=>at;
const image=checksum('approved simulated terminal image');
const run=(actor,op,input={},operation)=>desk.execute(actor,op,input,{operation});

function setup() {
  const identity=Desk.create(deskRoot,{name:scenario.name,admin:{id:'security',organization:'control-team'}},{clock});
  desk=new Desk(deskRoot,{clock});
  const operators=[
    {id:'dispatch',organization:'reserve-ops',role:'dispatcher',zone:scenario.zone},
    {id:'inspect',organization:'assurance',role:'inspector',zone:scenario.zone},
    {id:'audit',organization:'record-review',role:'auditor'},
  ];
  for (const operator of operators) run('security','add-operator',operator);
  run('security','install-profile',{
    id:scenario.profile,revision:1,zone:scenario.zone,image,features:scenario.features,maxAge:60,
  });
  const evidence=[];
  for (const station of scenario.stations) {
    const path=join(root,station);
    const init=Terminal.create(path,{station,desk:identity.name,public:identity.public});
    const terminal=new Terminal(path);
    terminals.set(station,terminal);
    run('security','enroll-station',{id:station,zone:scenario.zone,profile:scenario.profile,public:init.public,capacity:6});
    evidence.push(terminal.observe(at,{boot:'initial',image,features:scenario.features}));
  }
  const imported=run('inspect','import-observations',{
    id:'first-observations',zone:scenario.zone,items:evidence,manifest:evidence.map(checksum),
  });
  assert.equal(imported.accepted,2);
  return identity;
}

function request(id) {
  run('dispatch','open-order',{...scenario.order,id},'open-'+id);
  run('inspect','confirm-order',{order:id});
}

function reserve(id,order,station) {
  return run('dispatch','reserve',{id,order,station,expires:40});
}

function operate(station,id,action) {
  return desk.terminal('dispatch',terminals.get(station),{reservation:id,action});
}

function auditProof(identity) {
  let after=0;
  let prior='0'.repeat(64);
  let observed=0;
  do {
    const signed=run('audit','export-audit-slice',{after,limit:5});
    const segment=verifySlice({deskKey:identity.public,desk:identity.name,after,prior,signed});
    observed+=segment.entries.length;
    after=segment.through;
    prior=segment.prior;
    if (segment.next===null) break;
  } while (true);
  const inspect=run('audit','inspect');
  assert.equal(inspect.valid,true);
  assert.equal(observed,inspect.journal.sequence);
  return observed;
}

try {
  const identity=setup();
  request('reserve-request');
  at=12;
  reserve('on-primary','reserve-request','primary');
  run('dispatch','issue-permit',{reservation:'on-primary'});
  at=13;
  run('security','isolate',{id:'primary-stop',station:'primary',reason:'unsafe-configuration'});
  assert.equal(run('dispatch','permit-status',{reservation:'on-primary'}).eligible,false);
  assert.throws(()=>reserve('too-soon','reserve-request','reserve'),{code:'CONFLICT'});
  at=14;
  const unused=operate('primary','on-primary','confirm-unused');
  assert.equal(unused.document,null);
  desk.close();
  desk=new Desk(deskRoot,{clock});
  assert.deepEqual(operate('primary','on-primary','recover'),unused);
  run('inspect','record-receipt',unused.receipt);
  run('inspect','reconcile-receipt',{reservation:'on-primary',decision:'release-unused'});
  reserve('on-reserve','reserve-request','reserve');
  run('dispatch','issue-permit',{reservation:'on-reserve'});
  at=15;
  const actual=operate('reserve','on-reserve','produce');
  assert.equal(actual.document.quantity,4);
  assert.equal(actual.receipt.payload.document,checksum(actual.document));
  run('inspect','record-receipt',actual.receipt);
  run('inspect','reconcile-receipt',{reservation:'on-reserve',decision:'recognize-produced'});
  const signed=run('audit','export-completion',{reservation:'on-reserve'});
  const proof=verifyCompletion({signed,deskKey:identity.public,stationKey:terminals.get('reserve').identity.public,
    desk:identity.name,station:'reserve'});
  assert.equal(proof.state,'completed');
  assert.equal(run('dispatch','explain-reconciliation',{order:'reserve-request'}).outcomes.length,2);

  // 主终端走独立现场核验恢复：维修说明 → 独立核验 → 终端受理准入 → 解除隔离 → 恢复期签发。
  run('security','add-operator',{
    id:'fitter',organization:'repair-crew',role:'maintainer',zone:scenario.zone,
  });
  const primaryTerminal=terminals.get('primary');
  at=16;
  const restoredObservation=primaryTerminal.observe(at,{boot:'boot-repair',image,features:scenario.features});
  run('inspect','observe-station',restoredObservation);
  run('fitter','maintenance-note',{
    id:'primary-repair-note',isolation:'primary-stop',summary:'现场更换故障部件并复查配置',
  });
  // 维修组织自己不能核验
  run('security','add-operator',{
    id:'crew-check',organization:'repair-crew',role:'inspector',zone:scenario.zone,
  });
  assert.throws(()=>run('crew-check','field-verification',{
    id:'forbidden-self',isolation:'primary-stop',counter:restoredObservation.payload.counter,validFor:40,
  }),{code:'DENIED'});
  const admission=run('inspect','field-verification',{
    id:'primary-admission',isolation:'primary-stop',
    counter:restoredObservation.payload.counter,validFor:40,
  });
  desk.terminal('inspect',primaryTerminal,{action:'accept-admission',verification:admission});
  const cleared=run('security','clear-isolation',{
    id:'primary-stop',verification:'primary-admission',
  });
  assert.equal(cleared.counter,restoredObservation.payload.counter);

  // 恢复后第一批出库必须以这次准入为依据，许可载荷绑定现场核验摘要。
  request('recovery-request');
  reserve('on-primary-recovered','recovery-request','primary');
  const recoveryPermit=run('dispatch','issue-permit',{reservation:'on-primary-recovered'});
  assert.equal(recoveryPermit.payload.admission,'primary-admission');
  at=17;
  const firstBatch=operate('primary','on-primary-recovered','produce');
  assert.equal(firstBatch.receipt.payload.outcome,'produced');
  run('inspect','record-receipt',firstBatch.receipt);
  run('inspect','reconcile-receipt',{
    reservation:'on-primary-recovered',decision:'recognize-produced',
  });

  // 同一启动代下普通观测刷新，准入仍适用，无需重新到场；先保留一张尚未办理的恢复期许可。
  at=18;
  const refresh=primaryTerminal.observe(at,{boot:'boot-repair',image,features:scenario.features});
  run('inspect','observe-station',refresh);
  request('same-boot-request');
  reserve('same-boot-res','same-boot-request','primary');
  const sameBootPermit=run('dispatch','issue-permit',{reservation:'same-boot-res'});
  assert.equal(sameBootPermit.payload.admission,'primary-admission');

  // 设备再次启动（更换启动代），新观测先只存在终端本地。即使表面配置相同，
  // 终端自己识别出许可依据的准入针对旧启动代，拒绝执行尚未办理的恢复期许可。
  at=19;
  const reboot=primaryTerminal.observe(at,{boot:'boot-next-shift',image,features:scenario.features});
  assert.throws(()=>operate('primary','same-boot-res','produce'),{code:'TRUST'});
  run('inspect','observe-station',reboot);
  // 重新隔离后，在途许可仍在等实际结果，而不是被当成未办证明。
  run('security','isolate',{id:'primary-stop-2',station:'primary',reason:'device-identity'});
  assert.equal(run('dispatch','permit-status',{reservation:'same-boot-res'}).awaitingResult,true);
  request('after-reboot-request');
  assert.throws(()=>reserve('reboot-blocked','after-reboot-request','primary'),{code:'TRUST'});
  assert.ok(run('dispatch','station-report',{station:'primary'}).reasons
    .includes('boot-changed-since-verification'));

  // 维修人员现场处理后，终端在新启动代再产生一份观测，作为本次隔离的独立核验对象。
  at=20;
  const rechecked=primaryTerminal.observe(at,{boot:'boot-next-shift',image,features:scenario.features});
  run('inspect','observe-station',rechecked);

  // 新的一次独立核验之后，才能恢复签发。
  run('fitter','maintenance-note',{
    id:'primary-repair-note-2',isolation:'primary-stop-2',summary:'交班后重新现场确认',
  });
  const admissionTwo=run('inspect','field-verification',{
    id:'primary-admission-2',isolation:'primary-stop-2',
    counter:rechecked.payload.counter,validFor:40,
  });
  desk.terminal('inspect',primaryTerminal,{action:'accept-admission',verification:admissionTwo});
  run('security','clear-isolation',{id:'primary-stop-2',verification:'primary-admission-2'});
  // 旧的在途许可因重启被吊销，终端确认未实际办理，凭独立未用证明释放占用。
  at=21;
  const neverUsed=operate('primary','same-boot-res','confirm-unused');
  run('inspect','record-receipt',neverUsed.receipt);
  run('inspect','reconcile-receipt',{reservation:'same-boot-res',decision:'release-unused'});
  reserve('after-reboot-res','after-reboot-request','primary');
  const rebootPermit=run('dispatch','issue-permit',{reservation:'after-reboot-res'});
  assert.equal(rebootPermit.payload.admission,'primary-admission-2');
  assert.equal(operate('primary','after-reboot-res','produce').receipt.payload.outcome,'produced');

  // 复核解释能区分旧许可凭单与经核验准入办理的恢复期凭单。
  const explain=run('dispatch','explain-reconciliation',{order:'recovery-request'});
  assert.equal(explain.outcomes[0].basis.kind,'verified-admission');
  assert.equal(explain.outcomes[0].basis.verification,'primary-admission');

  const observed=auditProof(identity);
  console.log(JSON.stringify({
    status:'验收通过',first:'unused-verified',backup:proof.station,document:proof.document,
    fieldVerification:'primary-admission',rebootRequires:'primary-admission-2',auditEntries:observed,
  },null,2));
} finally {
  for (const terminal of terminals.values()) terminal.close();
  desk?.close();
  rmSync(root,{recursive:true,force:true});
}
