import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checksum,keypair,stamp } from '../core/proof.js';
import { observationDomain } from '../terminal/evidence.js';
import { setup } from './world.js';

test('签名取证及配置决定站点能否被选择', t=>{
  const s=setup(t);
  s.profile();
  s.terminal('primary');
  s.request('order-a');
  let options=s.dispatcher('allocate',{order:'order-a'});
  assert.equal(options[0].eligible,false);
  assert.deepEqual(options[0].reasons,['no-signed-observation']);
  const original=s.observe('primary');
  options=s.dispatcher('allocate',{order:'order-a'});
  assert.equal(options[0].eligible,true);
  assert.equal(options[0].counter,1);
  assert.deepEqual(s.inspect('observe-station',original),{id:'primary',counter:1,replayed:true});
  const signed=s.evidence('primary',{image:checksum('different simulated image')});
  s.inspect('observe-station',signed);
  const mismatch=s.dispatcher('station-report',{station:'primary'});
  assert.deepEqual(mismatch.reasons,['image-mismatch']);
  assert.equal(mismatch.allocated,0);
  assert.throws(()=>s.reserve('new-reservation','order-a'),{code:'TRUST'});
});

test('终端签名必须对应自身身份；错签、未来事实和不同序号内容不覆盖', t=>{
  const s=setup(t);
  s.profile();
  const {observed}=s.enroll();
  const forged=stamp(observationDomain,observed.payload,keypair().secret);
  assert.throws(()=>s.inspect('observe-station',forged),{code:'SIGNATURE'});
  const changed=structuredClone(observed);
  changed.payload.boot='wrong-boot';
  assert.throws(()=>s.inspect('observe-station',changed),{code:'SIGNATURE'});
  const later=s.evidence('primary',{},12);
  assert.throws(()=>s.inspect('observe-station',later),{code:'TIME'});
  s.time(12);
  s.inspect('observe-station',later);
  const result=s.inspect('observation-history',{station:'primary',limit:1});
  assert.equal(result.next,1);
  assert.equal(result.items[0].sensed_at,10);
  assert.equal(s.inspect('observation-history',{station:'primary',after:1}).items[0].counter,2);
});

test('同一启动代可刷新，切换后旧启动代不能再次激活', t=>{
  const s=setup(t);
  s.profile();
  const {observed}=s.enroll();
  s.time(11);
  s.observe('primary',{boot:'boot-b'});
  assert.throws(()=>s.evidence('primary',{boot:'boot-a'}),{code:'STALE'});
  assert.equal(s.inspect('observe-station',observed).replayed,true);
  const info=s.inspect('compare-observation',{station:'primary',counter:1});
  assert.equal(info.currentlyTrusted,false);
  assert.equal(info.matchingImage,true);
  assert.equal(s.dispatcher('station-report',{station:'primary'}).boot,'boot-b');
});

test('同一取证批次的最后一项错误会回滚先前停用及记录', t=>{
  const s=setup(t);
  s.run();
  s.enroll('backup');
  s.time(11);
  const reboot=s.evidence('primary',{boot:'boot-b'});
  const bad=s.evidence('backup');
  bad.payload.sensedAt=10;
  const items=[reboot,bad];
  assert.throws(()=>s.inspect('import-observations',{
    id:'batch-a',zone:'north',items,manifest:items.map(checksum),
  }),{code:'SIGNATURE'});
  assert.equal(s.dispatcher('permit-status',{reservation:'reservation-a'}).eligible,true);
  assert.equal(s.dispatcher('station-report',{station:'primary'}).counter,1);
  assert.deepEqual(s.inspect('observation-batches',{zone:'north'}).items,[]);
  const body={id:'batch-b',zone:'north',items:[reboot],manifest:[checksum(reboot)]};
  const imported=s.inspect('import-observations',body);
  assert.equal(imported.accepted,1);
  assert.equal(imported.outcomes[0].waiting,1);
  assert.equal(s.dispatcher('permit-status',{reservation:'reservation-a'}).eligible,false);
  s.reopenDesk();
  assert.equal(s.inspect('import-observations',body).batchReplay,true);
  const stored=s.inspect('observation-batch-info',{id:'batch-b'});
  assert.deepEqual(stored.result,imported);
});

test('解除隔离必须绑定独立现场核验，核验对象不可替用', t=>{
  const s=setup(t);
  s.run();
  s.time(11);
  const isolate=s.admin('isolate',{id:'incident-a',station:'primary',reason:'operator-hold'});
  assert.deepEqual(isolate,{id:'incident-a',marker:1,cancelled:0,waiting:1});
  const fresh=s.observe('primary');
  const counter=fresh.payload.counter;
  // 没有维修说明不能安排现场核验
  assert.throws(()=>s.fieldVerification('incident-a',counter),{code:'STATE'});
  s.maintenanceNote('incident-a','note-a');
  // 维修组织自己（同一组织的检查角色）不能核验本组织提交的维修说明
  assert.throws(()=>s.execute('crew-inspector','field-verification',{
    id:'self-verify',isolation:'incident-a',counter,validFor:30,
  }),{code:'DENIED'});
  // 旧观测（隔离标记之前）不能作为核验对象
  assert.throws(()=>s.fieldVerification('incident-a',1,'stale-verify'),{code:'STALE'});
  const verification=s.fieldVerification('incident-a',counter);
  assert.equal(verification.payload.station,'primary');
  assert.equal(verification.payload.boot,'boot-a');
  // 同一份观测不能再被第二张核验单拿去作证
  assert.throws(()=>s.fieldVerification('incident-a',counter,'verify-again'),{code:'CONFLICT'});
  const accepted=s.admit('primary',verification);
  assert.deepEqual(accepted,{
    id:verification.payload.id,isolation:'incident-a',counter,boot:'boot-a',
    validUntil:verification.payload.validUntil,replay:false,
  });
  const readiness=s.inspect('isolation-readiness',{id:'incident-a'});
  assert.equal(readiness.eligible,true);
  assert.equal(readiness.verification.id,verification.payload.id);
  assert.equal(readiness.verification.applicable,true);
  // 核验单适用期过后不能据此解除隔离
  s.time(42);
  assert.throws(()=>s.admin('clear-isolation',{id:'incident-a',verification:verification.payload.id}),
    {code:'TRUST'});
  s.time(12);
  assert.equal(s.admin('clear-isolation',{
    id:'incident-a',verification:verification.payload.id,
  }).verification,verification.payload.id);
  assert.equal(s.inspect('isolation-page',{zone:'north'}).items.length,0);
  assert.equal(s.inspect('isolation-page',{zone:'north',openOnly:false}).items.length,1);
  // 准入送达可幂等重放
  assert.equal(s.admit('primary',verification).replay,true);
  s.time(13);
  s.profile({revision:2});
  assert.equal(s.dispatcher('station-report',{station:'primary'}).reasons.includes('observation-before-profile'),true);
  const page=s.inspect('profile-history',{profile:'north-profile',limit:1});
  assert.equal(page.next,1);
  assert.equal(page.items[0].retiredAt,13);
});

test('准入只在同一启动代和配置下适用，重启或改配置后终端自行拒绝', t=>{
  const s=setup(t);
  s.run();
  s.time(11);
  s.admin('isolate',{id:'incident-b',station:'primary',reason:'unsafe-configuration'});
  const fresh=s.observe('primary');
  const {signed,cleared}=s.recoverStation('primary','incident-b',fresh.payload.counter);
  assert.equal(cleared.counter,fresh.payload.counter);
  // 恢复后可凭该准入签发恢复期许可
  s.request('recovered');
  s.reserve('reservation-b','recovered');
  const permit=s.issue('reservation-b');
  assert.equal(permit.payload.admission,signed.payload.id);
  // 同一启动代下普通观测刷新，准入仍适用，无需重新到场
  s.time(13);
  s.observe('primary');
  const produced=s.operate('primary','reservation-b');
  assert.equal(produced.receipt.payload.outcome,'produced');
  s.record(produced);
  s.reconcile('reservation-b','recognize-produced');
});

test('准入后再次重启，尚未办理的恢复期许可在终端被拒绝', t=>{
  const s=setup(t);
  s.run();
  s.time(11);
  s.admin('isolate',{id:'incident-c',station:'primary',reason:'device-identity'});
  const fresh=s.observe('primary');
  const {signed}=s.recoverStation('primary','incident-c',fresh.payload.counter);
  s.request('restart-work');
  s.reserve('reservation-c','restart-work');
  const permit=s.issue('reservation-c');
  assert.equal(permit.payload.admission,signed.payload.id);
  // 设备再次启动（更换启动代），新观测只存在终端本地、尚未上报调度台。
  // 终端必须自己识别出许可依据的准入针对的是旧启动代，拒绝执行。
  s.time(14);
  s.local('primary').observe(14,{boot:'boot-c',image:s.image,features:s.features});
  assert.throws(()=>s.operate('primary','reservation-c'),{code:'TRUST'});
  // 上报后调度台同样判定准入失效并吊销在途许可
  s.observe('primary',{boot:'boot-c'});
  const status=s.dispatcher('permit-status',{reservation:'reservation-c'});
  assert.equal(status.eligible,false);
  assert.ok(status.reasons.includes('boot-changed-since-verification'));
  // 在途许可仍在等实际结果，重新隔离不产生“未办证明”
  s.admin('isolate',{id:'incident-d',station:'primary',reason:'device-identity'});
  const trace=s.dispatcher('reservation-status',{reservation:'reservation-c'});
  assert.equal(trace.receipt,null);
  assert.equal(trace.permit.admission,signed.payload.id);
  assert.equal(s.dispatcher('permit-status',{reservation:'reservation-c'}).awaitingResult,true);
});

test('准入适用期过后，恢复期许可必须等待新的独立核验', t=>{
  const s=setup(t);
  // 用更长的取证时效，让“现场核验适用期”成为恢复期许可的最紧边界。
  s.profile({maxAge:200});
  s.enroll();
  s.request('seed');
  s.reserve('seed-res','seed');
  s.issue('seed-res');
  s.time(11);
  s.admin('isolate',{id:'incident-e',station:'primary',reason:'operator-hold'});
  const fresh=s.observe('primary');
  s.maintenanceNote('incident-e','note-e');
  const signed=s.fieldVerification('incident-e',fresh.payload.counter,'verify-incident-e',{validFor:10});
  s.admit('primary',signed);
  s.admin('clear-isolation',{id:'incident-e',verification:signed.payload.id});
  s.request('expiry-work');
  s.reserve('reservation-e','expiry-work','primary',60);
  const permit=s.issue('reservation-e');
  assert.equal(permit.payload.admission,signed.payload.id);
  assert.equal(permit.payload.expires,signed.payload.validUntil);
  // 适用期内可正常执行
  s.time(permit.payload.expires-1);
  assert.equal(s.operate('primary','reservation-e').receipt.payload.outcome,'produced');
  // 新的恢复期许可在准入过期后无法签发
  s.request('expiry-work-two');
  s.time(signed.payload.validUntil+1);
  s.observe('primary');
  assert.throws(()=>s.reserve('reservation-e2','expiry-work-two'),{code:'TRUST'});
  const report=s.dispatcher('station-report',{station:'primary'});
  assert.ok(report.reasons.includes('field-verification-expired'));
});

test('现场核验不能替另一台终端作证，错站受理被拒', t=>{
  const s=setup(t);
  s.run();
  s.enroll('backup');
  s.time(11);
  s.admin('isolate',{id:'incident-f',station:'primary',reason:'device-identity'});
  const fresh=s.observe('primary');
  s.maintenanceNote('incident-f','note-f');
  const verification=s.fieldVerification('incident-f',fresh.payload.counter);
  // 核验单是发给 primary 的，backup 终端不得受理
  assert.throws(()=>s.desk.terminal('check',s.local('backup'),
    {action:'accept-admission',verification}),{code:'DENIED'});
});


test('有效期结束的临界秒和外区访问都受到保护', t=>{
  const s=setup(t);
  s.profile({maxAge:5});
  s.enroll();
  s.request('a');
  s.time(14);
  assert.equal(s.dispatcher('allocate',{order:'a'})[0].eligible,true);
  s.time(15);
  assert.deepEqual(s.dispatcher('allocate',{order:'a'})[0].reasons,['observation-expired']);
  assert.throws(()=>s.execute('southern','station-report',{station:'primary'}),{code:'DENIED'});
  assert.throws(()=>s.execute('regional-audit','inspect'),{code:'DENIED'});
});
