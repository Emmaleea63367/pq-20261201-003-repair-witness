import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checksum } from '../core/proof.js';
import { setup } from './world.js';

function isolatedStation(s,{isolation='incident-z',reason='unsafe-configuration'}={}) {
  s.run();
  s.time(11);
  s.admin('isolate',{id:isolation,station:'primary',reason});
  const fresh=s.observe('primary');
  return {isolation,counter:fresh.payload.counter};
}

test('维修说明和现场核验都要求库区资格，外区角色被拒绝', t=>{
  const s=setup(t);
  const {isolation,counter}=isolatedStation(s);
  // 外区维修角色不能登记本区维修说明
  assert.throws(()=>s.execute('southern','maintenance-note',{
    id:'foreign-note',isolation,summary:'外区维修',
  }),{code:'DENIED'});
  s.maintenanceNote(isolation,'note-z');
  // 外区检查角色不能签发本区现场核验
  s.admin('add-operator',{id:'south-check',organization:'south-oversight',role:'inspector',zone:'south'});
  assert.throws(()=>s.execute('south-check','field-verification',{
    id:'foreign-verify',isolation,counter,validFor:20,
  }),{code:'DENIED'});
  // 维修角色不能越权签发核验，检查角色也不能代登记维修说明
  assert.throws(()=>s.maintain('field-verification',{
    id:'role-verify',isolation,counter,validFor:20,
  }),{code:'DENIED'});
  assert.throws(()=>s.inspect('maintenance-note',{
    id:'role-note',isolation,summary:'检查人代维修',
  }),{code:'DENIED'});
});

test('复核人能区分维修前旧许可凭单与恢复期准入凭单', t=>{
  const s=setup(t);
  // 先在维修前办理出一张真实凭单
  const before=s.run();
  s.time(11);
  const oldResult=s.operate('primary','reservation-a');
  s.record(oldResult);
  s.reconcile('reservation-a','recognize-produced');
  // 随后隔离并经独立现场核验恢复
  s.admin('isolate',{id:'incident-old',station:'primary',reason:'device-identity'});
  const fresh=s.observe('primary');
  const {signed}=s.recoverStation('primary','incident-old',fresh.payload.counter);
  // 恢复期凭单
  s.request('recovery-order');
  s.reserve('recovery-res','recovery-order');
  const permit=s.issue('recovery-res');
  const newResult=s.operate('primary','recovery-res');
  s.record(newResult);
  s.reconcile('recovery-res','recognize-produced');
  // 旧工单的解释仍标记为维修前许可，事实不被后来的准入改写
  const oldExplain=s.dispatcher('explain-reconciliation',{order:'initial'});
  assert.deepEqual(oldExplain.outcomes[0].basis,{kind:'pre-maintenance-permit'});
  const newExplain=s.dispatcher('explain-reconciliation',{order:'recovery-order'});
  assert.deepEqual(newExplain.outcomes[0].basis,
    {kind:'verified-admission',verification:signed.payload.id});
  assert.equal(permit.payload.admissionDigest,signed.payload.id&&checksum(signed));
  // 完结凭证保留原始依据
  const exported=s.audit('export-completion',{reservation:'recovery-res'});
  assert.equal(exported.payload.permit.payload.admission,signed.payload.id);
});

test('现场核验和维修说明只追加不改写，重复办理被幂等或拒绝', t=>{
  const s=setup(t);
  const {isolation,counter}=isolatedStation(s);
  s.maintenanceNote(isolation,'note-immutable');
  const verification=s.fieldVerification(isolation,counter,'verify-immutable');
  // 核验编号不可复用
  assert.throws(()=>s.fieldVerification(isolation,counter,'verify-immutable'),{code:'CONFLICT'});
  // 维修说明编号不可复用
  assert.throws(()=>s.maintenanceNote(isolation,'note-immutable'),{code:'CONFLICT'});
  // 终端受理幂等
  assert.equal(s.admit('primary',verification).replay,false);
  assert.equal(s.admit('primary',verification).replay,true);
  // 篡改核验单内容后签名失效，终端拒绝
  const tampered=structuredClone(verification);
  tampered.payload.counter=counter+1;
  assert.throws(()=>s.admit('primary',tampered),{code:'SIGNATURE'});
  // 已签发的核验单可分页追溯
  const page=s.inspect('field-verification-page',{zone:'north'});
  assert.equal(page.items.some(item=>item.id==='verify-immutable'),true);
  assert.equal(s.audit('inspect').valid,true);
});

test('配置改变后旧准入失效，必须新核验才能再签发', t=>{
  const s=setup(t);
  const {isolation}=isolatedStation(s,{isolation:'incident-cfg'});
  const fresh=s.observe('primary');
  s.recoverStation('primary',isolation,fresh.payload.counter);
  // 安装新配置版次
  s.time(13);
  const newImage=checksum('synthetic image edition 2');
  s.profile({revision:2,image:newImage});
  // 终端升级到新配置并上报
  s.time(14);
  s.observe('primary',{image:newImage});
  const report=s.dispatcher('station-report',{station:'primary'});
  assert.ok(report.reasons.includes('profile-changed-since-verification'));
  s.request('cfg-work');
  assert.throws(()=>s.reserve('cfg-blocked','cfg-work'),{code:'TRUST'});
  // 重新隔离、重新核验后恢复
  s.admin('isolate',{id:'incident-cfg-2',station:'primary',reason:'unsafe-configuration'});
  const reobserved=s.observe('primary',{image:newImage});
  s.maintenanceNote('incident-cfg-2','note-cfg-2');
  const verification2=s.fieldVerification('incident-cfg-2',reobserved.payload.counter,'verify-cfg-2');
  s.admit('primary',verification2);
  s.admin('clear-isolation',{id:'incident-cfg-2',verification:'verify-cfg-2'});
  const allowed=s.reserve('cfg-ok','cfg-work');
  assert.equal(allowed.state,'held');
  const permit=s.issue('cfg-ok');
  assert.equal(permit.payload.admission,'verify-cfg-2');
  assert.equal(permit.payload.revision,2);
});
